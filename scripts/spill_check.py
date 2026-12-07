#!/usr/bin/env python3
"""End-to-end check + live demo for the resident-ledger cap / spill-to-disk.

This script boots the real ``python -m app.main`` service twice on test
ports and drives the feature over HTTP plus *real* NetFlow v9 UDP
datagrams (built with :mod:`app.netflow9`, the same codec the sample
sender uses):

Server A (slow spill writes, SPILL_SLOW_WRITE_MS=1200):
  1. establish three isolated lanes through POST /api/simulate/scenario
     (real UDP scenarios, fixed source ids);
  2. spill lane K1 while a slow write is in flight; concurrently send
     continuation UDP packets to K1, PUT a config change, and send a
     packet to another resident lane K2 proving disk I/O does not block
     other lanes;
  3. verify the committed spill carries the mid-write packets/config and
     that a post-spill UDP continuation reloads the SAME template,
     sequence ledger and cumulative bytes (no new account);
  4. spill lane K3 during a slow write and reset it mid-write; verify the
     spill is cancelled, no file is published and later traffic on the
     same key starts a fresh baseline without resurrecting old bytes;
  5. verify every query/aggregate view includes spilled lanes and that
     reads never change residency.

Server B (SPILL_DIR points at a regular file -> every write fails):
  6. exceed MAX_RESIDENT_LANES and trigger /api/spill/evict plus the
     per-lane spill endpoint; verify the original ledgers stay resident,
     the over-capacity condition and the OS error are reported, and the
     API returns actual resident/spilled counts.

Run with the project venv Python that has fastapi/uvicorn installed:
  /tmp/nfvenv/bin/python scripts/spill_check.py
Optional env: SPILL_CHECK_HTTP_A / SPILL_CHECK_UDP_A / ... ports.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import netflow9 as nf  # noqa: E402

HTTP_A = int(os.getenv("SPILL_CHECK_HTTP_A", "18081"))
UDP_A = int(os.getenv("SPILL_CHECK_UDP_A", "19996"))
HTTP_B = int(os.getenv("SPILL_CHECK_HTTP_B", "18082"))
UDP_B = int(os.getenv("SPILL_CHECK_UDP_B", "19997"))
PEER_IP = "127.0.0.1"

failures: list[str] = []
checks = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(f"{name}: {detail}")


def http(base: str, method: str, path: str, body: Optional[Dict[str, Any]] = None,
         timeout: float = 30.0) -> Tuple[int, Any]:
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode()) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def wait_health(base: str, deadline_s: float = 25.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        try:
            status, payload = http(base, "GET", "/api/health", timeout=2)
            if status == 200 and payload.get("status") == "ok":
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def send_udp_continuation(udp_port: int, sid: int, seq: int, byte_size: int) -> None:
    """Send one real NetFlow v9 data datagram continuing a lane ledger."""
    pkt = nf.build_data_packet(
        seq=seq, source_id=sid,
        records=[{nf.FIELD_INPUT_SNMP: 10, nf.FIELD_IN_BYTES: byte_size}],
    )
    send_udp_raw(udp_port, pkt)


def send_udp_raw(udp_port: int, packet: bytes) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(packet, (PEER_IP, udp_port))
    finally:
        sock.close()


def wait_lane(base: str, sid: int, *, residency: Optional[str] = None,
              bytes_exact: Optional[int] = None, timeout: float = 8.0,
              expect_status: int = 200) -> Tuple[int, Any]:
    deadline = time.monotonic() + timeout
    last = (0, None)
    while time.monotonic() < deadline:
        status, payload = http(base, "GET", f"/api/lanes/{PEER_IP}/{sid}", timeout=3)
        last = (status, payload)
        if status == expect_status:
            ok_res = residency is None or payload.get("residency") == residency
            accts = {a["if_index"]: a for a in payload.get("interfaces", [])} if isinstance(payload, dict) else {}
            ok_bytes = bytes_exact is None or accts.get(10, {}).get("confirmed_bytes") == bytes_exact
            if ok_res and ok_bytes:
                return status, payload
        time.sleep(0.1)
    return last


def wait_spill_phase(base: str, sid: int, phase: str, timeout: float = 6.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, report = http(base, "GET", "/api/spill/status", timeout=3)
        if status == 200:
            for rec in report.get("spilled_lanes", []):
                if rec.get("source_id") == sid and rec.get("phase") == phase:
                    return rec
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for spill phase {phase} on sid {sid}")


class Server:
    def __init__(self, name: str, http_port: int, udp_port: int, workdir: Path,
                 extra_env: Dict[str, str]):
        self.name = name
        self.base = f"http://127.0.0.1:{http_port}"
        self.udp_port = udp_port
        self.workdir = workdir
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env.update({
            "HTTP_PORT": str(http_port),
            "UDP_PORT": str(udp_port),
            "HTTP_HOST": "127.0.0.1",
            "UDP_HOST": "127.0.0.1",
            "GAP_TIMEOUT_SECONDS": "2",
            "SWEEP_INTERVAL_MS": "50",
        })
        env.update(extra_env)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "app.main"],
            cwd=str(ROOT), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.log: list[str] = []
        self._stop_reader = threading.Event()
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self) -> None:
        import select
        while not self._stop_reader.is_set() and self.proc.poll() is None:
            if self.proc.stdout is None:
                break
            ready, _, _ = select.select([self.proc.stdout], [], [], 0.2)
            if ready:
                line = self.proc.stdout.readline()
                if line:
                    self.log.append(line.rstrip())

    def start(self) -> bool:
        return wait_health(self.base)

    def stop(self) -> None:
        self._stop_reader.set()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def tail_log(self, n: int = 30) -> str:
        return "\n".join(self.log[-n:])


def run_ordered_scenario(server: Server, sid: int) -> Dict[str, Any]:
    status, resp = http(server.base, "POST", "/api/simulate/scenario", {
        "scenario": "ordered",
        "target_host": PEER_IP,
        "target_port": server.udp_port,
        "source_id": sid,
        "if_index": 10,
        "byte_size": 1000,
        "settle": True,
        "settle_timeout_seconds": 8,
    }, timeout=40)
    if status != 200:
        raise RuntimeError(f"ordered scenario sid={sid} HTTP {status}: {resp}")
    return resp


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="nf-spill-check-"))
    print(f"workdir: {work}\n")
    executor = ThreadPoolExecutor(max_workers=2)
    server_a: Optional[Server] = None
    server_b: Optional[Server] = None
    try:
        # ==================================================================
        # Server A: slow writes so the concurrency windows are observable.
        # ==================================================================
        spill_dir_a = work / "spill-slow"
        server_a = Server("A-slow", HTTP_A, UDP_A, work, {
            "SPILL_DIR": str(spill_dir_a),
            "SPILL_SLOW_WRITE_MS": "1200",
            "MAX_RESIDENT_LANES": "0",
        })
        if not server_a.start():
            print(server_a.tail_log(60))
            print("FAIL: server A did not become healthy")
            return 2
        print(f"server A healthy at {server_a.base} (udp {UDP_A}, slow write 1200ms)\n")

        K1, K2, K3 = 910001, 910002, 910003
        for sid in (K1, K2, K3):
            r = run_ordered_scenario(server_a, sid)
            check(f"A setup lane {sid} ordered 5000",
                  r["settled"] and r["lane"]["interfaces"][0]["confirmed_bytes"] == 5000,
                  f"settled={r.get('settled')} lane={r.get('lane', {}).get('interfaces')}")

        status, health = http(server_a.base, "GET", "/api/health")
        check("A health reports 3 resident / 0 spilled",
              status == 200 and health.get("resident_lane_count") == 3
              and health.get("spilled_lane_count") == 0, str(health))

        # ---- Phase 1: spill K1 during a slow write + concurrent traffic --
        spill_future = executor.submit(
            http, server_a.base, "POST", f"/api/lanes/{PEER_IP}/{K1}/spill", None, 60
        )
        wait_spill_phase(server_a.base, K1, "spilling")
        print("  K1 spill write in flight; injecting concurrent packets/config ...")

        # Two continuation datagrams (seq 7, 8) for K1 while it is spilling.
        send_udp_continuation(UDP_A, K1, 7, 1000)
        time.sleep(0.05)
        send_udp_continuation(UDP_A, K1, 8, 1000)
        # Config modification for the same lane goes through the live logic.
        st_cfg, cfg_resp = http(server_a.base, "PUT", "/api/lanes/config", {
            "sender_ip": PEER_IP, "source_id": K1, "gap_timeout_seconds": 4.5,
        })
        check("A config PUT during spill accepted",
              st_cfg == 200 and cfg_resp.get("lane", {}).get("config", {}).get(
                  "gap_timeout_seconds") == 4.5, f"{st_cfg} {cfg_resp}")

        # Another resident lane keeps ingesting during the slow disk write.
        send_udp_continuation(UDP_A, K2, 7, 1000)
        st_k2, k2 = wait_lane(server_a.base, K2, bytes_exact=6000, timeout=6)
        check("A other resident lane K2 ingests during slow write (6000)",
              st_k2 == 200 and k2.get("residency") == "resident"
              and k2["interfaces"][0]["confirmed_bytes"] == 6000,
              f"status={st_k2} {str(k2)[:200]}")

        sp_status, sp_resp = spill_future.result(timeout=60)
        outcome = sp_resp.get("outcome", {})
        check("A K1 spill committed after re-dump",
              sp_status == 200 and outcome.get("status") == "spilled"
              and outcome.get("attempts", 0) >= 2,
              f"http={sp_status} outcome={outcome}")

        st_k1, k1_spilled = wait_lane(server_a.base, K1, residency="spilled",
                                     bytes_exact=7000, timeout=5)
        check("A spilled K1 snapshot includes mid-write packets (7000)",
              st_k1 == 200 and k1_spilled.get("residency") == "spilled"
              and k1_spilled["interfaces"][0]["confirmed_bytes"] == 7000,
              f"status={st_k1} {str(k1_spilled)[:300]}")
        check("A spilled K1 kept original seq ledger (next_seq=9) and config 4.5",
              k1_spilled.get("next_seq") == 9
              and k1_spilled.get("config", {}).get("gap_timeout_seconds") == 4.5
              and any(t.get("template_id") == 256 and t.get("birth_seq") == 1
                      for t in k1_spilled.get("templates", [])),
              f"next={k1_spilled.get('next_seq')} cfg={k1_spilled.get('config')} "
              f"templates={k1_spilled.get('templates')}")

        # Querying must not load / change residency.
        _, status_before = http(server_a.base, "GET", "/api/spill/status")
        http(server_a.base, "GET", "/api/lanes")
        http(server_a.base, "GET", f"/api/lanes/{PEER_IP}/{K1}")
        http(server_a.base, "GET", "/api/interfaces")
        http(server_a.base, "GET", "/api/lists")
        http(server_a.base, "GET", "/api/state")
        _, status_after = http(server_a.base, "GET", "/api/spill/status")
        check("A queries do not load spilled K1",
              status_before["counts"] == status_after["counts"]
              and status_after["counts"]["spilled"] == 1
              and status_after["stats"]["loaded"] == 0,
              f"before={status_before.get('counts')} after={status_after.get('counts')} "
              f"loaded={status_after.get('stats', {}).get('loaded')}")

        st_lanes, lanes_resp = http(server_a.base, "GET", "/api/lanes")
        lane_entries = {(l["source_id"]): l.get("residency") for l in lanes_resp.get("lanes", [])}
        check("A /api/lanes contains all three lanes with residency tags",
              st_lanes == 200 and lane_entries.get(K1) == "spilled"
              and lane_entries.get(K2) == "resident" and lane_entries.get(K3) == "resident",
              str(lane_entries))

        st_if, iface = http(server_a.base, "GET", "/api/interfaces")
        total10 = iface.get("total_confirmed_bytes_by_if_index", {}).get("10")
        check("A /api/interfaces includes cached spilled accounts without loading (total 18000)",
              st_if == 200 and total10 == 18000
              and any(d["source_id"] == K1 and d.get("residency") == "spilled"
                      for d in iface.get("interfaces", [])),
              f"total={total10}")

        # Post-spill continuation over real UDP -> automatic load, same ledger.
        send_udp_continuation(UDP_A, K1, 9, 1000)
        st_k1b, k1_live = wait_lane(server_a.base, K1, residency="resident",
                                    bytes_exact=8000, timeout=8)
        check("A continuation after spill reloads SAME ledger and reaches 8000",
              st_k1b == 200 and k1_live.get("next_seq") == 10
              and k1_live.get("first_seq") == 1
              and k1_live.get("counters", {}).get("datagrams") == 9
              and any(t.get("template_id") == 256 and t.get("birth_seq") == 1
                      for t in k1_live.get("templates", [])),
              f"status={st_k1b} next={k1_live.get('next_seq')} "
              f"counters={k1_live.get('counters')} templates={k1_live.get('templates')}")
        _, status_now = http(server_a.base, "GET", "/api/spill/status")
        check("A K1 back resident; spill counts report actual numbers",
              status_now["counts"]["resident"] == 3 and status_now["counts"]["spilled"] == 0
              and status_now["stats"]["loaded"] >= 1, str(status_now.get("counts")))

        # ---- Phase 2: reset K3 during a slow spill -----------------------
        spill_future3 = executor.submit(
            http, server_a.base, "POST", f"/api/lanes/{PEER_IP}/{K3}/spill", None, 60
        )
        wait_spill_phase(server_a.base, K3, "spilling")
        print("  K3 spill write in flight; sending packet then resetting ...")
        send_udp_continuation(UDP_A, K3, 7, 1000)  # processed by live lane first
        time.sleep(0.2)
        st_del, del_resp = http(server_a.base, "DELETE", f"/api/lanes/{PEER_IP}/{K3}")
        check("A DELETE K3 during spill returns removed",
              st_del == 200 and del_resp.get("removed") is True, f"{st_del} {del_resp}")

        sp3_status, sp3_resp = spill_future3.result(timeout=60)
        o3 = sp3_resp.get("outcome", {})
        check("A spill of reset K3 cancelled (old ledger not published)",
              sp3_status == 200 and o3.get("status") == "cancelled_reset",
              f"http={sp3_status} outcome={o3}")

        st_get3, _ = http(server_a.base, "GET", f"/api/lanes/{PEER_IP}/{K3}")
        check("A reset K3 -> 404 on query", st_get3 == 404, f"status={st_get3}")
        k3_file = spill_dir_a / f"lane-{PEER_IP.replace(':', '_')}-{K3}.json"
        tmp_leftovers = list(spill_dir_a.glob(f".lane-*{K3}*.tmp"))
        check("A no K3 ledger file or temp file published after reset",
              not k3_file.exists() and not tmp_leftovers,
              f"final_exists={k3_file.exists()} temps={tmp_leftovers}")

        # Same key reports again with a brand-new baseline; old bytes gone.
        tpl100 = nf.build_template_packet(seq=100, source_id=K3)
        send_udp_raw(UDP_A, tpl100)
        time.sleep(0.1)
        send_udp_continuation(UDP_A, K3, 101, 1234)
        st_k3new, k3_new = wait_lane(server_a.base, K3, residency="resident",
                                     bytes_exact=1234, timeout=8)
        check("A post-reset K3 uses new baseline seq100 and only 1234 bytes",
              st_k3new == 200 and k3_new.get("first_seq") == 100
              and k3_new.get("next_seq") == 102
              and k3_new["interfaces"][0]["confirmed_bytes"] == 1234,
              f"status={st_k3new} first={k3_new.get('first_seq')} "
              f"next={k3_new.get('next_seq')} accts={k3_new.get('interfaces')}")

        # Server A log must not contain tracebacks.
        log_a = "\n".join(server_a.log)
        check("A server log has no Traceback", "Traceback (most recent call last)" not in log_a,
              server_a.tail_log(15))

        # ==================================================================
        # Server B: unwritable SPILL_DIR -> write failures, retain + report.
        # ==================================================================
        blocker = work / "spill-blocker-file"
        blocker.write_text("regular file used as an invalid spill directory", encoding="utf-8")
        server_b = Server("B-write-fail", HTTP_B, UDP_B, work, {
            "SPILL_DIR": str(blocker),
            "MAX_RESIDENT_LANES": "2",
            # Disable the periodic sweep eviction so the explicit evict call
            # below is deterministic; gap sweeps are irrelevant to ordered flows.
            "SWEEP_INTERVAL_MS": "600000",
        })
        if not server_b.start():
            print(server_b.tail_log(60))
            print("FAIL: server B did not become healthy")
            return 2
        print(f"server B healthy at {server_b.base} (udp {UDP_B}, SPILL_DIR={blocker} invalid)\n")

        K4, K5, K6 = 920001, 920002, 920003
        for sid in (K4, K5, K6):
            r = run_ordered_scenario(server_b, sid)
            check(f"B setup lane {sid} ordered 5000",
                  r["settled"] and r["lane"]["interfaces"][0]["confirmed_bytes"] == 5000,
                  str(r.get("lane", {}).get("interfaces")))

        # Explicit cap eviction: 3 resident > cap 2 -> first eligible LRU
        # victim (K4) fails to write -> report retains all and gives reason.
        st_ev, ev = http(server_b.base, "POST", "/api/spill/evict", {}, timeout=30)
        rep = ev.get("report", {})
        check("B evict reports write_failed with retained over-capacity",
              st_ev == 200 and rep.get("ran") and rep.get("reason") == "write_failed"
              and rep.get("failed", [{}])[0].get("source_id") == K4
              and rep.get("retained_over_cap") == 1
              and ev.get("counts", {}).get("resident") == 3
              and ev.get("counts", {}).get("spilled") == 0,
              f"http={st_ev} report={json.dumps(rep, ensure_ascii=False)[:500]}")
        check("B failure reason carries the OS error",
              bool(rep.get("failed", [{}])[0].get("error")), str(rep.get("failed")))

        # Per-lane manual spill surfaces HTTP 507 and keeps the ledger.
        st_sp, sp = http(server_b.base, "POST", f"/api/lanes/{PEER_IP}/{K4}/spill", None)
        check("B manual spill of K4 returns 507 write_failed",
              st_sp == 507 and sp.get("outcome", {}).get("status") == "write_failed"
              and bool(sp.get("outcome", {}).get("error")),
              f"status={st_sp} resp={sp}")
        st_k4, k4 = http(server_b.base, "GET", f"/api/lanes/{PEER_IP}/{K4}")
        check("B failed spill keeps K4 resident with its 5000 bytes",
              st_k4 == 200 and k4.get("residency") == "resident"
              and k4["interfaces"][0]["confirmed_bytes"] == 5000,
              f"status={st_k4} {str(k4)[:200]}")

        _, status_b = http(server_b.base, "GET", "/api/spill/status")
        check("B status counts 3 resident / 0 spilled and records failures",
              status_b["counts"]["resident"] == 3 and status_b["counts"]["spilled"] == 0
              and status_b["stats"]["spill_failed"] >= 2 and bool(status_b.get("last_error")),
              f"counts={status_b.get('counts')} stats={status_b.get('stats')} "
              f"last_error={status_b.get('last_error')}")

        # The other two ledgers are untouched and queryable too.
        for sid in (K5, K6):
            stx, lx = wait_lane(server_b.base, sid, bytes_exact=5000, timeout=5)
            check(f"B lane {sid} still resident with 5000 after failed eviction",
                  stx == 200 and lx.get("residency") == "resident", f"status={stx}")

        log_b = "\n".join(server_b.log)
        check("B server log has no Traceback", "Traceback (most recent call last)" not in log_b,
              server_b.tail_log(15))

        # ==================================================================
        # Summary
        # ==================================================================
        print(f"\n{checks - len(failures)}/{checks} checks passed")
        if failures:
            print("FAILURES:")
            for f in failures:
                print("  -", f)
            print("\n--- server A log tail ---")
            print(server_a.tail_log(25) if server_a else "n/a")
            print("\n--- server B log tail ---")
            print(server_b.tail_log(25) if server_b else "n/a")
            return 1
        print("ALL SPILL E2E CHECKS PASSED")
        print(f"workdir retained for inspection: {work}")
        return 0
    finally:
        executor.shutdown(wait=False)
        if server_a is not None:
            server_a.stop()
        if server_b is not None:
            server_b.stop()


if __name__ == "__main__":
    raise SystemExit(main())
