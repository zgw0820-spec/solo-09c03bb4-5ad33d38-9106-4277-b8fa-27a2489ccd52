"""Resident-ledger cap with spill-to-disk (process-local) eviction.

Long-running collectors can accumulate one full :class:`~app.lanes.Lane`
ledger per exporter that has gone quiet.  This module implements a
configurable cap on the number of *resident* ledgers:

* when the resident count exceeds ``max_resident_lanes`` the controller
  picks the least-recently-active lanes that have neither a pending gap
  nor a staged reorder buffer ("no 待补 / no 暂存包"), serialises the
  whole ledger to a JSON file and only then releases the in-memory lane;
* lanes that cannot be spilled (nothing eligible, write failure, or the
  lane mutates while the dump is in flight) stay resident and the
  over-capacity condition is reported with a reason;
* disk I/O runs in worker threads (``asyncio.to_thread``) so the event
  loop keeps ingesting datagrams for every other resident lane;
* for one key, all state transitions happen on the event-loop thread in
  receive/call order.  While a spill is in progress the live
  :class:`Lane` stays in ``LaneManager.lanes`` and packets / config
  changes / resets keep going through the original logic directly; the
  commit uses a revision + object-identity generation check so a reset
  during a slow write cancels the spill and the old ledger can never
  reappear;
* a datagram (or config/reset op) arriving for a spilled key is queued
  in a per-key FIFO mailbox while the file is read back in a worker
  thread; the reconstructed lane then drains the mailbox in order.  The
  original template registry, sequence ledger and cumulative byte
  accounts are restored verbatim;
* a read failure marks the key ``unavailable``: the lane is never
  recreated from incoming traffic ("不能另开新账") and the API reports
  it.

Spilled state is only meaningful inside the process that wrote it: the
default directory is a fresh per-process run directory and startup
purges ``lane-*.json`` files from a configured directory.  Nothing here
provides cross-restart persistence; the pre-existing in-memory-only
behaviour after restart is unchanged.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from . import netflow9 as nf

log = logging.getLogger("netflow.spill")

Key = Tuple[str, int]

#: Max dump/rewrite attempts for one spill when the lane keeps mutating
#: during the (possibly slow) write window.
MAX_SPILL_ATTEMPTS = 4
#: After a write failure, skip the same key for this many seconds during
#: automatic eviction so a broken directory cannot spin every sweep.
FAILURE_COOLDOWN_SECONDS = 2.0

SPILL_STATUS_SPILLED = "spilled"
SPILL_STATUS_WRITE_FAILED = "write_failed"
SPILL_STATUS_CANCELLED_RESET = "cancelled_reset"
SPILL_STATUS_RETAINED_BUSY = "retained_busy"
SPILL_STATUS_NOT_ELIGIBLE = "not_eligible"
SPILL_STATUS_ALREADY_SPILLED = "already_spilled"
SPILL_STATUS_DISABLED = "disabled"


class SpillError(RuntimeError):
    """Base class for spill/load failures."""


class SpillUnavailable(SpillError):
    """A spilled ledger cannot be read; the key must not be re-created."""


# ---------------------------------------------------------------------------
# On-disk record metadata (kept in memory after a successful spill)
# ---------------------------------------------------------------------------

@dataclass
class SpilledRecord:
    key: Key
    path: str
    spilled_at: float
    size_bytes: int
    reason: str
    #: Full lane snapshot captured at spill commit; served by query APIs
    #: without touching disk and without loading the lane resident.
    snapshot: Dict[str, Any]
    load_error: Optional[str] = None
    last_error: Optional[str] = None

    def info(self) -> Dict[str, Any]:
        return {
            "sender_ip": self.key[0],
            "source_id": self.key[1],
            "path": self.path,
            "spilled_at": self.spilled_at,
            "size_bytes": self.size_bytes,
            "reason": self.reason,
            "load_error": self.load_error,
            "last_error": self.last_error,
        }


@dataclass
class SpillOutcome:
    status: str
    key: Key
    reason: str = ""
    error: Optional[str] = None
    attempts: int = 1
    size_bytes: int = 0
    record: Optional[SpilledRecord] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "sender_ip": self.key[0],
            "source_id": self.key[1],
            "reason": self.reason,
            "error": self.error,
            "attempts": self.attempts,
            "size_bytes": self.size_bytes,
        }


# ---------------------------------------------------------------------------
# Filesystem store (all blocking calls are meant to run via to_thread)
# ---------------------------------------------------------------------------

class SpillStore:
    """JSON ledger files under ``directory`` with atomic publication."""

    def __init__(
        self,
        directory: str | Path,
        *,
        slow_write_seconds: float = 0.0,
        slow_read_seconds: float = 0.0,
        fail_writes: bool = False,
        fail_reads: bool = False,
        manage_directory: bool = False,
    ) -> None:
        self.dir = Path(directory)
        self.slow_write_seconds = max(0.0, float(slow_write_seconds))
        self.slow_read_seconds = max(0.0, float(slow_read_seconds))
        self.fail_writes = bool(fail_writes)
        self.fail_reads = bool(fail_reads)
        #: True for the auto-generated per-process run directory, which is
        #: removed on shutdown.
        self.manage_directory = bool(manage_directory)

    def key_filename(self, key: Key) -> str:
        sender_ip, source_id = key
        # IPv6 peers and odd characters must stay filesystem-safe.
        safe_ip = "".join(c if c.isalnum() or c in ".-_" else "_" for c in sender_ip)
        return f"lane-{safe_ip}-{int(source_id)}.json"

    def final_path(self, key: Key) -> Path:
        return self.dir / self.key_filename(key)

    # -- writes -------------------------------------------------------------
    def write_temp_text(self, key: Key, text: str) -> Tuple[Path, int]:
        """Write ``text`` to a unique temp file in the spill directory.

        Runs in a worker thread.  The caller publishes with
        :meth:`commit` once the event-loop-side CAS succeeds.
        """
        if self.slow_write_seconds:
            time.sleep(self.slow_write_seconds)
        if self.fail_writes:
            raise OSError("spill write fault injected (SPILL_FAIL_WRITES)")
        # mkdir here (not in __init__) so a bad directory only fails the
        # individual spill attempt and never prevents the process starting.
        self.dir.mkdir(parents=True, exist_ok=True)
        final = self.final_path(key)
        fd, tmp_name = tempfile.mkstemp(
            prefix="." + final.name + ".", suffix=".tmp", dir=str(self.dir)
        )
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            return tmp, tmp.stat().st_size
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def commit(self, tmp: Path, key: Key) -> Path:
        """Atomically publish a temp file as the key's ledger file."""
        final = self.final_path(key)
        os.replace(tmp, final)
        return final

    def discard_temp(self, tmp: Optional[Path]) -> None:
        if tmp is None:
            return
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            log.debug("could not remove temp spill file %s", tmp, exc_info=True)

    # -- reads / deletes ----------------------------------------------------
    def read_payload(self, key: Key) -> Dict[str, Any]:
        if self.slow_read_seconds:
            time.sleep(self.slow_read_seconds)
        if self.fail_reads:
            raise OSError("spill read fault injected (SPILL_FAIL_READS)")
        path = self.final_path(key)
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict) or payload.get("format") != "nf-lane-spill/1":
            raise SpillError(f"spill file for {key[0]}:{key[1]} is not a valid ledger")
        return payload

    def delete_key(self, key: Key) -> None:
        try:
            self.final_path(key).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            log.warning("could not delete spill file for %s", key, exc_info=True)

    def purge_process_files(self) -> int:
        """Remove ledger/temp files left by earlier processes in the dir."""
        removed = 0
        try:
            if not self.dir.is_dir():
                return 0
            for child in self.dir.iterdir():
                name = child.name
                if name.startswith("lane-") and name.endswith(".json") or name.startswith(
                    ".lane-"
                ):
                    try:
                        if child.is_file() or child.is_symlink():
                            child.unlink()
                            removed += 1
                    except OSError:
                        pass
        except OSError:
            log.debug("purge of spill directory %s failed", self.dir, exc_info=True)
        return removed

    def close(self) -> None:
        if not self.manage_directory:
            return
        import shutil

        try:
            shutil.rmtree(self.dir, ignore_errors=True)
        except OSError:
            log.debug("could not remove managed spill directory %s", self.dir, exc_info=True)


# ---------------------------------------------------------------------------
# Serialisation of a Lane (plain JSON-safe data; packets kept as raw b64)
# ---------------------------------------------------------------------------

def lane_to_state(lane: Any) -> Dict[str, Any]:
    """Build a JSON-serialisable, self-contained ledger document."""
    buffer_items: List[Dict[str, Any]] = []
    for stored in sorted(lane.buffer.values(), key=lambda sp: sp.seq):
        raw = getattr(stored.packet, "raw", b"") or b""
        buffer_items.append({
            "seq": stored.seq,
            "received_at": stored.received_at,
            "raw_b64": base64.b64encode(bytes(raw)).decode("ascii"),
        })

    return {
        "format": "nf-lane-spill/1",
        "sender_ip": lane.sender_ip,
        "source_id": lane.source_id,
        "config": lane.config.as_dict(),
        "created_at": lane.created_at,
        "last_activity_at": lane.last_activity_at,
        "has_baseline": lane.has_baseline,
        "first_seq": lane.first_seq,
        "next_seq": lane.next_seq,
        "seen_seqs": sorted(lane.seen_seqs),
        "buffer": buffer_items,
        "gap_deadline": lane.gap_deadline,
        "sealed_sequences": list(lane.sealed_sequences),
        "sealed_set": sorted(lane.sealed_set),
        "sealed_intervals": [list(interval) for interval in lane.sealed_intervals],
        "sealed_ranges": [list(rng) for rng in lane.sealed_ranges],
        "sealed_truncated": lane.sealed_truncated,
        "dropped_sequences": list(lane.dropped_sequences),
        "dropped_set": sorted(lane.dropped_set),
        "dropped_truncated": lane.dropped_truncated,
        "unmetered_sequences": list(lane.unmetered_sequences),
        "unmetered_set": sorted(lane.unmetered_set),
        "unmetered_reasons": dict(lane.unmetered_reasons),
        "unmetered_truncated": lane.unmetered_truncated,
        "duplicate_sequences": list(lane.duplicate_sequences),
        "duplicate_count": lane.duplicate_count,
        "duplicate_truncated": lane.duplicate_truncated,
        "late_sequences": list(lane.late_sequences),
        "late_count": lane.late_count,
        "late_truncated": lane.late_truncated,
        "templates": [
            {
                "template_id": t.template_id,
                "fields": [[f.type, f.length] for f in t.fields],
                "birth_seq": t.birth_seq,
                "learned_at": t.learned_at,
            }
            for t in lane.templates.values()
        ],
        "interfaces": [acct.to_dict() for acct in lane.interfaces.values()],
        "seal_boundary": lane.seal_boundary,
        "seal_count": lane.seal_count,
        "last_seal": lane.last_seal,
        "counters": dict(lane.counters),
        "events": list(lane.events),
        # Cached read-model so list/query APIs can show a spilled lane in
        # full without parsing the document or loading the lane.
        "snapshot": lane.snapshot(),
    }


def lane_from_state(state: Dict[str, Any], *, clock: Any, list_cap: int) -> Any:
    """Reconstruct a live ``Lane`` from :func:`lane_to_state` output."""
    # Imported lazily to keep the dependency graph one-directional
    # (lanes.py imports the controller/store from this module).
    from .lanes import InterfaceAccount, Lane, LaneConfig, StoredPacket, TemplateState

    if state.get("format") != "nf-lane-spill/1":
        raise SpillError("unsupported spill document format")

    cfg = LaneConfig(**state["config"])
    cfg.validate()
    lane = Lane(
        str(state["sender_ip"]),
        int(state["source_id"]),
        cfg,
        clock=clock,
        list_cap=list_cap,
        created_at=float(state.get("created_at") or clock()),
    )
    lane.revision = 0
    lane.last_activity_at = float(state["last_activity_at"])
    lane.has_baseline = bool(state["has_baseline"])
    lane.first_seq = state.get("first_seq")
    lane.next_seq = int(state["next_seq"])
    lane.seen_seqs = set(int(s) for s in state.get("seen_seqs", []))

    lane.buffer = {}
    for item in state.get("buffer", []):
        raw = base64.b64decode(str(item["raw_b64"]).encode("ascii"))
        packet = nf.parse_packet(raw)
        seq = int(item["seq"])
        lane.buffer[seq] = StoredPacket(
            seq=seq, packet=packet, received_at=float(item["received_at"])
        )

    lane.gap_deadline = state.get("gap_deadline")

    lane.sealed_sequences = [int(s) for s in state.get("sealed_sequences", [])]
    lane.sealed_set = set(int(s) for s in state.get("sealed_set", []))
    lane.sealed_intervals = [tuple(int(x) for x in iv) for iv in state.get("sealed_intervals", [])]
    lane.sealed_ranges = [[int(x) for x in rng] for rng in state.get("sealed_ranges", [])]
    lane.sealed_truncated = bool(state.get("sealed_truncated"))

    lane.dropped_sequences = [int(s) for s in state.get("dropped_sequences", [])]
    lane.dropped_set = set(int(s) for s in state.get("dropped_set", []))
    lane.dropped_truncated = bool(state.get("dropped_truncated"))

    lane.unmetered_sequences = [int(s) for s in state.get("unmetered_sequences", [])]
    lane.unmetered_set = set(int(s) for s in state.get("unmetered_set", []))
    lane.unmetered_reasons = {str(k): str(v) for k, v in state.get("unmetered_reasons", {}).items()}
    lane.unmetered_truncated = bool(state.get("unmetered_truncated"))

    lane.duplicate_sequences = [int(s) for s in state.get("duplicate_sequences", [])]
    lane.duplicate_count = int(state.get("duplicate_count", 0))
    lane.duplicate_truncated = bool(state.get("duplicate_truncated"))

    lane.late_sequences = [int(s) for s in state.get("late_sequences", [])]
    lane.late_count = int(state.get("late_count", 0))
    lane.late_truncated = bool(state.get("late_truncated"))

    lane.templates = {}
    for t in state.get("templates", []):
        fields = tuple(
            nf.FieldSpec(type=int(ft), length=int(fl)) for ft, fl in t["fields"]
        )
        lane.templates[int(t["template_id"])] = TemplateState(
            template_id=int(t["template_id"]),
            fields=fields,
            birth_seq=int(t["birth_seq"]),
            learned_at=float(t["learned_at"]),
        )

    lane.interfaces = {}
    for acct in state.get("interfaces", []):
        account = InterfaceAccount(
            sender_ip=str(acct["sender_ip"]),
            source_id=int(acct["source_id"]),
            if_index=int(acct["if_index"]),
            confirmed_bytes=int(acct.get("confirmed_bytes", 0)),
            confirmed_packets=int(acct.get("confirmed_packets", 0)),
            record_count=int(acct.get("record_count", 0)),
            packet_count=int(acct.get("packet_count", 0)),
            last_seq=acct.get("last_seq"),
        )
        lane.interfaces[account.if_index] = account

    lane.seal_boundary = state.get("seal_boundary")
    lane.seal_count = int(state.get("seal_count", 0))
    lane.last_seal = state.get("last_seal")
    if isinstance(state.get("counters"), dict):
        lane.counters.update({k: int(v) for k, v in state["counters"].items()})
    lane.events = deque(state.get("events", []), maxlen=200)
    return lane


# ---------------------------------------------------------------------------
# Per-key FIFO mailbox for ops arriving while a load is in flight
# ---------------------------------------------------------------------------

@dataclass
class OpPacket:
    packet: Any  # nf.Packet


@dataclass
class OpConfig:
    changes: Dict[str, Any]
    future: Optional[asyncio.Future] = None


@dataclass
class OpReset:
    future: Optional[asyncio.Future] = None


Op = OpPacket | OpConfig | OpReset


@dataclass
class KeyState:
    key: Key
    #: Bumped whenever the key is reset/removed outside the FIFO drain
    #: (e.g. DELETE while a spill write is running).
    generation: int = 0
    mailbox: Deque[Op] = field(default_factory=deque)
    load_task: Optional[asyncio.Task] = None
    spill_task: Optional[asyncio.Task] = None
    fail_cooldown_until: float = 0.0


class SpillController:
    """Coordinates spill/load scheduling and per-key ordering."""

    def __init__(self, manager: Any, store: Optional[SpillStore]) -> None:
        self.m = manager
        self.store = store
        self.states: Dict[Key, KeyState] = {}
        self._evict_running = False
        self.stats: Dict[str, int] = {
            "spilled": 0,
            "spill_failed": 0,
            "spill_cancelled_reset": 0,
            "spill_retained_busy": 0,
            "loaded": 0,
            "load_failed": 0,
            "eviction_runs": 0,
        }
        self.last_status_error: Optional[str] = None

    # ------------------------------------------------------------------
    # small helpers
    # ------------------------------------------------------------------
    def _state(self, key: Key) -> KeyState:
        st = self.states.get(key)
        if st is None:
            st = KeyState(key=key)
            self.states[key] = st
        return st

    def _record_event(self, kind: str, **payload: Any) -> None:
        try:
            self.m.events.append({"at": time.monotonic(), "kind": kind, **payload})
        except Exception:  # noqa: BLE001 - observability must never break ingestion
            pass

    @staticmethod
    def eligible(lane: Any) -> bool:
        """A lane is spillable iff it has no staged packets and no active
        gap wait (equivalently: no pending sequences right now)."""
        return len(lane.buffer) == 0 and lane.gap_deadline is None

    def counts(self) -> Dict[str, int]:
        unavailable = sum(1 for rec in self.m.spilled.values() if rec.load_error)
        return {
            "resident": len(self.m.lanes),
            "spilled": len(self.m.spilled) - unavailable,
            "unavailable": unavailable,
            "total": len(self.m.lanes) + len(self.m.spilled),
        }

    def status_report(self) -> Dict[str, Any]:
        records: Dict[Key, Dict[str, Any]] = {}
        for key, rec in self.m.spilled.items():
            info = rec.info()
            st = self.states.get(key)
            info["loading"] = bool(st and st.load_task is not None and not st.load_task.done())
            info["spilling"] = bool(st and st.spill_task is not None and not st.spill_task.done())
            info["mailbox_depth"] = len(st.mailbox) if st else 0
            info["phase"] = (
                "loading" if info["loading"]
                else "spilling" if info["spilling"]
                else "unavailable" if rec.load_error
                else "spilled"
            )
            records[key] = info
        # Include keys whose disk operation is in flight but which do not
        # yet have a committed SpilledRecord.
        for key, st in self.states.items():
            if key in records:
                continue
            spilling = st.spill_task is not None and not st.spill_task.done()
            loading = st.load_task is not None and not st.load_task.done()
            if not (spilling or loading):
                continue
            records[key] = {
                "sender_ip": key[0],
                "source_id": key[1],
                "path": None,
                "spilled_at": None,
                "size_bytes": 0,
                "reason": None,
                "load_error": None,
                "last_error": None,
                "loading": loading,
                "spilling": spilling,
                "mailbox_depth": len(st.mailbox),
                "phase": "loading" if loading else "spilling",
            }
        return {
            "enabled": self.store is not None,
            "spill_dir": str(self.store.dir) if self.store is not None else None,
            "dir_exists": self.store.dir.is_dir() if self.store is not None else False,
            "max_resident_lanes": self.m.max_resident_lanes,
            "slow_write_seconds": self.store.slow_write_seconds if self.store else 0.0,
            "slow_read_seconds": self.store.slow_read_seconds if self.store else 0.0,
            "faults": {
                "fail_writes": self.store.fail_writes if self.store else False,
                "fail_reads": self.store.fail_reads if self.store else False,
            },
            "counts": self.counts(),
            "stats": dict(self.stats),
            "last_eviction": getattr(self.m, "last_eviction", None),
            "last_error": self.last_status_error,
            "spilled_lanes": [records[k] for k in sorted(records, key=lambda k: (k[0], k[1]))],
        }

    def on_startup(self) -> None:
        if self.store is not None:
            removed = self.store.purge_process_files()
            if removed:
                log.info("spill: purged %s stale ledger file(s) from %s", removed, self.store.dir)

    def close(self) -> None:
        if self.store is not None:
            self.store.close()

    # ------------------------------------------------------------------
    # sync entry points used by the UDP ingestion path / reset API
    # ------------------------------------------------------------------
    def submit_packet(self, key: Key, packet: Any) -> Dict[str, Any]:
        """Queue a parsed datagram for a non-resident (spilled) key and
        make sure a load-and-drain task is running."""
        st = self._state(key)
        st.mailbox.append(OpPacket(packet=packet))
        self._ensure_load_task(key)
        return {
            "disposition": "spill_load_queued",
            "seq": packet.seq,
            "queued_ops": len(st.mailbox),
        }

    def on_key_removed(self, key: Key) -> None:
        """Called by ``LaneManager.remove_lane`` for every reset/delete.

        Bumps the generation so an in-flight spill commit aborts, removes
        the on-disk record/file of an idle spilled lane and drops queued
        load ops (a FIFO reset op uses :meth:`submit_reset` instead).
        """
        st = self._state(key)
        st.generation += 1
        st.mailbox.clear()
        rec = self.m.spilled.pop(key, None)
        if rec is not None and self.store is not None:
            self.store.delete_key(key)
        self._record_event("lane_reset_coordinated", key=[key[0], key[1]])

    # ------------------------------------------------------------------
    # async entry points used by the HTTP API
    # ------------------------------------------------------------------
    async def apply_config(self, key: Key, changes: Dict[str, Any]) -> Any:
        """Apply a config change to a non-resident key in FIFO order."""
        if self.store is None:
            raise SpillError("spill-to-disk is disabled (no spill store)")
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        st = self._state(key)
        st.mailbox.append(OpConfig(changes=dict(changes), future=future))
        self._ensure_load_task(key)
        return await future

    async def submit_reset(self, key: Key) -> bool:
        """Reset a non-resident key after all already-queued ops, in order.

        If the durable ledger is already known-unreadable there is nothing
        to load: discard the record/file outright (a reset must always be
        able to clear a corrupted spill).
        """
        if self.store is None:
            # No store: nothing on disk; just drop any coordinator state.
            self.on_key_removed(key)
            return True
        rec = self.m.spilled.get(key)
        st = self._state(key)
        load_in_flight = st.load_task is not None and not st.load_task.done()
        if rec is not None and rec.load_error and not load_in_flight:
            self.m.remove_lane(key[0], key[1])
            return True
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        st.mailbox.append(OpReset(future=future))
        self._ensure_load_task(key)
        await future
        return True

    def _reset_queued_or_fail(self, key: Key, st: KeyState, error: str) -> None:
        """On a failed load: honour a queued FIFO reset as a discard,
        otherwise fail queued config futures and keep the unavailable record."""
        reset_ops = [op for op in st.mailbox if isinstance(op, OpReset)]
        if reset_ops:
            st.mailbox.clear()
            self.m.spilled.pop(key, None)
            if self.store is not None:
                self.store.delete_key(key)
            st.generation += 1
            self._record_event("lane_reset_unreadable_spill",
                               key=[key[0], key[1]], error=error)
            for op in reset_ops:
                if op.future is not None and not op.future.done():
                    op.future.set_result(True)
            return
        self._fail_mailbox(st, error)

    async def load_key(self, key: Key) -> Any:
        """Explicitly load a spilled lane resident (used by the load API)."""
        if key in self.m.lanes:
            return self.m.lanes[key]
        rec = self.m.spilled.get(key)
        if rec is None:
            raise KeyError(key)
        if rec.load_error:
            raise SpillUnavailable(rec.load_error or "spill ledger unreadable")
        st = self._state(key)
        if st.load_task is None:
            self._ensure_load_task(key)
        assert st.load_task is not None
        await st.load_task
        lane = self.m.lanes.get(key)
        if lane is None:
            rec = self.m.spilled.get(key)
            raise SpillUnavailable(rec.load_error if rec is not None else "load did not produce a lane")
        return lane

    async def wait_for_key(self, key: Key, timeout: float = 10.0) -> None:
        """Test/demo helper: wait until spill/load tasks for a key settle."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = self.states.get(key)
            tasks = []
            if st is not None:
                if st.spill_task is not None and not st.spill_task.done():
                    tasks.append(st.spill_task)
                if st.load_task is not None and not st.load_task.done():
                    tasks.append(st.load_task)
            if not tasks:
                await asyncio.sleep(0)
                # One more yield to let callbacks clear state.
                st = self.states.get(key)
                if st is None or (
                    (st.spill_task is None or st.spill_task.done())
                    and (st.load_task is None or st.load_task.done())
                ):
                    return
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.sleep(0.01)

    # ------------------------------------------------------------------
    # load + FIFO drain
    # ------------------------------------------------------------------
    def _ensure_load_task(self, key: Key) -> None:
        st = self._state(key)
        if st.load_task is not None and not st.load_task.done():
            return
        if key not in self.m.spilled:
            # Nothing durable to load (e.g. a reset already removed it).
            st.load_task = None
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Synchronous caller outside an event loop (unit helpers): the
            # caller drives the coroutine explicitly via run_load_now.
            return
        st.load_task = loop.create_task(self._load_loop(key), name=f"spill-load-{key[1]}")

    async def run_load_now(self, key: Key) -> Any:
        """Drive one load/drain cycle directly (tests without scheduler)."""
        return await self._load_loop(key)

    async def _load_loop(self, key: Key) -> None:
        st = self._state(key)
        rec = self.m.spilled.get(key)
        gen0 = st.generation
        try:
            if rec is None or self.store is None:
                return
            try:
                payload = await asyncio.to_thread(self.store.read_payload, key)
            except Exception as exc:  # noqa: BLE001 - report, never recreate
                rec.load_error = f"{type(exc).__name__}: {exc}"
                rec.last_error = rec.load_error
                self.stats["load_failed"] += 1
                self.last_status_error = f"load {key[0]}:{key[1]}: {rec.load_error}"
                log.error("spill load failed for %s: %s", key, rec.load_error)
                self._record_event("lane_load_failed", key=[key[0], key[1]], error=rec.load_error)
                self._reset_queued_or_fail(key, st, rec.load_error)
                return

            # Back on the event-loop thread. A reset/delete during the read
            # bumps the generation / removes the record: discard the read.
            if st.generation != gen0 or key not in self.m.spilled:
                log.info("spill load for %s cancelled by reset", key)
                self._fail_mailbox(st, "cancelled by reset")
                return

            try:
                lane = lane_from_state(payload, clock=self.m._clock, list_cap=self.m.list_cap)
            except Exception as exc:  # noqa: BLE001
                rec.load_error = f"invalid_spill_document: {type(exc).__name__}: {exc}"
                self.stats["load_failed"] += 1
                log.error("spill document reconstruction failed for %s: %s", key, exc)
                self._record_event("lane_load_failed", key=[key[0], key[1]], error=rec.load_error)
                self._reset_queued_or_fail(key, st, rec.load_error)
                return

            # Atomic-ish handover on the loop thread: insert the restored
            # lane and drop the spilled record in one synchronous block, so
            # no ingestion can observe the key in neither place.
            self.m.lanes[key] = lane
            self.m.spilled.pop(key, None)
            self.stats["loaded"] += 1
            self._record_event("lane_loaded", key=[key[0], key[1]],
                               next_seq=lane.next_seq, bytes=sum(
                                   a.confirmed_bytes for a in lane.interfaces.values()))

            # Drain the FIFO mailbox in receive order. All ops here run
            # synchronously on the loop thread; UDP callbacks / API coros
            # cannot interleave inside this loop.
            while st.mailbox:
                op = st.mailbox.popleft()
                if isinstance(op, OpPacket):
                    try:
                        lane.ingest(op.packet)
                    except Exception:  # noqa: BLE001 - one bad op must not kill drain
                        log.exception("queued packet ingest failed for %s", key)
                elif isinstance(op, OpConfig):
                    try:
                        lane.config.update(**op.changes)
                        lane.config.validate()
                        lane.revision += 1
                        if op.future is not None and not op.future.done():
                            op.future.set_result(lane)
                    except Exception as exc:  # noqa: BLE001
                        if op.future is not None and not op.future.done():
                            op.future.set_exception(exc)
                elif isinstance(op, OpReset):
                    # FIFO reset: everything queued before it has now been
                    # applied to the restored ledger; tear it down.
                    self._discard_loaded_key(key, lane)
                    if op.future is not None and not op.future.done():
                        op.future.set_result(True)
                    break
        finally:
            if st.load_task is asyncio.current_task():
                st.load_task = None

    def _fail_mailbox(self, st: KeyState, error: str) -> None:
        while st.mailbox:
            op = st.mailbox.popleft()
            if isinstance(op, OpConfig) and op.future is not None and not op.future.done():
                op.future.set_exception(SpillUnavailable(error))
            elif isinstance(op, OpReset) and op.future is not None and not op.future.done():
                op.future.set_exception(SpillUnavailable(error))

    def _discard_loaded_key(self, key: Key, lane: Any) -> None:
        """Remove a lane that was just loaded and delete its spill file."""
        if self.m.lanes.get(key) is lane:
            self.m.lanes.pop(key, None)
        self.m.spilled.pop(key, None)
        # The record was already removed from mgr.spilled at load insertion,
        # so delete the durable path directly.
        if self.store is not None:
            self.store.delete_key(key)
        st = self._state(key)
        st.generation += 1
        self._record_event("lane_reset_after_load", key=[key[0], key[1]])

    # ------------------------------------------------------------------
    # spill
    # ------------------------------------------------------------------
    async def spill_key(
        self, key: Key, *, reason: str = "manual", force: bool = False
    ) -> SpillOutcome:
        """Spill one resident lane to disk and release its memory ledger."""
        if self.store is None:
            return SpillOutcome(SPILL_STATUS_DISABLED, key, reason="spill store not configured")

        st = self._state(key)
        if st.spill_task is not None and not st.spill_task.done():
            return await st.spill_task  # type: ignore[return-value]

        loop = asyncio.get_running_loop()
        task = loop.create_task(
            self._spill_loop(key, reason=reason, force=force),
            name=f"spill-write-{key[1]}",
        )
        st.spill_task = task
        try:
            return await task
        finally:
            if st.spill_task is task:
                st.spill_task = None

    async def _spill_loop(
        self, key: Key, *, reason: str, force: bool
    ) -> SpillOutcome:
        st = self._state(key)
        lane = self.m.lanes.get(key)
        if lane is None:
            if key in self.m.spilled:
                return SpillOutcome(SPILL_STATUS_ALREADY_SPILLED, key, reason=reason)
            return SpillOutcome(SPILL_STATUS_NOT_ELIGIBLE, key,
                                reason="lane is not resident")

        if not force and not self.eligible(lane):
            return SpillOutcome(
                SPILL_STATUS_NOT_ELIGIBLE, key,
                reason="lane has pending sequences or staged packets",
            )

        gen0 = st.generation
        tmp_path: Optional[Path] = None
        attempts = 0
        try:
            for attempts in range(1, MAX_SPILL_ATTEMPTS + 1):
                # Snapshot + JSON encoding happen on the loop thread so the
                # worker only writes an immutable text document.
                rev0 = lane.revision
                try:
                    payload = lane_to_state(lane)
                    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                except Exception as exc:  # noqa: BLE001 - serialization bug => retain
                    self.stats["spill_failed"] += 1
                    err = f"serialize_error: {type(exc).__name__}: {exc}"
                    self.last_status_error = f"spill {key}: {err}"
                    log.exception("lane serialization failed for %s", key)
                    return SpillOutcome(SPILL_STATUS_WRITE_FAILED, key, reason, error=err,
                                        attempts=attempts)

                try:
                    tmp_path, size = await asyncio.to_thread(
                        self.store.write_temp_text, key, text
                    )
                except Exception as exc:  # noqa: BLE001 - disk fault => keep ledger
                    self.stats["spill_failed"] += 1
                    st.fail_cooldown_until = time.monotonic() + FAILURE_COOLDOWN_SECONDS
                    err = f"{type(exc).__name__}: {exc}"
                    self.last_status_error = f"spill {key[0]}:{key[1]}: {err}"
                    log.warning("spill write failed for %s: %s (ledger retained)", key, err)
                    self._record_event("lane_spill_failed", key=[key[0], key[1]],
                                       error=err, reason=reason)
                    return SpillOutcome(SPILL_STATUS_WRITE_FAILED, key, reason,
                                        error=err, attempts=attempts)

                # Resume on the loop thread. Any of these checks failing means
                # the key was reset/replaced or the ledger changed while the
                # bytes were hitting disk.
                current = self.m.lanes.get(key)
                if current is not lane or st.generation != gen0:
                    self.store.discard_temp(tmp_path)
                    tmp_path = None
                    self.stats["spill_cancelled_reset"] += 1
                    log.info("spill of %s cancelled (reset/replaced during write)", key)
                    self._record_event("lane_spill_cancelled", key=[key[0], key[1]],
                                       reason="reset_during_spill")
                    return SpillOutcome(SPILL_STATUS_CANCELLED_RESET, key, reason,
                                        error="lane reset during spill", attempts=attempts)

                if lane.revision != rev0:
                    # Packets/config/seal advanced the ledger during the write:
                    # the document is a prefix; re-dump the current state.
                    self.store.discard_temp(tmp_path)
                    tmp_path = None
                    await asyncio.sleep(0)
                    continue

                # Commit synchronously on the loop thread (a single rename is
                # a tiny syscall) and publish the in-memory record in the same
                # synchronous block.
                try:
                    final_path = self.store.commit(tmp_path, key)
                except OSError as exc:
                    self.store.discard_temp(tmp_path)
                    tmp_path = None
                    self.stats["spill_failed"] += 1
                    st.fail_cooldown_until = time.monotonic() + FAILURE_COOLDOWN_SECONDS
                    err = f"commit_error: {type(exc).__name__}: {exc}"
                    self.last_status_error = f"spill commit {key}: {err}"
                    return SpillOutcome(SPILL_STATUS_WRITE_FAILED, key, reason,
                                        error=err, attempts=attempts)
                tmp_path = None

                record = SpilledRecord(
                    key=key,
                    path=str(final_path),
                    spilled_at=lane._now(),
                    size_bytes=size,
                    reason=reason,
                    snapshot=payload["snapshot"],
                )
                self.m.lanes.pop(key, None)
                self.m.spilled[key] = record
                self.stats["spilled"] += 1
                self._record_event(
                    "lane_spilled", key=[key[0], key[1]], reason=reason,
                    size_bytes=size, next_seq=record.snapshot.get("next_seq"),
                    resident_count=len(self.m.lanes), spilled_count=len(self.m.spilled),
                )
                log.info("lane %s spilled to %s (%s bytes, reason=%s)",
                         key, final_path, size, reason)
                return SpillOutcome(SPILL_STATUS_SPILLED, key, reason=reason,
                                    attempts=attempts, size_bytes=size, record=record)

            # Exhausted retries against a continuously mutating lane.
            self.stats["spill_retained_busy"] += 1
            err = f"lane changed during {MAX_SPILL_ATTEMPTS} spill attempts"
            self.last_status_error = f"spill {key}: {err}"
            return SpillOutcome(SPILL_STATUS_RETAINED_BUSY, key, reason, error=err,
                                attempts=MAX_SPILL_ATTEMPTS)
        finally:
            if tmp_path is not None and self.store is not None:
                self.store.discard_temp(tmp_path)

    # ------------------------------------------------------------------
    # cap-driven eviction
    # ------------------------------------------------------------------
    async def evict_if_needed(self, cap: Optional[int] = None) -> Dict[str, Any]:
        """Spill LRU eligible lanes until the resident count fits ``cap``.

        Never blocks the loop on disk I/O and never raises into the sweep:
        failures are collected in the report and the over-capacity condition
        is left in place with a machine-readable reason.
        """
        if self.store is None:
            return {"ran": False, "reason": "store_disabled", "counts": self.counts()}
        if cap is None:
            cap = int(self.m.max_resident_lanes)
        cap = int(cap)
        if cap <= 0:
            return {"ran": False, "reason": "cap_disabled", "cap": cap,
                    "counts": self.counts()}
        if self._evict_running:
            return {"ran": False, "reason": "already_running", "cap": cap,
                    "counts": self.counts()}

        self._evict_running = True
        self.stats["eviction_runs"] += 1
        report: Dict[str, Any] = {
            "ran": True,
            "cap": cap,
            "resident_before": len(self.m.lanes),
            "spilled_before": len(self.m.spilled),
            "evicted": [],
            "failed": [],
            "skipped": [],
            "retained_over_cap": 0,
            "reason": None,
            "counts": None,
        }
        try:
            while len(self.m.lanes) > cap:
                candidates: List[Any] = []
                for lane in self.m.lanes.values():
                    key = lane.key()
                    st = self.states.get(key)
                    if st is not None and st.spill_task is not None and not st.spill_task.done():
                        report["skipped"].append({
                            "sender_ip": key[0], "source_id": key[1], "reason": "spill_in_progress"})
                        continue
                    if not self.eligible(lane):
                        report["skipped"].append({
                            "sender_ip": key[0], "source_id": key[1],
                            "reason": "has_pending_or_buffer"})
                        continue
                    if st is not None and time.monotonic() < st.fail_cooldown_until:
                        report["skipped"].append({
                            "sender_ip": key[0], "source_id": key[1],
                            "reason": "write_failure_cooldown"})
                        continue
                    candidates.append(lane)

                if not candidates:
                    report["retained_over_cap"] = len(self.m.lanes) - cap
                    report["reason"] = "no_spillable_lane"
                    log.warning(
                        "resident lane cap %s exceeded by %s but no lane is "
                        "spillable (pending/buffered or failing); ledgers retained",
                        cap, report["retained_over_cap"])
                    break

                victim = min(
                    candidates,
                    key=lambda l: (l.last_activity_at, l.sender_ip, l.source_id),
                )
                outcome = await self.spill_key(victim.key(), reason="cap")
                if outcome.status == SPILL_STATUS_SPILLED:
                    report["evicted"].append(outcome.as_dict())
                    continue

                report["failed"].append(outcome.as_dict())
                report["retained_over_cap"] = len(self.m.lanes) - cap
                report["reason"] = outcome.status or "spill_failed"
                log.warning("cap eviction stopped after %s: %s",
                            outcome.key, outcome.error)
                break

            report["resident_after"] = len(self.m.lanes)
            report["spilled_after"] = len(self.m.spilled)
            report["counts"] = self.counts()
            if report["reason"] is None:
                report["reason"] = "ok" if not report["evicted"] else "evicted"
            self.m.last_eviction = report
            return report
        except Exception as exc:  # noqa: BLE001 - the sweep must survive
            log.exception("eviction run failed")
            report["reason"] = f"eviction_error: {type(exc).__name__}: {exc}"
            report["counts"] = self.counts()
            return report
        finally:
            self._evict_running = False
