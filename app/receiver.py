"""Asyncio UDP transport for real NetFlow v9 datagrams."""

from __future__ import annotations

import asyncio
import logging
from typing import Optional

from .lanes import LaneManager

log = logging.getLogger("netflow.udp")


class NetFlowUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, manager: LaneManager) -> None:
        self.manager = manager
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore[override]
        self.transport = transport
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                log.info("NetFlow v9 UDP listener bound on %s", sock.getsockname())
            except OSError:
                log.info("NetFlow v9 UDP listener started")
        else:
            log.info("NetFlow v9 UDP listener started")

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        sender_ip = addr[0] if isinstance(addr, tuple) else str(addr)
        try:
            result = self.manager.ingest_datagram(sender_ip, data)
            if not result.get("ok", True):
                log.debug("rejected datagram from %s: %s", sender_ip, result.get("error"))
        except Exception:  # noqa: BLE001 - a bad datagram must never kill the socket
            log.exception("unexpected ingestion failure from %s", sender_ip)
            self.manager.parse_errors_total += 1

    def error_received(self, exc: Exception) -> None:  # type: ignore[override]
        log.warning("UDP transport error: %s", exc)


async def start_udp(manager: LaneManager, host: str, port: int):
    loop = asyncio.get_running_loop()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: NetFlowUDPProtocol(manager),
        local_addr=(host, port),
    )
    return transport


async def sweep_loop(manager: LaneManager, interval_seconds: float) -> None:
    """Periodically expire gap waits, seal timed-out gaps and enforce the
    resident-ledger cap by spilling eligible quiet lanes to disk."""
    while True:
        await asyncio.sleep(max(0.01, interval_seconds))
        try:
            events = manager.tick()
            for ev in events:
                log.warning(
                    "sealed gap lane=%s/%s reason=%s sequences=%s count=%s",
                    ev.get("sender_ip"),
                    ev.get("source_id"),
                    ev.get("reason"),
                    ev.get("sequences"),
                    ev.get("count"),
                )
        except Exception:  # noqa: BLE001
            log.exception("gap sweep failed")
        try:
            report = await manager.spill.evict_if_needed()
            if report.get("ran") and report.get("evicted"):
                log.info(
                    "resident cap eviction spilled %s lane(s): %s (counts=%s)",
                    len(report["evicted"]),
                    [f"{e['sender_ip']}/{e['source_id']}" for e in report["evicted"]],
                    report.get("counts"),
                )
            elif report.get("ran") and report.get("reason") in (
                "no_spillable_lane", "write_failed", "retained_busy", "cancelled_reset"
            ):
                log.warning(
                    "resident cap over limit but no spill completed: reason=%s retained_over_cap=%s errors=%s",
                    report.get("reason"), report.get("retained_over_cap"),
                    [f.get("error") for f in report.get("failed", [])],
                )
        except Exception:  # noqa: BLE001
            log.exception("spill eviction sweep failed")
