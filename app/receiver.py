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
    """Periodically expire gap waits and seal timed-out gaps."""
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
