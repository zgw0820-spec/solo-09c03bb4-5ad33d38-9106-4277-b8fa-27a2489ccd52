"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from .lanes import VALID_POLICIES, LaneConfig


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    http_host: str = os.getenv("HTTP_HOST", "0.0.0.0")
    http_port: int = _int("HTTP_PORT", 8000)
    udp_host: str = os.getenv("UDP_HOST", "0.0.0.0")
    udp_port: int = _int("UDP_PORT", 9995)
    gap_timeout_seconds: float = _float("GAP_TIMEOUT_SECONDS", 2.0)
    max_buffer_packets: int = _int("MAX_BUFFER_PACKETS", 64)
    buffer_full_policy: str = os.getenv("BUFFER_FULL_POLICY", "seal_early")
    sweep_interval_seconds: float = _float("SWEEP_INTERVAL_MS", "50") / 1000.0
    list_cap: int = _int("LIST_CAP", 5000)

    # --- resident ledger cap + spill-to-disk (process-local) -------------
    #: Maximum number of fully resident lane ledgers. 0 = unlimited
    #: (the original behaviour; spill endpoints stay usable manually).
    max_resident_lanes: int = _int("MAX_RESIDENT_LANES", 0)
    #: Directory for spilled ledger JSON. Empty => a fresh per-process
    #: directory under the system temp area (process-local by construction).
    spill_dir: str = os.getenv("SPILL_DIR", "")
    #: Test/demo knobs: inject delay (ms) into spill file writes/reads so
    #: concurrency during slow disk I/O can be exercised deterministically.
    spill_slow_write_ms: int = _int("SPILL_SLOW_WRITE_MS", 0)
    spill_slow_read_ms: int = _int("SPILL_SLOW_READ_MS", 0)
    #: Fault injection: make every spill write/read fail (demo + tests).
    spill_fail_writes: bool = _bool("SPILL_FAIL_WRITES", False)
    spill_fail_reads: bool = _bool("SPILL_FAIL_READS", False)

    def default_lane_config(self) -> LaneConfig:
        policy = self.buffer_full_policy
        if policy not in VALID_POLICIES:
            policy = "seal_early"
        cfg = LaneConfig(
            gap_timeout_seconds=self.gap_timeout_seconds,
            max_buffer_packets=self.max_buffer_packets,
            on_buffer_full=policy,
        )
        cfg.validate()
        return cfg

    def resolved_spill_dir(self) -> tuple[Path, bool]:
        """Return ``(directory, managed)``.

        A configured directory is used as-is (the operator owns it); an
        empty setting yields a unique per-process run directory that the
        spill controller removes on shutdown.
        """
        raw = self.spill_dir.strip()
        if raw:
            return Path(raw), False
        path = Path(tempfile.gettempdir()) / "netflow-v9-spill" / (
            f"run-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        return path, True


settings = Settings()
