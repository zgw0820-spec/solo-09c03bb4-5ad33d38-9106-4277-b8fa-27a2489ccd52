"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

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


settings = Settings()
