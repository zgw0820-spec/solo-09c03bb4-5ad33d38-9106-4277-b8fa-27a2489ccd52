"""FastAPI application: interface byte queries, gap lists, sample sender."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import simulator
from .config import settings
from .lanes import LaneConfig, LaneManager
from .receiver import start_udp, sweep_loop
from .spill import SpillStore, SpillUnavailable

log = logging.getLogger("netflow.api")


class LaneConfigRequest(BaseModel):
    sender_ip: str = Field(..., min_length=1, max_length=128)
    source_id: int = Field(..., ge=0, le=0xFFFFFFFF)
    gap_timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=86_400)
    max_buffer_packets: Optional[int] = Field(default=None, ge=1, le=100_000)
    on_buffer_full: Optional[str] = Field(default=None)


class ResetRequest(BaseModel):
    sender_ip: Optional[str] = None
    source_id: Optional[int] = Field(default=None, ge=0, le=0xFFFFFFFF)


class SpillEvictRequest(BaseModel):
    # Runtime cap override; also updates the manager's configured cap.
    max_resident_lanes: Optional[int] = Field(default=None, ge=0, le=10_000_000)


class ScenarioRequest(BaseModel):
    scenario: str = "loss"
    target_host: str = "127.0.0.1"
    target_port: int = Field(default=9995, ge=1, le=65535)
    source_id: Optional[int] = Field(default=None, ge=0, le=0xFFFFFFFF)
    if_index: int = Field(default=10, ge=0, le=0xFFFFFFFF)
    byte_size: int = Field(default=1000, ge=0, le=(1 << 64) - 1)
    gap_timeout_seconds: Optional[float] = Field(default=None, gt=0.05, le=86_400)
    max_buffer_packets: Optional[int] = Field(default=None, ge=1, le=100_000)
    on_buffer_full: Optional[str] = Field(default=None)
    settle: bool = True
    settle_timeout_seconds: float = Field(default=8.0, gt=0.0, le=60.0)


def create_app(manager: Optional[LaneManager] = None) -> FastAPI:
    if manager is None:
        spill_dir, managed_dir = settings.resolved_spill_dir()
        spill_store = SpillStore(
            spill_dir,
            slow_write_seconds=settings.spill_slow_write_ms / 1000.0,
            slow_read_seconds=settings.spill_slow_read_ms / 1000.0,
            fail_writes=settings.spill_fail_writes,
            fail_reads=settings.spill_fail_reads,
            manage_directory=managed_dir,
        )
        mgr = LaneManager(
            default_config=settings.default_lane_config(),
            list_cap=settings.list_cap,
            max_resident_lanes=settings.max_resident_lanes,
            spill_store=spill_store,
        )
    else:
        mgr = manager

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.manager = mgr
        mgr.spill.on_startup()
        transport = await start_udp(mgr, settings.udp_host, settings.udp_port)
        sweep_task = asyncio.create_task(
            sweep_loop(mgr, settings.sweep_interval_seconds),
            name="gap-sweep",
        )
        log.info(
            "NetFlow v9 reconciler ready: HTTP %s:%s, UDP %s:%s, "
            "resident cap=%s spill_dir=%s",
            settings.http_host, settings.http_port, settings.udp_host, settings.udp_port,
            mgr.max_resident_lanes,
            mgr.spill_store.dir if mgr.spill_store is not None else "disabled",
        )
        try:
            yield
        finally:
            sweep_task.cancel()
            try:
                await sweep_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            transport.close()
            mgr.spill.close()

    app = FastAPI(
        title="NetFlow v9 接口流量核对",
        description=(
            "接收真实 NetFlow v9 UDP 报文，按发送方 IP + Source ID 分路，"
            "按包序去重解码、缺号限时封存、缓存上限策略、接口确认字节查询与样例发送。"
        ),
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.manager = mgr

    # ------------------------------------------------------------------
    # basic
    # ------------------------------------------------------------------
    @app.get("/", tags=["meta"])
    async def root() -> Dict[str, Any]:
        return {
            "service": "netflow-v9-interface-reconciler",
            "docs": "/docs",
            "health": "/api/health",
            "interfaces": "/api/interfaces",
            "lists": "/api/lists",
            "state": "/api/state",
            "spill_status": "/api/spill/status",
            "spill_evict": "POST /api/spill/evict",
            "scenarios": "/api/simulate/scenarios",
            "send_scenario": "POST /api/simulate/scenario",
        }

    @app.get("/api/health", tags=["meta"])
    async def health() -> Dict[str, Any]:
        counts = mgr.residency_counts()
        return {
            "status": "ok",
            "udp_listen": f"{settings.udp_host}:{settings.udp_port}",
            "http_listen": f"{settings.http_host}:{settings.http_port}",
            # lane_count stays the resident count for backwards compatibility.
            "lane_count": counts["resident"],
            "resident_lane_count": counts["resident"],
            "spilled_lane_count": counts["spilled"],
            "unavailable_lane_count": counts["unavailable"],
            "total_lane_count": counts["total"],
            "max_resident_lanes": mgr.max_resident_lanes,
            "datagrams_total": mgr.datagrams_total,
            "parse_errors_total": mgr.parse_errors_total,
        }

    @app.get("/api/config", tags=["config"])
    async def get_config() -> Dict[str, Any]:
        return {
            "defaults": settings.default_lane_config().as_dict(),
            "sweep_interval_seconds": settings.sweep_interval_seconds,
            "list_cap": settings.list_cap,
            "resident_cap": {
                "max_resident_lanes": mgr.max_resident_lanes,
                "spill_dir": str(mgr.spill_store.dir) if mgr.spill_store is not None else None,
                "spill_slow_write_ms": settings.spill_slow_write_ms,
                "spill_slow_read_ms": settings.spill_slow_read_ms,
                "spill_fail_writes": settings.spill_fail_writes,
                "spill_fail_reads": settings.spill_fail_reads,
            },
        }

    # ------------------------------------------------------------------
    # lane configuration / inspection
    # ------------------------------------------------------------------
    @app.put("/api/lanes/config", tags=["lanes"])
    async def put_lane_config(req: LaneConfigRequest) -> Dict[str, Any]:
        changes: Dict[str, Any] = {}
        if req.gap_timeout_seconds is not None:
            changes["gap_timeout_seconds"] = req.gap_timeout_seconds
        if req.max_buffer_packets is not None:
            changes["max_buffer_packets"] = req.max_buffer_packets
        if req.on_buffer_full is not None:
            if req.on_buffer_full not in ("seal_early", "drop_excess"):
                raise HTTPException(400, "on_buffer_full must be 'seal_early' or 'drop_excess'")
            changes["on_buffer_full"] = req.on_buffer_full
        try:
            lane = await mgr.configure_lane_async(req.sender_ip, req.source_id, **changes)
            lane.config.validate()
        except SpillUnavailable as exc:
            raise HTTPException(503, f"lane {req.sender_ip}:{req.source_id} unavailable: {exc}") from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True, "lane": lane.snapshot(),
                "residency": "resident" if mgr.get_lane(req.sender_ip, req.source_id) is lane else "spilled"}

    @app.get("/api/lanes", tags=["lanes"])
    async def list_lanes() -> Dict[str, Any]:
        return {"lanes": mgr.all_snapshots(), "global": {
            "datagrams_total": mgr.datagrams_total,
            "parse_errors_total": mgr.parse_errors_total,
            "lane_count": len(mgr.lanes),
            **mgr.residency_counts(),
            "max_resident_lanes": mgr.max_resident_lanes,
        }}

    @app.get("/api/lanes/{sender_ip}/{source_id}", tags=["lanes"])
    async def get_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        snap, status = mgr.lane_view(sender_ip, source_id)
        if status == 404:
            raise HTTPException(404, f"lane {sender_ip}:{source_id} not found")
        if status == 503:
            raise HTTPException(
                503,
                detail={"error": "spilled ledger is unreadable; lane reported unavailable",
                        "sender_ip": sender_ip, "source_id": source_id,
                        "reason": (snap or {}).get("error")},
            )
        return snap  # type: ignore[return-value]

    @app.delete("/api/lanes/{sender_ip}/{source_id}", tags=["lanes"])
    async def delete_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        removed = await mgr.reset_key_async(sender_ip, source_id)
        return {"ok": True, "removed": removed}

    @app.post("/api/reset", tags=["lanes"])
    async def reset(req: Optional[ResetRequest] = None) -> Dict[str, Any]:
        if req is not None and req.sender_ip is not None and req.source_id is not None:
            count = 1 if await mgr.reset_key_async(req.sender_ip, req.source_id) else 0
        else:
            count = await mgr.reset_all_async()
        return {"ok": True, "lanes_reset": count, "counts": mgr.residency_counts()}

    # ------------------------------------------------------------------
    # resident-cap / spill-to-disk control
    # ------------------------------------------------------------------
    @app.get("/api/spill/status", tags=["spill"])
    async def spill_status() -> Dict[str, Any]:
        return mgr.spill.status_report()

    @app.post("/api/spill/evict", tags=["spill"])
    async def spill_evict(req: Optional[SpillEvictRequest] = None) -> Dict[str, Any]:
        cap = req.max_resident_lanes if req is not None and req.max_resident_lanes is not None else None
        if cap is not None:
            mgr.max_resident_lanes = cap
        report = await mgr.spill.evict_if_needed(cap=cap)
        return {"ok": True, "report": report, "counts": mgr.residency_counts()}

    @app.post("/api/lanes/{sender_ip}/{source_id}/spill", tags=["spill"])
    async def spill_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        key = (sender_ip, source_id)
        if mgr.get_lane(sender_ip, source_id) is None and key not in mgr.spilled:
            raise HTTPException(404, f"lane {sender_ip}:{source_id} not found")
        outcome = await mgr.spill.spill_key(key, reason="manual")
        http_status = 200
        if outcome.status == "not_eligible":
            http_status = 409
        elif outcome.status == "write_failed":
            http_status = 507  # Insufficient Storage: disk write failed, ledger retained
        elif outcome.status == "disabled":
            http_status = 503
        return JSONResponse(
            status_code=http_status,
            content={"ok": outcome.status == "spilled", "outcome": outcome.as_dict(),
                     "counts": mgr.residency_counts()},
        )

    @app.post("/api/lanes/{sender_ip}/{source_id}/load", tags=["spill"])
    async def load_lane(sender_ip: str, source_id: int) -> Dict[str, Any]:
        key = (sender_ip, source_id)
        if key not in mgr.spilled and mgr.get_lane(sender_ip, source_id) is None:
            raise HTTPException(404, f"spilled lane {sender_ip}:{source_id} not found")
        try:
            lane = await mgr.spill.load_key(key)
        except SpillUnavailable as exc:
            raise HTTPException(503, f"lane {sender_ip}:{source_id} unavailable: {exc}") from exc
        except KeyError as exc:
            raise HTTPException(404, f"spilled lane {sender_ip}:{source_id} not found") from exc
        return {"ok": True, "lane": lane.snapshot(), "counts": mgr.residency_counts()}

    # ------------------------------------------------------------------
    # accounting views
    # ------------------------------------------------------------------
    @app.get("/api/interfaces", tags=["accounting"])
    async def interfaces() -> Dict[str, Any]:
        return mgr.interfaces_snapshot()

    @app.get("/api/interfaces/{if_index}", tags=["accounting"])
    async def interface_by_index(if_index: int) -> Dict[str, Any]:
        snap = mgr.interfaces_snapshot()
        per_lane = [d for d in snap["interfaces"] if d["if_index"] == if_index]
        if not per_lane:
            raise HTTPException(404, f"no confirmed bytes for interface index {if_index}")
        return {
            "if_index": if_index,
            "confirmed_bytes_total": snap["total_confirmed_bytes_by_if_index"].get(if_index, 0),
            "per_lane": per_lane,
        }

    @app.get("/api/lists", tags=["accounting"])
    async def lists() -> Dict[str, Any]:
        return mgr.lists_snapshot()

    @app.get("/api/state", tags=["accounting"])
    async def state() -> Dict[str, Any]:
        return mgr.state_snapshot()

    # ------------------------------------------------------------------
    # real-UDP sample scenarios
    # ------------------------------------------------------------------
    @app.get("/api/simulate/scenarios", tags=["simulate"])
    async def list_scenarios() -> Dict[str, Any]:
        return {"scenarios": simulator.catalog(), "choices": list(simulator.SCENARIO_CHOICES)}

    @app.post("/api/simulate/scenario", tags=["simulate"])
    async def run_scenario(req: ScenarioRequest) -> Dict[str, Any]:
        if req.scenario not in simulator.SCENARIO_BUILDERS:
            raise HTTPException(
                400,
                f"unknown scenario {req.scenario!r}; choices: {list(simulator.SCENARIO_CHOICES)}",
            )
        if req.on_buffer_full is not None and req.on_buffer_full not in ("seal_early", "drop_excess"):
            raise HTTPException(400, "on_buffer_full must be 'seal_early' or 'drop_excess'")

        sid = req.source_id if req.source_id is not None else random.randint(10_000, 999_999)
        try:
            plan = simulator.build_scenario(
                req.scenario,
                source_id=sid,
                if_index=req.if_index,
                byte_size=req.byte_size,
            )
        except (ValueError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc

        # Scenario-specific lane config, overridden by explicit request.
        config_changes: Dict[str, Any] = dict(plan.config)
        for field_name in ("gap_timeout_seconds", "max_buffer_packets", "on_buffer_full"):
            value = getattr(req, field_name)
            if value is not None:
                config_changes[field_name] = value
        try:
            LaneConfig(**config_changes).validate()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

        # The receiver keys lanes by the UDP peer address. The sender runs
        # in this same process, so discover the source IP the kernel will
        # use for the target and pre-create the lane with the scenario config.
        sender_ip = await asyncio.to_thread(
            simulator.detect_source_ip, req.target_host, req.target_port
        )
        lane = await mgr.configure_lane_async(sender_ip, sid, **config_changes)

        # Send real datagrams from a worker thread (scenarios include sleeps).
        send_report = await asyncio.to_thread(
            simulator.send_plan, plan, req.target_host, req.target_port
        )

        settled = False
        settle_elapsed: Optional[float] = None
        if req.settle:
            timeout = float(plan.settle.get("timeout_seconds", req.settle_timeout_seconds))
            started = time.monotonic()
            deadline = started + timeout
            while time.monotonic() < deadline:
                snap = lane.snapshot()
                if simulator.plan_is_settled(plan, snap):
                    settled = True
                    settle_elapsed = round(time.monotonic() - started, 3)
                    break
                await asyncio.sleep(0.05)
            if settle_elapsed is None:
                settle_elapsed = round(time.monotonic() - started, 3)
        final_snap = lane.snapshot()

        # Give the sweep/processing a tiny extra moment if not settled so
        # the returned snapshot is as fresh as possible.
        if not settled:
            await asyncio.sleep(0.1)
            final_snap = lane.snapshot()

        final_snap["residency"] = (
            "resident" if mgr.get_lane(sender_ip, sid) is lane else "spilled"
        )

        return {
            "ok": True,
            "scenario": plan.name,
            "title": plan.title,
            "description": plan.description,
            "lane_key": {"sender_ip": sender_ip, "source_id": sid},
            "config": config_changes,
            "sent": send_report,
            "settled": settled,
            "settle_elapsed_seconds": settle_elapsed,
            "expectations": plan.expectations,
            "plan": plan.to_dict(),
            "lane": final_snap,
        }

    return app


app = create_app()
