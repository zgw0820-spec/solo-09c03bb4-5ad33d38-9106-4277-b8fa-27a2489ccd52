"""Real NetFlow v9 sample generator and scenario sender.

Every scenario builds genuine NetFlow v9 UDP payloads with
:mod:`app.netflow9` and sends them over a normal UDP socket, so the
receiver exercises the same parse/order/seal path as production
exporters. Scenarios deliberately produce out-of-order delivery, exact
duplicates and packet loss.
"""

from __future__ import annotations

import random
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import netflow9 as nf

DEFAULT_IF_INDEX = 10
DEFAULT_BYTE_SIZE = 1000
DEFAULT_TEMPLATE_ID = nf.DEFAULT_TEMPLATE_ID


@dataclass
class Step:
    seq: int
    label: str
    packet: bytes
    delay_before: float = 0.0


@dataclass
class ScenarioPlan:
    name: str
    title: str
    description: str
    source_id: int
    config: Dict[str, Any]
    steps: List[Step] = field(default_factory=list)
    settle: Dict[str, Any] = field(default_factory=dict)
    expectations: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "source_id": self.source_id,
            "config": self.config,
            "settle": self.settle,
            "expectations": self.expectations,
            "steps": [
                {"index": i, "seq": s.seq, "label": s.label,
                 "delay_before": s.delay_before, "bytes": len(s.packet)}
                for i, s in enumerate(self.steps)
            ],
        }


def detect_source_ip(target_host: str, target_port: int) -> str:
    """Best-effort local source IP used to reach the target."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            sock.connect((target_host, target_port))
            return sock.getsockname()[0]
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def send_plan(plan: ScenarioPlan, target_host: str, target_port: int) -> Dict[str, Any]:
    """Send every step over UDP with the planned inter-step delays."""
    import time

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    sent: List[Dict[str, Any]] = []
    try:
        for i, step in enumerate(plan.steps):
            if step.delay_before:
                time.sleep(step.delay_before)
            sock.sendto(step.packet, (target_host, target_port))
            sent.append({
                "index": i,
                "seq": step.seq,
                "label": step.label,
                "bytes": len(step.packet),
                "delay_before": step.delay_before,
            })
    finally:
        sock.close()
    return {"target": f"{target_host}:{target_port}", "datagrams_sent": len(sent), "steps": sent}


def plan_is_settled(plan: ScenarioPlan, snap: Dict[str, Any]) -> bool:
    """Polling predicate used by the API to wait for the expected outcome."""
    kind = plan.settle.get("kind", "drained")
    if kind == "drained":
        return snap.get("buffer_size", 0) == 0 and not snap.get("gap_active", False)
    if kind == "sealed_seq":
        wanted = plan.settle.get("sequences", [])
        sealed = set(snap.get("sealed_sequences", []))
        return all(seq in sealed for seq in wanted) and not snap.get("gap_active", False)
    if kind == "dropped_count":
        return len(snap.get("dropped_sequences", [])) >= int(plan.settle.get("count", 0))
    if kind == "unmetered_seq":
        wanted = plan.settle.get("sequences", [])
        unm = set(snap.get("unmetered_sequences", []))
        return all(seq in unm for seq in wanted)
    return True


# ---------------------------------------------------------------------------
# Scenario builders
# ---------------------------------------------------------------------------

def _template_step(seq: int, source_id: int, template_id: int,
                   fields, label: str = "template", delay: float = 0.0) -> Step:
    pkt = nf.build_template_packet(
        seq=seq, source_id=source_id, template_id=template_id, fields=fields
    )
    return Step(seq=seq, label=label, packet=pkt, delay_before=delay)


def _data_step(seq: int, source_id: int, if_index: int, byte_size: int,
               template_id: int, fields, label: str = "data", delay: float = 0.0,
               records: Optional[List[Dict[int, int]]] = None) -> Step:
    recs = records if records is not None else [
        {nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}
    ]
    pkt = nf.build_data_packet(
        seq=seq, source_id=source_id, records=recs,
        template_id=template_id, fields=fields,
    )
    return Step(seq=seq, label=label, packet=pkt, delay_before=delay)


def _new_source_id(source_id: Optional[int]) -> int:
    if source_id is not None:
        return int(source_id) & 0xFFFFFFFF
    return random.randint(10_000, 999_999)


def build_ordered(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                  byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields, delay=0.0)]
    for seq in range(2, 7):  # data seqs 2..6, five packets
        steps.append(_data_step(seq, sid, if_index, byte_size,
                                DEFAULT_TEMPLATE_ID, fields, delay=0.03))
    return ScenarioPlan(
        name="ordered",
        title="正常顺序上报",
        description="模板包 seq=1，随后 5 个顺序数据包含入接口与入站字节。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": 5 * byte_size,
            "sealed_sequences": [], "dropped_sequences": [],
            "unmetered_sequences": [], "duplicate_sequences": [],
        },
    )


def build_duplicate(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                    byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    d2 = _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05)
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        d2,
        Step(seq=2, label="duplicate-of-seq2", packet=d2.packet, delay_before=0.08),
        _data_step(3, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="duplicate",
        title="重复报文去重",
        description="seq=2 的数据报原样重发一次；接收方按包序去重，字节只计一次。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": 4 * byte_size,
            "duplicate_sequences": [2],
            "sealed_sequences": [], "dropped_sequences": [], "unmetered_sequences": [],
        },
    )


def build_reorder(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                  byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [_template_step(1, sid, DEFAULT_TEMPLATE_ID, fields)]
    # Send the future packets first, then the missing-in-order seq 2.
    for seq in range(3, 7):
        steps.append(_data_step(seq, sid, if_index, byte_size,
                                DEFAULT_TEMPLATE_ID, fields, delay=0.03))
    steps.append(_data_step(2, sid, if_index, byte_size,
                           DEFAULT_TEMPLATE_ID, fields, delay=0.8))
    return ScenarioPlan(
        name="reorder",
        title="乱序到达后按序释放",
        description="发送顺序为 1,3,4,5,6，等待 0.8s 后补发 seq=2；在补包时限内齐套，全部计量。",
        source_id=sid,
        config={"gap_timeout_seconds": 3.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained", "timeout_seconds": 6.0},
        expectations={
            "confirmed_bytes": 5 * byte_size,
            "pending_sequences": [], "sealed_sequences": [],
            "dropped_sequences": [], "unmetered_sequences": [],
        },
    )


def build_loss(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
               byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 is deliberately never sent (packet loss).
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="loss",
        title="丢包超时封存（旧模板）",
        description=(
            "seq=3 丢失，后续 4/5/6 使用缺口之前的模板。时限到后封存 3；"
            "按规则缺口之后只认排在缺口之后的模板，因此 4/5/6 记入因缺模板未计量，"
            "只有 seq=2 的字节被确认。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [4, 5, 6],
            "dropped_sequences": [],
        },
    )


def build_loss_refresh(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                       byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 lost; seq=4 re-advertises the same template AFTER the gap.
        _template_step(4, sid, DEFAULT_TEMPLATE_ID, fields,
                       label="template-refresh-after-gap", delay=0.05),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="loss_refresh",
        title="丢包后重发模板并恢复计量",
        description=(
            "seq=3 丢失；缺口之后的 seq=4 重新下发模板，seq=5/6 因而可被计量。"
            "封存 [3]，确认字节为 seq=2/5/6 之和。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": 3 * byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [], "dropped_sequences": [],
        },
    )


def build_missing_template(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        # First packet is data referencing template 256 which was never seen.
        _data_step(1, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields,
                   label="data-before-template", delay=0.05),
        _template_step(2, sid, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _data_step(3, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
    ]
    return ScenarioPlan(
        name="missing_template",
        title="模板到达前的数据未计量",
        description="lane 的第一个包就是数据且无模板，seq=1 记入因缺模板未计量；模板在 seq=2 到达后 seq=3 正常计量。",
        source_id=sid,
        config={"gap_timeout_seconds": 2.0, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "drained"},
        expectations={
            "confirmed_bytes": byte_size,
            "unmetered_sequences": [1],
            "sealed_sequences": [], "dropped_sequences": [],
        },
    )


def build_buffer_full_drop(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 missing; 4/5/6 fill the cap of 3 staged packets.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        # Buffer full: excess arrivals are dropped and their seqs recorded.
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(8, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="buffer_full_drop",
        title="缓存满后丢弃超额包并记序号",
        description=(
            "暂存上限设为 3、策略 drop_excess：seq=4/5/6 占满缓存，seq=7/8 被主动丢弃并记录；"
            "缺口 seq=3 仍在待补。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 30.0, "max_buffer_packets": 3,
                "on_buffer_full": "drop_excess"},
        steps=steps,
        settle={"kind": "dropped_count", "count": 2, "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "pending_sequences": [3],
            "dropped_sequences": [7, 8],
            "sealed_sequences": [],
        },
    )


def build_buffer_full_seal(source_id: Optional[int] = None, *,
                           if_index: int = DEFAULT_IF_INDEX,
                           byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        # seq=3 missing; 4/5/6 fill the cap of 3; seq=7 triggers early seal.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(5, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
    ]
    return ScenarioPlan(
        name="buffer_full_seal",
        title="缓存满提前封存",
        description=(
            "暂存上限设为 3、策略 seal_early：seq=7 到达时缓存已满，立即封存缺口 seq=3 并释放 "
            "4/5/6/7。因这些包只持有缺口之前的模板，按规则计入因缺模板未计量。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 30.0, "max_buffer_packets": 3,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": byte_size,
            "sealed_sequences": [3],
            "unmetered_sequences": [4, 5, 6, 7],
            "dropped_sequences": [],
        },
    )


def build_mixed(source_id: Optional[int] = None, *, if_index: int = DEFAULT_IF_INDEX,
                byte_size: int = DEFAULT_BYTE_SIZE, **_: Any) -> ScenarioPlan:
    sid = _new_source_id(source_id)
    fields = nf.DEFAULT_TEMPLATE_FIELDS
    d2 = _data_step(2, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05)
    steps = [
        _template_step(1, sid, DEFAULT_TEMPLATE_ID, fields),
        d2,
        Step(seq=2, label="duplicate-of-seq2", packet=d2.packet, delay_before=0.08),
        # seq=3 lost.
        _data_step(4, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.05),
        _template_step(5, sid, DEFAULT_TEMPLATE_ID, fields,
                       label="template-refresh-after-gap", delay=0.05),
        _data_step(6, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
        _data_step(7, sid, if_index, byte_size, DEFAULT_TEMPLATE_ID, fields, delay=0.03),
    ]
    return ScenarioPlan(
        name="mixed",
        title="混合样例：去重+丢包+封存+模板恢复",
        description=(
            "seq=2 重复一次；seq=3 丢失后超时封存；seq=4 使用旧模板未计量；"
            "seq=5 在缺口后重发模板；seq=6/7 恢复计量。"
        ),
        source_id=sid,
        config={"gap_timeout_seconds": 0.7, "max_buffer_packets": 64,
                "on_buffer_full": "seal_early"},
        steps=steps,
        settle={"kind": "sealed_seq", "sequences": [3], "timeout_seconds": 8.0},
        expectations={
            "confirmed_bytes": 3 * byte_size,
            "duplicate_sequences": [2],
            "sealed_sequences": [3],
            "unmetered_sequences": [4],
            "dropped_sequences": [],
        },
    )


SCENARIO_BUILDERS: Dict[str, Any] = {
    "ordered": build_ordered,
    "duplicate": build_duplicate,
    "reorder": build_reorder,
    "loss": build_loss,
    "loss_refresh": build_loss_refresh,
    "missing_template": build_missing_template,
    "buffer_full_drop": build_buffer_full_drop,
    "buffer_full_seal": build_buffer_full_seal,
    "mixed": build_mixed,
}

SCENARIO_CHOICES = tuple(SCENARIO_BUILDERS.keys())


def build_scenario(name: str, source_id: Optional[int] = None, **kwargs: Any) -> ScenarioPlan:
    if name not in SCENARIO_BUILDERS:
        raise KeyError(f"unknown scenario {name!r}; choose from {SCENARIO_CHOICES}")
    return SCENARIO_BUILDERS[name](source_id, **kwargs)


def catalog() -> List[Dict[str, Any]]:
    out = []
    for name, builder in SCENARIO_BUILDERS.items():
        plan = builder(source_id=1)
        out.append({
            "name": name,
            "title": plan.title,
            "description": plan.description,
            "default_config": plan.config,
            "expectations": plan.expectations,
            "step_count": len(plan.steps),
        })
    return out
