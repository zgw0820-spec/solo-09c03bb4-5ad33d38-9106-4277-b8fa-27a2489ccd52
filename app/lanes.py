"""Per-(sender IP, Source ID) lanes: ordering, gap sealing, accounting.

Semantic contract implemented here (also described in README):

1. Datagrams are demultiplexed by the UDP peer IP *and* the v9 header
   ``Source ID``. Sequence numbers are tracked per lane; device restart
   and 32-bit sequence wrap are deliberately out of scope.
2. Same sequence number = duplicate: it is counted once and never
   decoded/accounted twice.
3. Packets are released for decoding strictly in sequence order.
   Out-of-order packets wait in a bounded reorder buffer.
4. A template learned in packet ``s`` is effective from packet ``s``
   onward (template flowsets inside a packet are ingested before its
   data flowsets).
5. A missing sequence opens a gap wait. After ``gap_timeout_seconds``
   the gap is sealed: the never-arrived sequence numbers are recorded as
   ``sealed`` and the buffered backlog is released. When the buffer hits
   ``max_buffer_packets`` the lane may either seal early
   (``seal_early``) or drop the excess arriving packet and record its
   sequence (``drop_excess``).
6. A sealed gap is never recomputed: a packet whose sequence arrives
   after its gap was sealed goes to ``late_sequences`` and contributes
   no bytes.
7. After a sealed gap, data packets only accept templates whose
   defining packet is after the seal boundary. Data that cannot be
   metered for lack of an accepted template is recorded in
   ``unmetered_sequences`` with a machine-readable reason.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import netflow9 as nf
from .netflow9 import (
    DataFlowset,
    FieldSpec,
    Packet,
    TemplateDef,
    TemplateFlowset,
    decode_data_body,
)
from .spill import SpillController, SpillStore, SpilledRecord

log = logging.getLogger("netflow.lanes")

POLICY_SEAL_EARLY = "seal_early"
POLICY_DROP_EXCESS = "drop_excess"
VALID_POLICIES = (POLICY_SEAL_EARLY, POLICY_DROP_EXCESS)

LIST_CAP = 5000
#: Never materialise a missing range larger than this in one pass.
RANGE_WALK_LIMIT = 200_000


@dataclass
class LaneConfig:
    gap_timeout_seconds: float = 2.0
    max_buffer_packets: int = 64
    on_buffer_full: str = POLICY_SEAL_EARLY

    def validate(self) -> None:
        if not (0.05 <= self.gap_timeout_seconds <= 86_400):
            raise ValueError("gap_timeout_seconds must be between 0.05 and 86400")
        if not (1 <= self.max_buffer_packets <= 100_000):
            raise ValueError("max_buffer_packets must be between 1 and 100000")
        if self.on_buffer_full not in VALID_POLICIES:
            raise ValueError(f"on_buffer_full must be one of {VALID_POLICIES}")

    def update(self, **changes: Any) -> None:
        for key, value in changes.items():
            if value is None:
                continue
            if not hasattr(self, key):
                raise ValueError(f"unknown lane config field: {key}")
            setattr(self, key, value)
        self.validate()

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TemplateState:
    template_id: int
    fields: Tuple[FieldSpec, ...]
    birth_seq: int
    learned_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "birth_seq": self.birth_seq,
            "fields": [
                {"type": f.type, "name": f.name, "length": f.length}
                for f in self.fields
            ],
        }


@dataclass
class InterfaceAccount:
    sender_ip: str
    source_id: int
    if_index: int
    confirmed_bytes: int = 0
    confirmed_packets: int = 0
    record_count: int = 0
    packet_count: int = 0
    last_seq: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StoredPacket:
    seq: int
    packet: Packet
    received_at: float


class Lane:
    def __init__(
        self,
        sender_ip: str,
        source_id: int,
        config: LaneConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        list_cap: int = LIST_CAP,
        created_at: Optional[float] = None,
    ) -> None:
        self.sender_ip = sender_ip
        self.source_id = source_id
        self.config = config
        self._clock = clock
        self.list_cap = list_cap
        now = clock() if created_at is None else created_at
        self.created_at = now
        self.last_activity_at = now

        #: Monotonic mutation version used by the spill commit CAS: every
        #: ingestion / seal / config change bumps it so a slow disk dump can
        #: detect that the ledger advanced while bytes were being written.
        self.revision = 0

        # Sequence ledger. ``next_seq`` is the smallest sequence that has
        # not yet reached a final disposition.
        self.has_baseline = False
        self.first_seq: Optional[int] = None
        self.next_seq = 0
        #: Every sequence number for which a parseable datagram arrived.
        self.seen_seqs: set[int] = set()

        #: Out-of-order packets waiting for their turn, keyed by seq.
        self.buffer: Dict[int, StoredPacket] = {}

        #: Active gap wait.
        self.gap_deadline: Optional[float] = None

        # Disposition lists exposed by the API.
        self.sealed_sequences: List[int] = []
        self.sealed_set: set[int] = set()
        #: Compressed sealed intervals (inclusive) for huge gaps.
        self.sealed_intervals: List[Tuple[int, int]] = []
        self.sealed_ranges: List[List[int]] = []
        self.sealed_truncated = False

        self.dropped_sequences: List[int] = []
        self.dropped_set: set[int] = set()
        self.dropped_truncated = False

        self.unmetered_sequences: List[int] = []
        self.unmetered_set: set[int] = set()
        self.unmetered_reasons: Dict[int, str] = {}
        self.unmetered_truncated = False

        self.duplicate_sequences: List[int] = []
        self.duplicate_count = 0
        self.duplicate_truncated = False

        self.late_sequences: List[int] = []
        self.late_count = 0
        self.late_truncated = False

        # Template registry and accounting.
        self.templates: Dict[int, TemplateState] = {}
        self.interfaces: Dict[int, InterfaceAccount] = {}

        #: Highest sealed sequence boundary from the latest seal episode.
        self.seal_boundary: Optional[int] = None
        self.seal_count = 0
        self.last_seal: Optional[Dict[str, Any]] = None

        self.counters: Dict[str, int] = {
            "datagrams": 0,
            "in_order_packets": 0,
            "buffered_packets": 0,
            "metered_packets": 0,
            "unmetered_packets": 0,
            "sealed_gaps": 0,
            "sealed_sequences": 0,
            "dropped_packets": 0,
            "late_packets": 0,
            "duplicates": 0,
            "parse_errors": 0,
        }

        self.events: Deque[Dict[str, Any]] = deque(maxlen=200)

    # ------------------------------------------------------------------
    # small helpers
    # ------------------------------------------------------------------
    def key(self) -> Tuple[str, int]:
        return (self.sender_ip, self.source_id)

    def _now(self) -> float:
        return self._clock()

    def _event(self, kind: str, **payload: Any) -> None:
        entry = {"at": self._now(), "kind": kind, **payload}
        self.events.append(entry)
        log.info("lane %s/%s %s %s", self.sender_ip, self.source_id, kind, payload)

    def _append_seq(self, bucket: List[int], seq: int, flag_name: str) -> None:
        if len(bucket) < self.list_cap:
            bucket.append(seq)
        else:
            setattr(self, flag_name, True)

    # ------------------------------------------------------------------
    # ingestion entry point
    # ------------------------------------------------------------------
    def ingest(self, pkt: Packet, now: Optional[float] = None) -> Dict[str, Any]:
        now = self._now() if now is None else now
        self.last_activity_at = now
        self.revision += 1
        self.counters["datagrams"] += 1
        s = pkt.seq

        # 1) Dedup by sequence number.
        if s in self.seen_seqs:
            self.duplicate_count += 1
            self.counters["duplicates"] += 1
            self._append_seq(self.duplicate_sequences, s, "duplicate_truncated")
            self._event("duplicate", seq=s)
            return {"disposition": "duplicate", "seq": s}

        # 2) First packet anchors the sequence baseline (no assumption
        #    that the exporter starts at 1).
        if not self.has_baseline:
            self.has_baseline = True
            self.first_seq = s
            self.next_seq = s
            self.seen_seqs.add(s)
            self._process_in_order(pkt, now)
            self.next_seq += 1
            self._advance(now)
            self._reconcile_gap(now)
            return {"disposition": "in_order_first", "seq": s}

        # 3) A seq below next_seq that we have never seen can only be a
        #    late arrival of a previously sealed gap.
        if s < self.next_seq:
            self.seen_seqs.add(s)
            self.late_count += 1
            self.counters["late_packets"] += 1
            self._append_seq(self.late_sequences, s, "late_truncated")
            self._event("late_after_seal", seq=s, next_seq=self.next_seq)
            return {"disposition": "late_after_seal", "seq": s}

        # 4) The expected next packet: decode immediately and drain.
        if s == self.next_seq:
            self.seen_seqs.add(s)
            self._process_in_order(pkt, now)
            self.next_seq += 1
            self._advance(now)
            self._reconcile_gap(now)
            return {"disposition": "in_order", "seq": s}

        # 5) s > next_seq: out-of-order. Buffer or apply overflow policy.
        if len(self.buffer) >= self.config.max_buffer_packets:
            if self.config.on_buffer_full == POLICY_DROP_EXCESS:
                self.seen_seqs.add(s)
                self.dropped_set.add(s)
                self.counters["dropped_packets"] += 1
                self._append_seq(self.dropped_sequences, s, "dropped_truncated")
                self._event(
                    "drop_excess",
                    seq=s,
                    reason="buffer_full",
                    buffer_size=len(self.buffer),
                    cap=self.config.max_buffer_packets,
                )
                self._ensure_gap_deadline(now)
                return {"disposition": "dropped", "seq": s}

            # seal_early: seal the current gap, release the old backlog,
            # then insert the triggering packet and release it in turn.
            seal_event = self.seal_gap(reason="buffer_full", now=now)
            self.seen_seqs.add(s)
            self.buffer[s] = StoredPacket(seq=s, packet=pkt, received_at=now)
            self.counters["buffered_packets"] += 1
            self._advance(now)
            self._reconcile_gap(now)
            return {
                "disposition": "sealed_early",
                "seq": s,
                "seal": seal_event,
            }

        self.seen_seqs.add(s)
        self.buffer[s] = StoredPacket(seq=s, packet=pkt, received_at=now)
        self.counters["buffered_packets"] += 1
        self._ensure_gap_deadline(now)
        return {"disposition": "buffered", "seq": s}

    # ------------------------------------------------------------------
    # ordered processing
    # ------------------------------------------------------------------
    def _process_in_order(self, pkt: Packet, now: float) -> None:
        s = pkt.seq
        self.counters["in_order_packets"] += 1

        # Templates in this packet take effect from this packet on.
        # Ingest all template flowsets first so a template and data
        # flowset in the same datagram can be used together.
        for fs in pkt.flowsets:
            if isinstance(fs, TemplateFlowset):
                for tpl in fs.templates:
                    self.templates[tpl.template_id] = TemplateState(
                        template_id=tpl.template_id,
                        fields=tuple(tpl.fields),
                        birth_seq=s,
                        learned_at=now,
                    )
                    self._event(
                        "template_learned",
                        seq=s,
                        template_id=tpl.template_id,
                        fields=[(f.type, f.length) for f in tpl.fields],
                    )

        packet_metered = False
        for fs in pkt.flowsets:
            if not isinstance(fs, DataFlowset):
                continue
            if self._decode_data_flowset(fs, s):
                packet_metered = True

        if packet_metered:
            self.counters["metered_packets"] += 1

    def _decode_data_flowset(self, fs: DataFlowset, seq: int) -> bool:
        """Decode one data flowset; return True when bytes were confirmed."""
        tpl = self.templates.get(fs.template_id)
        if tpl is None:
            self._mark_unmetered(
                seq,
                f"no_template_for_id_{fs.template_id}",
                template_id=fs.template_id,
            )
            return False

        if not self._template_accepted_after_gap(tpl, seq):
            self._mark_unmetered(
                seq,
                "template_before_sealed_gap",
                template_id=tpl.template_id,
                birth_seq=tpl.birth_seq,
                seal_boundary=self.seal_boundary,
            )
            return False

        field_types = set(tpl.fields and [f.type for f in tpl.fields] or [])
        if nf.FIELD_INPUT_SNMP not in field_types or nf.FIELD_IN_BYTES not in field_types:
            self._mark_unmetered(
                seq,
                "template_missing_input_if_or_in_bytes",
                template_id=tpl.template_id,
                field_types=sorted(field_types),
            )
            return False

        try:
            records = decode_data_body(fs.body, TemplateDef(
                template_id=tpl.template_id, fields=list(tpl.fields)
            ))
        except nf.NetFlowParseError as exc:
            self._mark_unmetered(seq, f"decode_error:{exc}", template_id=fs.template_id)
            return False

        if not records:
            self._mark_unmetered(seq, "empty_data_flowset", template_id=fs.template_id)
            return False

        accounted = False
        for rec in records:
            if_index = rec.get(nf.FIELD_INPUT_SNMP)
            in_bytes = rec.get(nf.FIELD_IN_BYTES, 0)
            if if_index is None:
                self._mark_unmetered(seq, "record_without_input_interface")
                continue
            acct = self.interfaces.get(if_index)
            if acct is None:
                acct = InterfaceAccount(
                    sender_ip=self.sender_ip,
                    source_id=self.source_id,
                    if_index=if_index,
                )
                self.interfaces[if_index] = acct
            acct.confirmed_bytes += in_bytes
            acct.record_count += 1
            acct.packet_count += 1
            acct.last_seq = seq
            if nf.FIELD_IN_PKTS in rec:
                acct.confirmed_packets += rec[nf.FIELD_IN_PKTS]
            accounted = True
        return accounted

    def _template_accepted_after_gap(self, tpl: TemplateState, packet_seq: int) -> bool:
        """The post-seal template rule.

        Before any seal every learned template is valid (it was learned
        at or before the packet being decoded). After a sealed gap, only
        templates defined in a packet strictly after the seal boundary
        are trusted for subsequent data.
        """
        if self.seal_boundary is None:
            return True
        return tpl.birth_seq > self.seal_boundary

    def _mark_unmetered(self, seq: int, reason: str, **extra: Any) -> None:
        if seq not in self.unmetered_set:
            self.unmetered_set.add(seq)
            self.counters["unmetered_packets"] += 1
            self._append_seq(self.unmetered_sequences, seq, "unmetered_truncated")
        self.unmetered_reasons[str(seq)] = reason
        self._event("unmetered", seq=seq, reason=reason, **extra)

    # ------------------------------------------------------------------
    # reorder drain / gap timer / sealing
    # ------------------------------------------------------------------
    def _is_sealed(self, seq: int) -> bool:
        if seq in self.sealed_set:
            return True
        return any(lo <= seq <= hi for lo, hi in self.sealed_intervals)

    def _advance(self, now: float) -> None:
        """Release buffered packets in order, skipping resolved seqs."""
        while True:
            if self.next_seq in self.buffer:
                stored = self.buffer.pop(self.next_seq)
                self._process_in_order(stored.packet, now)
                self.next_seq += 1
            elif self.next_seq in self.dropped_set or self._is_sealed(self.next_seq):
                # Already dispositioned (actively dropped or sealed).
                self.next_seq += 1
            else:
                break

    def _ensure_gap_deadline(self, now: float) -> None:
        if self.gap_deadline is None and self.buffer:
            self.gap_deadline = now + self.config.gap_timeout_seconds

    def _reconcile_gap(self, now: float) -> None:
        """Update the active-gap state after an ordered release."""
        if not self.buffer:
            self.gap_deadline = None
            return
        # A hole remains: (re)arm a wait for this new blocking hole.
        self.gap_deadline = now + self.config.gap_timeout_seconds

    def current_pending(self) -> Tuple[List[int], bool]:
        """Sequence numbers currently missing inside the evidenced window."""
        if not self.buffer:
            return [], False
        hi = max(self.buffer)
        lo = self.next_seq
        if hi - lo > RANGE_WALK_LIMIT:
            # Compressed response; callers can inspect sealed_ranges-style
            # intervals if needed. This never happens for normal samples.
            return [], True
        pending: List[int] = []
        truncated = False
        for m in range(lo, hi + 1):
            if m not in self.seen_seqs:
                if len(pending) < self.list_cap:
                    pending.append(m)
                else:
                    truncated = True
                    break
        return pending, truncated

    def on_timeout(self, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        now = self._now() if now is None else now
        if self.gap_deadline is None or now < self.gap_deadline:
            return None
        return self.seal_gap(reason="timeout", now=now)

    def seal_gap(self, reason: str, now: Optional[float] = None) -> Dict[str, Any]:
        """Seal all currently missing seqs in the reorder window.

        The window spans ``[next_seq, max(buffer)]``. Any integer in it
        that has no arrived datagram is declared sealed. The whole
        backlog is then released in order (sealed/dropped holes skipped).
        """
        now = self._now() if now is None else now
        if not self.buffer:
            self.gap_deadline = None
            return {"reason": reason, "sequences": [], "at": now, "count": 0}

        self.revision += 1
        lo = self.next_seq
        hi = max(self.buffer)

        sealed_now: List[int] = []
        compressed = False
        if hi - lo <= RANGE_WALK_LIMIT:
            for m in range(lo, hi + 1):
                if m not in self.seen_seqs:
                    sealed_now.append(m)
                    self.sealed_set.add(m)
            if sealed_now:
                self.sealed_ranges.append([sealed_now[0], sealed_now[-1]])
        else:
            # Extremely large jump: keep a compressed interval instead
            # of enumerating hundreds of millions of sequence numbers.
            compressed = True
            self.sealed_intervals.append((lo, hi))
            self.sealed_ranges.append([lo, hi])
            self.sealed_truncated = True

        for seq in sealed_now:
            self._append_seq(self.sealed_sequences, seq, "sealed_truncated")

        self.counters["sealed_gaps"] += 1
        self.counters["sealed_sequences"] += len(sealed_now)
        self.seal_count += 1
        # Highest sealed sequence marks the gap end; packets released
        # afterwards are "after the gap".
        self.seal_boundary = max(sealed_now) if sealed_now else hi

        self.gap_deadline = None

        event = {
            "at": now,
            "reason": reason,
            "sequences": list(sealed_now[: self.list_cap]),
            "count": len(sealed_now),
            "compressed": compressed,
            "boundary": self.seal_boundary,
        }
        self.last_seal = event
        self._event(
            "gap_sealed",
            reason=reason,
            sequences=list(sealed_now[: self.list_cap]),
            count=len(sealed_now),
            boundary=self.seal_boundary,
        )

        # Release the entire backlog in order.
        self._advance(now)
        if self.buffer:
            # Should only happen for keys beyond the sealed window, which
            # cannot occur because hi == max(buffer); keep the timer state
            # consistent anyway.
            self._reconcile_gap(now)
        else:
            self.gap_deadline = None
        return event

    # ------------------------------------------------------------------
    # snapshot
    # ------------------------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        pending, pending_truncated = self.current_pending()
        return {
            "sender_ip": self.sender_ip,
            "source_id": self.source_id,
            "key": f"{self.sender_ip}:{self.source_id}",
            "config": self.config.as_dict(),
            "created_at": self.created_at,
            "last_activity_at": self.last_activity_at,
            "first_seq": self.first_seq,
            "next_seq": self.next_seq,
            "seal_boundary": self.seal_boundary,
            "buffer_size": len(self.buffer),
            "buffer_sequences": sorted(self.buffer.keys())[: self.list_cap],
            "gap_active": self.gap_deadline is not None,
            "gap_deadline": self.gap_deadline,
            "gap_timeout_seconds": self.config.gap_timeout_seconds,
            "counters": dict(self.counters),
            "pending_sequences": pending,
            "pending_truncated": pending_truncated,
            "sealed_sequences": list(self.sealed_sequences),
            "sealed_ranges": [list(r) for r in self.sealed_ranges],
            "sealed_truncated": self.sealed_truncated,
            "dropped_sequences": list(self.dropped_sequences),
            "dropped_truncated": self.dropped_truncated,
            "unmetered_sequences": list(self.unmetered_sequences),
            "unmetered_reasons": dict(self.unmetered_reasons),
            "unmetered_truncated": self.unmetered_truncated,
            "duplicate_sequences": list(self.duplicate_sequences),
            "duplicate_count": self.duplicate_count,
            "duplicate_truncated": self.duplicate_truncated,
            "late_sequences": list(self.late_sequences),
            "late_count": self.late_count,
            "late_truncated": self.late_truncated,
            "templates": [t.to_dict() for t in self.templates.values()],
            "interfaces": [acct.to_dict() for acct in sorted(
                self.interfaces.values(), key=lambda a: a.if_index
            )],
            "last_seal": self.last_seal,
            "recent_events": list(self.events)[-30:],
        }


class LaneManager:
    """Owns all lanes keyed by ``(sender_ip, source_id)``."""

    def __init__(
        self,
        default_config: Optional[LaneConfig] = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        list_cap: int = LIST_CAP,
        max_resident_lanes: int = 0,
        spill_store: Optional[SpillStore] = None,
    ) -> None:
        self.default_config = default_config or LaneConfig()
        self.default_config.validate()
        self._clock = clock
        self.list_cap = list_cap
        #: Configurable cap on resident ledgers. 0 (default) disables
        #: automatic eviction so the original in-memory behaviour is intact.
        self.max_resident_lanes = max(0, int(max_resident_lanes))
        #: Ledgers successfully spilled to disk, keyed by lane key. The
        #: record carries a cached snapshot for read-only queries.
        self.spilled: Dict[Tuple[str, int], SpilledRecord] = {}
        self.spill_store = spill_store
        self.spill = SpillController(self, spill_store)
        self.last_eviction: Optional[Dict[str, Any]] = None
        self.lanes: Dict[Tuple[str, int], Lane] = {}
        self.datagrams_total = 0
        self.parse_errors_total = 0
        self.events: Deque[Dict[str, Any]] = deque(maxlen=500)

    def residency_counts(self) -> Dict[str, int]:
        """Actual resident / spilled / unavailable lane counts."""
        return self.spill.counts()

    @staticmethod
    def key(sender_ip: str, source_id: int) -> Tuple[str, int]:
        return (sender_ip, source_id)

    def get_lane(self, sender_ip: str, source_id: int) -> Optional[Lane]:
        return self.lanes.get(self.key(sender_ip, source_id))

    def configure_lane(self, sender_ip: str, source_id: int, **changes: Any) -> Lane:
        lane = self.get_lane(sender_ip, source_id)
        if lane is None:
            cfg = LaneConfig(**self.default_config.as_dict())
            cfg.update(**changes)
            lane = Lane(
                sender_ip,
                source_id,
                cfg,
                clock=self._clock,
                list_cap=self.list_cap,
            )
            lane.revision = 1
            self.lanes[self.key(sender_ip, source_id)] = lane
            self.events.append({
                "at": self._clock(),
                "kind": "lane_configured",
                "key": [sender_ip, source_id],
                "config": cfg.as_dict(),
            })
        else:
            lane.config.update(**changes)
            lane.revision += 1
        return lane

    async def configure_lane_async(self, sender_ip: str, source_id: int,
                                   **changes: Any) -> Lane:
        """Config entry point that also serves spilled/loading keys.

        A resident lane is updated immediately (original logic, call order).
        A spilled key is loaded first with the change queued FIFO behind any
        packets already waiting, so config modifications are never lost or
        applied out of order.
        """
        key = self.key(sender_ip, source_id)
        if key in self.lanes or key not in self.spilled:
            return self.configure_lane(sender_ip, source_id, **changes)
        return await self.spill.apply_config(key, changes)

    def remove_lane(self, sender_ip: str, source_id: int) -> bool:
        key = self.key(sender_ip, source_id)
        existed = self.lanes.pop(key, None) is not None
        had_spilled = key in self.spilled
        # Coordinate with an in-flight spill/load and delete any spilled
        # copy so a reset ledger can never be revived from disk.
        self.spill.on_key_removed(key)
        return existed or had_spilled

    async def reset_key_async(self, sender_ip: str, source_id: int) -> bool:
        key = self.key(sender_ip, source_id)
        if key in self.lanes:
            # Resident (including a lane whose spill write is in flight):
            # reset through the original synchronous path immediately; the
            # spill commit CAS aborts the stale write.
            return self.remove_lane(sender_ip, source_id)
        if key in self.spilled or any(
            st.load_task is not None or st.spill_task is not None
            for st in [self.spill.states.get(key)] if st is not None
        ):
            return await self.spill.submit_reset(key)
        return self.remove_lane(sender_ip, source_id)

    def reset(self, sender_ip: Optional[str] = None, source_id: Optional[int] = None) -> int:
        if sender_ip is not None and source_id is not None:
            return 1 if self.remove_lane(sender_ip, source_id) else 0
        count = len(self.lanes) + len(self.spilled)
        for key in list(self.lanes.keys()):
            self.lanes.pop(key, None)
            self.spill.on_key_removed(key)
        for key in list(self.spilled.keys()):
            self.spill.on_key_removed(key)
        # Neutralise any in-flight load/spill tasks for keys that vanished.
        for st in self.spill.states.values():
            st.generation += 1
            st.mailbox.clear()
        return count

    async def reset_all_async(self) -> int:
        return self.reset()

    def ingest_datagram(self, sender_ip: str, data: bytes) -> Dict[str, Any]:
        self.datagrams_total += 1
        try:
            pkt = nf.parse_packet(data)
        except nf.NetFlowParseError as exc:
            self.parse_errors_total += 1
            self.events.append({
                "at": self._clock(),
                "kind": "parse_error",
                "sender_ip": sender_ip,
                "error": str(exc),
            })
            log.warning("NetFlow parse error from %s: %s", sender_ip, exc)
            return {"ok": False, "error": str(exc), "sender_ip": sender_ip}

        lane = self.get_lane(sender_ip, pkt.source_id)
        if lane is None and self.key(sender_ip, pkt.source_id) in self.spilled:
            # Ledger is on disk (or its last read failed). Queue the parsed
            # datagram for the FIFO load-and-drain path; never create a new
            # ledger for a key whose spilled copy exists.
            result = self.spill.submit_packet(self.key(sender_ip, pkt.source_id), pkt)
            result["ok"] = True
            result["sender_ip"] = sender_ip
            result["source_id"] = pkt.source_id
            return result

        if lane is None:
            lane = Lane(
                sender_ip,
                pkt.source_id,
                LaneConfig(**self.default_config.as_dict()),
                clock=self._clock,
                list_cap=self.list_cap,
            )
            self.lanes[self.key(sender_ip, pkt.source_id)] = lane

        result = lane.ingest(pkt)
        result["ok"] = True
        result["sender_ip"] = sender_ip
        result["source_id"] = pkt.source_id
        return result

    def tick(self) -> List[Dict[str, Any]]:
        """Run gap-timeout sweeps. Returns seal events fired."""
        fired: List[Dict[str, Any]] = []
        for lane in list(self.lanes.values()):
            event = lane.on_timeout()
            if event is not None:
                fired.append({
                    "sender_ip": lane.sender_ip,
                    "source_id": lane.source_id,
                    **event,
                })
        return fired

    def lane_view(self, sender_ip: str, source_id: int) -> Tuple[Optional[Dict[str, Any]], int]:
        """Read-only single-lane view.

        Querying never loads a spilled ledger: a spilled key is served from
        the snapshot cached at spill time. Returns ``(snapshot, http_status)``
        where status is 200/404/503.
        """
        key = self.key(sender_ip, source_id)
        lane = self.lanes.get(key)
        if lane is not None:
            snap = lane.snapshot()
            snap["residency"] = "resident"
            return snap, 200
        rec = self.spilled.get(key)
        if rec is not None:
            if rec.load_error:
                return {
                    "sender_ip": sender_ip,
                    "source_id": source_id,
                    "key": f"{sender_ip}:{source_id}",
                    "residency": "unavailable",
                    "error": rec.load_error,
                    "spill": rec.info(),
                }, 503
            snap = dict(rec.snapshot)
            snap["residency"] = "spilled"
            snap["spill_info"] = rec.info()
            return snap, 200
        return None, 404

    def all_snapshots(self) -> List[Dict[str, Any]]:
        """Every lane: resident live snapshots plus spilled cached ones.

        Spilled ledgers are reported from their spill-time snapshot; this
        never reads disk and never loads a lane resident.
        """
        views: List[Tuple[str, int, Dict[str, Any]]] = []
        for lane in self.lanes.values():
            snap = lane.snapshot()
            snap["residency"] = "resident"
            views.append((lane.sender_ip, lane.source_id, snap))
        for key, rec in self.spilled.items():
            if rec.load_error:
                snap = {
                    "sender_ip": key[0],
                    "source_id": key[1],
                    "key": f"{key[0]}:{key[1]}",
                    "residency": "unavailable",
                    "error": rec.load_error,
                    "spill_info": rec.info(),
                }
            else:
                snap = dict(rec.snapshot)
                snap["residency"] = "spilled"
                snap["spill_info"] = rec.info()
            views.append((key[0], key[1], snap))
        return [snap for _ip, _sid, snap in sorted(views, key=lambda v: (v[0], v[1]))]

    def interfaces_snapshot(self) -> Dict[str, Any]:
        """Per-interface accounts across resident *and* spilled lanes.

        Spilled accounts come from the cached spill snapshot only; the
        spilled ledgers are never batch-loaded back into memory.
        """
        per_lane: List[Dict[str, Any]] = []
        totals: Dict[int, int] = {}

        def _add(d: Dict[str, Any], residency: str) -> None:
            d = dict(d)
            d["residency"] = residency
            per_lane.append(d)
            if_index = int(d["if_index"])
            totals[if_index] = totals.get(if_index, 0) + int(d.get("confirmed_bytes", 0))

        for lane in self.lanes.values():
            for acct in lane.interfaces.values():
                _add(acct.to_dict(), "resident")
        for rec in self.spilled.values():
            if rec.load_error:
                continue
            for acct in rec.snapshot.get("interfaces", []):
                _add(acct, "spilled")
        return {
            "interfaces": sorted(per_lane, key=lambda d: (d["sender_ip"], d["source_id"], d["if_index"])),
            "total_confirmed_bytes_by_if_index": dict(sorted(totals.items())),
            "residency_counts": self.residency_counts(),
        }

    def lists_snapshot(self) -> Dict[str, Any]:
        list_names = (
            "pending_sequences",
            "sealed_sequences",
            "dropped_sequences",
            "unmetered_sequences",
            "duplicate_sequences",
            "late_sequences",
        )
        lanes = []
        merged_attributed: Dict[str, List[Dict[str, Any]]] = {name: [] for name in list_names}

        def _absorb(sender_ip: str, source_id: int, snap: Dict[str, Any], residency: str,
                    extra: Optional[Dict[str, Any]] = None) -> None:
            entry: Dict[str, Any] = {
                "sender_ip": sender_ip,
                "source_id": source_id,
                "key": snap.get("key", f"{sender_ip}:{source_id}"),
                "residency": residency,
                **{name: snap.get(name, []) for name in list_names},
                "unmetered_reasons": snap.get("unmetered_reasons", {}),
            }
            if extra:
                entry.update(extra)
            lanes.append(entry)
            for name in list_names:
                merged_attributed[name].extend(
                    {"sender_ip": sender_ip, "source_id": source_id, "seq": s}
                    for s in snap.get(name, [])
                )

        for lane in self.lanes.values():
            _absorb(lane.sender_ip, lane.source_id, lane.snapshot(), "resident")
        for key, rec in self.spilled.items():
            if rec.load_error:
                _absorb(key[0], key[1], {}, "unavailable",
                        extra={"error": rec.load_error})
            else:
                _absorb(key[0], key[1], rec.snapshot, "spilled",
                        extra={"spill_info": rec.info()})
        return {"lanes": lanes, "merged": merged_attributed}

    def state_snapshot(self) -> Dict[str, Any]:
        return {
            "global": {
                "datagrams_total": self.datagrams_total,
                "parse_errors_total": self.parse_errors_total,
                "lane_count": len(self.lanes),
                "default_config": self.default_config.as_dict(),
                **self.residency_counts(),
                "max_resident_lanes": self.max_resident_lanes,
                "spill": self.spill.status_report(),
            },
            "lanes": self.all_snapshots(),
            "interfaces": self.interfaces_snapshot(),
            "lists": self.lists_snapshot(),
        }
