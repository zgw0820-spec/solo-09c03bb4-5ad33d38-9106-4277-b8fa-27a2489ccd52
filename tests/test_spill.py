"""Tests for the resident-ledger cap + spill-to-disk controller.

These are deterministic, stdlib-only async tests (real thread-pool disk
I/O against a temp directory; slow/fault stores exercise the concurrency
windows). They verify the ordering and continuity contract:

* spill serialises the whole ledger and releases resident memory;
* queries/aggregations report spilled lanes without loading them;
* cap eviction picks LRU eligible lanes and reports retention reasons;
* write failure / no-eligible lanes keep the original ledger;
* packets and config changes during a slow spill land in the final ledger;
* reset during a slow spill cancels the write and the old ledger never
  revives;
* packets queued during a slow load are drained FIFO and the original
  template / seq ledger / byte totals are restored;
* unreadable spill files mark the lane unavailable and never create a
  fresh ledger.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from app import netflow9 as nf
from app.lanes import LaneConfig, LaneManager
from app.spill import (
    SPILL_STATUS_CANCELLED_RESET,
    SPILL_STATUS_SPILLED,
    SPILL_STATUS_WRITE_FAILED,
    SpillStore,
)

IP = "127.0.0.1"


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def tpl(seq: int, sid: int, template_id: int = 256) -> bytes:
    return nf.build_template_packet(seq=seq, source_id=sid, template_id=template_id)


def data(seq: int, sid: int, byte_size: int = 1000, if_index: int = 10) -> bytes:
    return nf.build_data_packet(
        seq=seq, source_id=sid,
        records=[{nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}],
    )


def make_manager(tmp: Path, *, cap: int = 0, slow_write: float = 0.0,
                 slow_read: float = 0.0, fail_writes: bool = False,
                 fail_reads: bool = False, clock: FakeClock | None = None,
                 gap_timeout: float = 30.0) -> tuple[LaneManager, SpillStore, FakeClock]:
    clk = clock or FakeClock()
    store = SpillStore(
        tmp / "spill",
        slow_write_seconds=slow_write,
        slow_read_seconds=slow_read,
        fail_writes=fail_writes,
        fail_reads=fail_reads,
    )
    mgr = LaneManager(
        LaneConfig(gap_timeout_seconds=gap_timeout, max_buffer_packets=64),
        clock=clk,
        max_resident_lanes=cap,
        spill_store=store,
    )
    return mgr, store, clk


async def settle() -> None:
    # Let scheduled loader tasks run.
    for _ in range(5):
        await asyncio.sleep(0.02)


class SpillContinuityTests(unittest.IsolatedAsyncioTestCase):
    async def test_spill_preserves_ledger_and_continues_after_reload(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, store, _clk = make_manager(Path(td))
            key = (IP, 1001)
            mgr.configure_lane(IP, 1001)
            mgr.ingest_datagram(IP, tpl(1, 1001))
            mgr.ingest_datagram(IP, data(2, 1001, byte_size=1000))
            mgr.ingest_datagram(IP, data(3, 1001, byte_size=250))
            lane = mgr.get_lane(IP, 1001)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 1250)
            self.assertEqual(lane.next_seq, 4)

            outcome = await mgr.spill.spill_key(key, reason="test")
            self.assertEqual(outcome.status, SPILL_STATUS_SPILLED, outcome)
            self.assertIsNone(mgr.get_lane(IP, 1001))
            self.assertIn(key, mgr.spilled)
            self.assertTrue(store.final_path(key).exists())
            counts = mgr.residency_counts()
            self.assertEqual(counts["resident"], 0)
            self.assertEqual(counts["spilled"], 1)

            # A continuation datagram for the spilled key triggers load and
            # is processed against the restored ledger (seq 4, +500).
            mgr.ingest_datagram(IP, data(4, 1001, byte_size=500))
            await mgr.spill.wait_for_key(key, timeout=5)

            lane = mgr.get_lane(IP, 1001)
            self.assertIsNotNone(lane, "lane must be resident again after load")
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 1750)
            self.assertEqual(lane.next_seq, 5)
            self.assertEqual(lane.first_seq, 1)
            # Original template registry survives with its birth sequence.
            self.assertEqual(set(lane.templates), {256})
            self.assertEqual(lane.templates[256].birth_seq, 1)
            self.assertEqual([(f.type, f.length) for f in lane.templates[256].fields],
                             [(10, 4), (0, 8)])
            # Sequence ledger / counters continue, no new baseline.
            self.assertEqual(lane.counters["datagrams"], 4)
            self.assertEqual(lane.seen_seqs, {1, 2, 3, 4})
            self.assertNotIn(key, mgr.spilled)
            self.assertEqual(mgr.spill.stats["loaded"], 1)

    async def test_queries_and_aggregations_do_not_load_spilled_lane(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, _store, _clk = make_manager(Path(td))
            key = (IP, 1002)
            mgr.configure_lane(IP, 1002)
            mgr.ingest_datagram(IP, tpl(1, 1002))
            mgr.ingest_datagram(IP, data(2, 1002, byte_size=1000))
            await mgr.spill.spill_key(key)

            snapshots = mgr.all_snapshots()
            self.assertEqual(len(snapshots), 1)
            self.assertEqual(snapshots[0]["residency"], "spilled")
            self.assertEqual(snapshots[0]["interfaces"][0]["confirmed_bytes"], 1000)

            iface = mgr.interfaces_snapshot()
            self.assertEqual(iface["total_confirmed_bytes_by_if_index"], {10: 1000})
            self.assertEqual(iface["interfaces"][0]["residency"], "spilled")

            lists = mgr.lists_snapshot()
            self.assertEqual(lists["lanes"][0]["residency"], "spilled")
            self.assertEqual(lists["merged"]["sealed_sequences"], [])

            state = mgr.state_snapshot()
            self.assertEqual(state["global"]["spilled"], 1)

            view, status = mgr.lane_view(IP, 1002)
            self.assertEqual(status, 200)
            self.assertEqual(view["residency"], "spilled")  # type: ignore[index]

            # Repeated reads and aggregate queries must not bring it back.
            mgr.all_snapshots()
            mgr.interfaces_snapshot()
            mgr.lists_snapshot()
            mgr.lane_view(IP, 1002)
            self.assertIn(key, mgr.spilled)
            self.assertIsNone(mgr.get_lane(IP, 1002))
            self.assertEqual(mgr.spill.stats["loaded"], 0)

            status_report = mgr.spill.status_report()
            self.assertEqual(status_report["counts"]["spilled"], 1)
            self.assertEqual(status_report["spilled_lanes"][0]["source_id"], 1002)

    async def test_cap_eviction_picks_least_recently_active_eligible(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            clk = FakeClock()
            mgr, store, _ = make_manager(Path(td), cap=2, clock=clk)
            for sid in (201, 202, 203):
                mgr.configure_lane(IP, sid)
                mgr.ingest_datagram(IP, tpl(1, sid))
                mgr.ingest_datagram(IP, data(2, sid, byte_size=100))
                clk.advance(10)

            report = await mgr.spill.evict_if_needed()
            self.assertTrue(report["ran"])
            self.assertEqual(report["reason"], "evicted")
            self.assertEqual(len(report["evicted"]), 1)
            self.assertEqual(report["evicted"][0]["source_id"], 201)
            self.assertEqual(set(mgr.lanes), {(IP, 202), (IP, 203)})
            self.assertIn((IP, 201), mgr.spilled)
            self.assertTrue(store.final_path((IP, 201)).exists())
            self.assertEqual(mgr.residency_counts()["resident"], 2)

            # Under cap now: another run does nothing.
            report2 = await mgr.spill.evict_if_needed()
            self.assertEqual(report2["reason"], "ok")
            self.assertEqual(report2["evicted"], [])

    async def test_cap_without_spillable_lane_retains_all_and_reports(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, _store, _clk = make_manager(Path(td), cap=1)
            for sid in (301, 302):
                mgr.configure_lane(IP, sid, gap_timeout_seconds=30.0)
                mgr.ingest_datagram(IP, tpl(1, sid))
                mgr.ingest_datagram(IP, data(2, sid))
                # seq 4 is ahead of next_seq=3 -> staged, gap active.
                mgr.ingest_datagram(IP, data(4, sid))
                lane = mgr.get_lane(IP, sid)
                self.assertEqual(len(lane.buffer), 1)
                self.assertIsNotNone(lane.gap_deadline)

            report = await mgr.spill.evict_if_needed()
            self.assertEqual(report["reason"], "no_spillable_lane")
            self.assertEqual(report["retained_over_cap"], 1)
            self.assertEqual(len(report["skipped"]), 2)
            self.assertEqual(len(mgr.lanes), 2)
            self.assertEqual(mgr.spilled, {})

    async def test_write_failure_keeps_original_ledger_and_reports_reason(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            tmp = Path(td)
            mgr, store, _clk = make_manager(tmp, fail_writes=True)
            key = (IP, 401)
            mgr.configure_lane(IP, 401)
            mgr.ingest_datagram(IP, tpl(1, 401))
            mgr.ingest_datagram(IP, data(2, 401, byte_size=4321))

            outcome = await mgr.spill.spill_key(key, reason="manual")
            self.assertEqual(outcome.status, SPILL_STATUS_WRITE_FAILED)
            self.assertIn("fault injected", outcome.error or "")
            # Original ledger untouched and still resident.
            lane = mgr.get_lane(IP, 401)
            self.assertIsNotNone(lane)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 4321)
            self.assertEqual(mgr.spilled, {})
            self.assertEqual(mgr.spill.stats["spill_failed"], 1)

            # A directory path that is actually a regular file also fails
            # cleanly (the docker write-failure demo uses this shape).
            blocker = tmp / "blocker-file"
            blocker.write_text("i am a file, not a directory")
            bad_store = SpillStore(blocker)
            mgr2 = LaneManager(
                LaneConfig(), clock=FakeClock(), spill_store=bad_store,
            )
            mgr2.configure_lane(IP, 402)
            mgr2.ingest_datagram(IP, tpl(1, 402))
            mgr2.ingest_datagram(IP, data(2, 402))
            outcome2 = await mgr2.spill.spill_key((IP, 402))
            self.assertEqual(outcome2.status, SPILL_STATUS_WRITE_FAILED)
            self.assertIsNotNone(mgr2.get_lane(IP, 402))
            self.assertEqual(mgr2.spilled, {})

    async def test_packets_and_config_during_slow_spill_are_included(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, _store, _clk = make_manager(Path(td), slow_write=0.35)
            key = (IP, 501)
            mgr.configure_lane(IP, 501)
            mgr.ingest_datagram(IP, tpl(1, 501))
            mgr.ingest_datagram(IP, data(2, 501, byte_size=1000))
            mgr.ingest_datagram(IP, data(3, 501, byte_size=250))
            self.assertEqual(mgr.get_lane(IP, 501).interfaces[10].confirmed_bytes, 1250)

            task = asyncio.create_task(mgr.spill.spill_key(key, reason="cap"))
            await asyncio.sleep(0.18)  # inside the slow worker write

            # Packets keep being accounted by the live original lane while the
            # slow write is on disk...
            mgr.ingest_datagram(IP, data(4, 501, byte_size=2000))
            # ...and a config modification is applied to the same ledger.
            mgr.configure_lane(IP, 501, gap_timeout_seconds=5.0)

            outcome = await task
            self.assertEqual(outcome.status, SPILL_STATUS_SPILLED, outcome)
            self.assertGreaterEqual(outcome.attempts, 2,
                                    "a changed ledger must trigger a re-dump")
            rec = mgr.spilled[key]
            self.assertEqual(rec.snapshot["interfaces"][0]["confirmed_bytes"], 3250)
            self.assertEqual(rec.snapshot["config"]["gap_timeout_seconds"], 5.0)
            self.assertEqual(rec.snapshot["next_seq"], 5)

            # Post-spill continuation reloads and keeps accumulating.
            mgr.ingest_datagram(IP, data(5, 501, byte_size=777))
            await mgr.spill.wait_for_key(key, timeout=5)
            lane = mgr.get_lane(IP, 501)
            self.assertIsNotNone(lane)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 4027)
            self.assertEqual(lane.config.gap_timeout_seconds, 5.0)
            self.assertEqual(lane.next_seq, 6)
            self.assertEqual(lane.templates[256].birth_seq, 1)

    async def test_reset_during_slow_spill_cancels_and_old_ledger_no_revival(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, store, _clk = make_manager(Path(td), slow_write=0.35)
            key = (IP, 601)
            mgr.configure_lane(IP, 601)
            mgr.ingest_datagram(IP, tpl(1, 601))
            mgr.ingest_datagram(IP, data(2, 601, byte_size=1000))

            task = asyncio.create_task(mgr.spill.spill_key(key, reason="cap"))
            await asyncio.sleep(0.18)
            # Reset (DELETE / POST /api/reset single-key path) mid-write.
            removed = await mgr.reset_key_async(IP, 601)
            self.assertTrue(removed)

            outcome = await task
            self.assertEqual(outcome.status, SPILL_STATUS_CANCELLED_RESET, outcome)
            self.assertNotIn(key, mgr.spilled)
            self.assertIsNone(mgr.get_lane(IP, 601))
            self.assertFalse(store.final_path(key).exists())
            leftovers = list(store.dir.glob(".lane-601-*.tmp")) + list(store.dir.glob("*.tmp"))
            self.assertEqual(leftovers, [])

            # New reports from the same key start a brand-new baseline; the
            # old 1000 bytes must not resurrect.
            mgr.ingest_datagram(IP, tpl(100, 601))
            mgr.ingest_datagram(IP, data(101, 601, byte_size=1234))
            lane = mgr.get_lane(IP, 601)
            self.assertIsNotNone(lane)
            self.assertEqual(lane.first_seq, 100)
            self.assertEqual(lane.next_seq, 102)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 1234)
            self.assertNotIn(key, mgr.spilled)

    async def test_mailbox_fifo_drain_order_on_slow_load(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, _store, _clk = make_manager(Path(td), slow_read=0.35)
            key = (IP, 701)
            mgr.configure_lane(IP, 701)
            mgr.ingest_datagram(IP, tpl(1, 701))
            mgr.ingest_datagram(IP, data(2, 701, byte_size=1000))
            mgr.ingest_datagram(IP, data(3, 701, byte_size=250))
            await mgr.spill.spill_key(key)

            # Two datagrams arrive while the read is in its slow worker.
            mgr.ingest_datagram(IP, data(4, 701, byte_size=100))
            mgr.ingest_datagram(IP, data(5, 701, byte_size=200))
            st = mgr.spill.states[key]
            self.assertEqual(len(st.mailbox), 2)

            await mgr.spill.wait_for_key(key, timeout=5)
            lane = mgr.get_lane(IP, 701)
            self.assertIsNotNone(lane)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 1550)
            self.assertEqual(lane.interfaces[10].last_seq, 5)
            self.assertEqual(lane.next_seq, 6)
            self.assertEqual(lane.counters["datagrams"], 5)
            self.assertEqual(lane.unmetered_sequences, [])

    async def test_read_failure_marks_unavailable_and_never_opens_new_ledger(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, store, _clk = make_manager(Path(td))
            key = (IP, 801)
            mgr.configure_lane(IP, 801)
            mgr.ingest_datagram(IP, tpl(1, 801))
            mgr.ingest_datagram(IP, data(2, 801, byte_size=1000))
            await mgr.spill.spill_key(key)

            # Corrupt the durable document.
            store.final_path(key).write_text("{this is not valid json", encoding="utf-8")

            mgr.ingest_datagram(IP, data(3, 801, byte_size=999))
            await mgr.spill.wait_for_key(key, timeout=5)
            self.assertIsNone(mgr.get_lane(IP, 801))
            rec = mgr.spilled[key]
            self.assertTrue(rec.load_error)
            self.assertEqual(mgr.residency_counts()["unavailable"], 1)
            view, status = mgr.lane_view(IP, 801)
            self.assertEqual(status, 503)
            self.assertEqual(view["residency"], "unavailable")  # type: ignore[index]

            # Further traffic retries the read but must NOT create a fresh
            # in-memory ledger (that would open a new account).
            mgr.ingest_datagram(IP, data(4, 801, byte_size=999))
            await mgr.spill.wait_for_key(key, timeout=5)
            self.assertEqual(len(mgr.lanes), 0)
            self.assertIn(key, mgr.spilled)
            self.assertEqual(mgr.spill.stats["load_failed"], 2)

    async def test_reset_queued_during_load_applies_fifo_then_discards(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, store, _clk = make_manager(Path(td), slow_read=0.35)
            key = (IP, 901)
            mgr.configure_lane(IP, 901)
            mgr.ingest_datagram(IP, tpl(1, 901))
            mgr.ingest_datagram(IP, data(2, 901, byte_size=1000))
            await mgr.spill.spill_key(key)

            # A packet is queued first, then a reset; FIFO means the packet
            # is applied to the restored ledger before the reset tears it down.
            mgr.ingest_datagram(IP, data(3, 901, byte_size=100))
            reset_ok = await mgr.reset_key_async(IP, 901)
            self.assertTrue(reset_ok)
            await mgr.spill.wait_for_key(key, timeout=5)

            self.assertNotIn(key, mgr.lanes)
            self.assertNotIn(key, mgr.spilled)
            self.assertFalse(store.final_path(key).exists())

    async def test_reset_unavailable_corrupt_spill_discards_and_allows_fresh_lane(self):
        with tempfile.TemporaryDirectory(prefix="nf-spill-test-") as td:
            mgr, store, _clk = make_manager(Path(td))
            key = (IP, 811)
            mgr.configure_lane(IP, 811)
            mgr.ingest_datagram(IP, tpl(1, 811))
            mgr.ingest_datagram(IP, data(2, 811, byte_size=1000))
            await mgr.spill.spill_key(key)
            store.final_path(key).write_text("corrupt", encoding="utf-8")

            # A read fails -> unavailable, no resident lane.
            mgr.ingest_datagram(IP, data(3, 811, byte_size=5))
            await mgr.spill.wait_for_key(key, timeout=5)
            self.assertEqual(mgr.residency_counts()["unavailable"], 1)

            # Explicit reset must still clear the corrupt record/file and
            # must not raise (DELETE /api/lanes/{key} path).
            removed = await mgr.reset_key_async(IP, 811)
            self.assertTrue(removed)
            self.assertNotIn(key, mgr.spilled)
            self.assertFalse(store.final_path(key).exists())

            # Traffic after reset starts a fresh ledger with the new baseline.
            mgr.ingest_datagram(IP, tpl(200, 811))
            mgr.ingest_datagram(IP, data(201, 811, byte_size=42))
            lane = mgr.get_lane(IP, 811)
            self.assertIsNotNone(lane)
            self.assertEqual(lane.first_seq, 200)
            self.assertEqual(lane.interfaces[10].confirmed_bytes, 42)

    async def test_disabled_store_is_a_noop_with_reports(self):
        mgr = LaneManager(LaneConfig(), clock=FakeClock())
        self.assertIsNone(mgr.spill_store)
        outcome = await mgr.spill.spill_key((IP, 1))
        self.assertEqual(outcome.status, "disabled")
        report = await mgr.spill.evict_if_needed(cap=1)
        self.assertFalse(report["ran"])
        self.assertEqual(report["reason"], "store_disabled")


if __name__ == "__main__":
    unittest.main()
