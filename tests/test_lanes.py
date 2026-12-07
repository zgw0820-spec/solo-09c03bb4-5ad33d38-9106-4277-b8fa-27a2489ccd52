"""State-machine unit tests for per-lane ordering, sealing and policies."""

import unittest

from app import netflow9 as nf
from app.lanes import LaneConfig, LaneManager


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def make_manager(clock: FakeClock, **cfg) -> LaneManager:
    return LaneManager(LaneConfig(**cfg), clock=clock)


def tpl(seq: int, sid: int = 1) -> bytes:
    return nf.build_template_packet(seq=seq, source_id=sid)


def data(seq: int, sid: int = 1, byte_size: int = 1000, if_index: int = 10) -> bytes:
    return nf.build_data_packet(
        seq=seq, source_id=sid,
        records=[{nf.FIELD_INPUT_SNMP: if_index, nf.FIELD_IN_BYTES: byte_size}],
    )


def bytes_for(manager: LaneManager, ip: str = "127.0.0.1", sid: int = 1,
              if_index: int = 10) -> int:
    lane = manager.get_lane(ip, sid)
    return lane.interfaces[if_index].confirmed_bytes


class LaneStateTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.mgr = make_manager(self.clk, gap_timeout_seconds=1.0,
                                max_buffer_packets=64,
                                on_buffer_full="seal_early")

    def ingest(self, raw: bytes, ip: str = "127.0.0.1"):
        return self.mgr.ingest_datagram(ip, raw)

    def test_ordered_accumulation_and_duplicate_dedup(self):
        self.ingest(tpl(1))
        self.ingest(data(2, byte_size=1000))
        dup = data(2, byte_size=1000)
        result = self.ingest(dup)
        self.assertEqual(result["disposition"], "duplicate")
        self.ingest(data(3, byte_size=250))
        self.assertEqual(bytes_for(self.mgr), 1250)
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.duplicate_sequences, [2])
        self.assertEqual(lane.counters["duplicates"], 1)
        self.assertEqual(lane.counters["datagrams"], 4)

    def test_demux_by_sender_ip_and_source_id(self):
        self.ingest(tpl(1, sid=1), ip="1.1.1.1")
        self.ingest(data(2, sid=1, byte_size=100), ip="1.1.1.1")
        self.ingest(tpl(1, sid=2), ip="1.1.1.1")
        self.ingest(data(2, sid=2, byte_size=200), ip="1.1.1.1")
        self.ingest(tpl(1, sid=1), ip="2.2.2.2")
        self.ingest(data(2, sid=1, byte_size=300), ip="2.2.2.2")
        self.assertEqual(bytes_for(self.mgr, "1.1.1.1", 1), 100)
        self.assertEqual(bytes_for(self.mgr, "1.1.1.1", 2), 200)
        self.assertEqual(bytes_for(self.mgr, "2.2.2.2", 1), 300)
        self.assertEqual(len(self.mgr.lanes), 3)

    def test_reorder_released_in_order_before_timeout(self):
        self.mgr = make_manager(self.clk, gap_timeout_seconds=5.0)
        self.ingest(tpl(1))
        self.assertEqual(self.ingest(data(3, byte_size=300))["disposition"], "buffered")
        self.ingest(data(4, byte_size=400))
        self.clk.advance(0.5)
        result = self.ingest(data(2, byte_size=200))
        self.assertEqual(result["disposition"], "in_order")
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(bytes_for(self.mgr), 900)
        self.assertEqual(lane.buffer, {})
        self.assertEqual(lane.sealed_sequences, [])
        self.assertEqual(lane.gap_deadline, None)

    def test_timeout_seal_then_stale_template_unmetered_and_late_packet(self):
        self.ingest(tpl(1))
        self.ingest(data(2, byte_size=1000))
        self.ingest(data(4, byte_size=4000))
        self.ingest(data(5, byte_size=5000))

        self.clk.advance(0.9)
        self.assertEqual(self.mgr.tick(), [])
        self.clk.advance(0.2)
        events = self.mgr.tick()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reason"], "timeout")

        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.sealed_sequences, [3])
        self.assertEqual(lane.unmetered_sequences, [4, 5])
        self.assertEqual(lane.unmetered_reasons["4"], "template_before_sealed_gap")
        self.assertEqual(lane.seal_boundary, 3)
        # Only the pre-gap packet was confirmed.
        self.assertEqual(bytes_for(self.mgr), 1000)

        # The sealed seq arrives late: never back-computed.
        late = self.ingest(data(3, byte_size=9999))
        self.assertEqual(late["disposition"], "late_after_seal")
        self.assertEqual(lane.late_sequences, [3])
        self.assertEqual(bytes_for(self.mgr), 1000)

    def test_post_gap_template_refresh_restores_metering(self):
        self.ingest(tpl(1))
        self.ingest(data(2, byte_size=1000))
        self.ingest(tpl(4))  # new template after the missing seq 3
        self.ingest(data(5, byte_size=5000))
        self.clk.advance(1.1)
        self.mgr.tick()
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.sealed_sequences, [3])
        self.assertEqual(lane.unmetered_sequences, [])
        self.assertEqual(bytes_for(self.mgr), 6000)
        self.assertEqual(lane.templates[256].birth_seq, 4)

    def test_data_before_any_template_is_unmetered(self):
        self.ingest(data(1, byte_size=777))
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.unmetered_sequences, [1])
        self.assertEqual(lane.unmetered_reasons["1"], "no_template_for_id_256")
        self.ingest(tpl(2))
        self.ingest(data(3, byte_size=123))
        self.assertEqual(bytes_for(self.mgr), 123)
        self.assertEqual(lane.unmetered_sequences, [1])

    def test_buffer_full_drop_policy_records_excess(self):
        self.mgr = make_manager(self.clk, gap_timeout_seconds=30.0,
                                 max_buffer_packets=3,
                                 on_buffer_full="drop_excess")
        self.ingest(tpl(1))
        self.ingest(data(2, byte_size=1000))
        for seq in (4, 5, 6):
            self.ingest(data(seq))
        r7 = self.ingest(data(7))
        r8 = self.ingest(data(8))
        self.assertEqual(r7["disposition"], "dropped")
        self.assertEqual(r8["disposition"], "dropped")
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.dropped_sequences, [7, 8])
        pending, _ = lane.current_pending()
        self.assertEqual(pending, [3])
        self.assertEqual(len(lane.buffer), 3)
        self.assertEqual(lane.sealed_sequences, [])
        self.assertEqual(bytes_for(self.mgr), 1000)

    def test_buffer_full_early_seal_policy(self):
        self.mgr = make_manager(self.clk, gap_timeout_seconds=30.0,
                                 max_buffer_packets=3,
                                 on_buffer_full="seal_early")
        self.ingest(tpl(1))
        self.ingest(data(2, byte_size=1000))
        for seq in (4, 5, 6):
            self.ingest(data(seq))
        result = self.ingest(data(7))
        self.assertEqual(result["disposition"], "sealed_early")
        lane = self.mgr.get_lane("127.0.0.1", 1)
        self.assertEqual(lane.sealed_sequences, [3])
        self.assertEqual(lane.unmetered_sequences, [4, 5, 6, 7])
        self.assertEqual(lane.dropped_sequences, [])
        self.assertEqual(bytes_for(self.mgr), 1000)
        self.assertEqual(len(lane.buffer), 0)

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            self.mgr.configure_lane("1.2.3.4", 9, gap_timeout_seconds=0.001)
        with self.assertRaises(ValueError):
            self.mgr.configure_lane("1.2.3.4", 9, on_buffer_full="bogus")

    def test_parse_error_counted(self):
        result = self.mgr.ingest_datagram("127.0.0.1", b"not a netflow packet")
        self.assertFalse(result["ok"])
        self.assertEqual(self.mgr.parse_errors_total, 1)
        self.assertEqual(len(self.mgr.lanes), 0)


if __name__ == "__main__":
    unittest.main()
