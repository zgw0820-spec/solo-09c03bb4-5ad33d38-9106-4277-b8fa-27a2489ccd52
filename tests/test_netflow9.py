"""Unit tests for the NetFlow v9 codec (round-trip + parsing)."""

import unittest

from app import netflow9 as nf


class CodecTests(unittest.TestCase):
    def test_template_packet_roundtrip(self):
        raw = nf.build_template_packet(seq=7, source_id=42, template_id=256,
                                       fields=[(nf.FIELD_INPUT_SNMP, 4),
                                               (nf.FIELD_IN_BYTES, 8)])
        self.assertEqual(len(raw), 20 + 16)  # header + one aligned template flowset
        pkt = nf.parse_packet(raw)
        self.assertEqual(pkt.version, 9)
        self.assertEqual(pkt.seq, 7)
        self.assertEqual(pkt.source_id, 42)
        self.assertEqual(len(pkt.flowsets), 1)
        tfs = pkt.flowsets[0]
        self.assertIsInstance(tfs, nf.TemplateFlowset)
        self.assertEqual(tfs.templates[0].template_id, 256)
        self.assertEqual([(f.type, f.length) for f in tfs.templates[0].fields],
                         [(10, 4), (0, 8)])

    def test_data_packet_roundtrip_with_64bit_counter(self):
        fields = [(nf.FIELD_INPUT_SNMP, 4), (nf.FIELD_IN_BYTES, 8)]
        tpl_raw = nf.build_template_packet(seq=1, source_id=1, fields=fields)
        tpl = nf.parse_packet(tpl_raw).flowsets[0].templates[0]

        huge = (1 << 40) + 12345
        raw = nf.build_data_packet(
            seq=2, source_id=1,
            records=[{nf.FIELD_INPUT_SNMP: 10, nf.FIELD_IN_BYTES: huge},
                     {nf.FIELD_INPUT_SNMP: 11, nf.FIELD_IN_BYTES: 7}],
            fields=fields,
        )
        pkt = nf.parse_packet(raw)
        self.assertEqual(len(pkt.flowsets), 1)
        dfs = pkt.flowsets[0]
        self.assertIsInstance(dfs, nf.DataFlowset)
        records = nf.decode_data_body(dfs.body, tpl)
        self.assertEqual(records, [
            {10: 10, 0: huge},
            {10: 11, 0: 7},
        ])

    def test_variable_width_template_fields(self):
        # A realistic-ish template: 4-byte IN_BYTES, 2-byte INPUT_SNMP.
        fields = [(nf.FIELD_IN_BYTES, 4), (nf.FIELD_INPUT_SNMP, 2)]
        tpl_raw = nf.build_template_packet(seq=1, source_id=1, fields=fields)
        tpl = nf.parse_packet(tpl_raw).flowsets[0].templates[0]
        raw = nf.build_data_packet(
            seq=2, source_id=1,
            records=[{nf.FIELD_IN_BYTES: 65535, nf.FIELD_INPUT_SNMP: 9}],
            fields=fields,
        )
        dfs = nf.parse_packet(raw).flowsets[0]
        rec = nf.decode_data_body(dfs.body, tpl)[0]
        self.assertEqual(rec[nf.FIELD_IN_BYTES], 65535)
        self.assertEqual(rec[nf.FIELD_INPUT_SNMP], 9)

    def test_bad_packets_raise(self):
        with self.assertRaises(nf.NetFlowParseError):
            nf.parse_packet(b"short")
        bad_version = bytearray(nf.build_template_packet(seq=1, source_id=1))
        bad_version[0] = 0
        bad_version[1] = 5
        with self.assertRaises(nf.NetFlowParseError):
            nf.parse_packet(bytes(bad_version))

    def test_truncated_flowset_length(self):
        raw = nf.build_template_packet(seq=1, source_id=1)
        with self.assertRaises(nf.NetFlowParseError):
            nf.parse_packet(raw[:-6])


if __name__ == "__main__":
    unittest.main()
