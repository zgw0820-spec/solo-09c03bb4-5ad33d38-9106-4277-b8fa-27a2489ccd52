"""NetFlow v9 (RFC 3954) minimal codec.

The collector only needs the common template that carries the input
interface index (field type ``INPUT_SNMP`` = 10) and inbound byte
counter (``IN_BYTES`` = 0), but the parser is generic over fixed-length
template fields so real exporter packets with additional fields decode
without special casing.

The same module provides a small encoder used by the built-in sample
sender, so the API demo emits *real* NetFlow v9 UDP datagrams rather
than fake JSON over UDP.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

NFV9_VERSION = 9

FLOWSET_TEMPLATE = 0
FLOWSET_OPTIONS = 1
TEMPLATE_ID_MIN = 256

# RFC 3954 / Cisco NetFlow v9 field type numbers used by this project.
FIELD_IN_BYTES = 0
FIELD_IN_PKTS = 1
FIELD_OUT_BYTES = 2
FIELD_OUT_PKTS = 3
FIELD_PROTOCOL = 4
FIELD_L4_SRC_PORT = 7
FIELD_IPV4_SRC_ADDR = 8
FIELD_INPUT_SNMP = 10
FIELD_OUTPUT_SNMP = 11

FIELD_NAMES: Dict[int, str] = {
    FIELD_IN_BYTES: "IN_BYTES",
    FIELD_IN_PKTS: "IN_PKTS",
    FIELD_OUT_BYTES: "OUT_BYTES",
    FIELD_OUT_PKTS: "OUT_PKTS",
    FIELD_PROTOCOL: "PROTOCOL",
    FIELD_L4_SRC_PORT: "L4_SRC_PORT",
    FIELD_IPV4_SRC_ADDR: "IPV4_SRC_ADDR",
    FIELD_INPUT_SNMP: "INPUT_SNMP",
    FIELD_OUTPUT_SNMP: "OUTPUT_SNMP",
}

#: Default demo template: input interface first, then 64-bit inbound bytes.
DEFAULT_TEMPLATE_FIELDS: List[Tuple[int, int]] = [
    (FIELD_INPUT_SNMP, 4),
    (FIELD_IN_BYTES, 8),
]
DEFAULT_TEMPLATE_ID = 256


class NetFlowError(ValueError):
    """Base class for NetFlow codec errors."""


class NetFlowParseError(NetFlowError):
    """Raised when a datagram is not a well-formed NetFlow v9 packet."""


@dataclass(frozen=True)
class FieldSpec:
    type: int
    length: int

    @property
    def name(self) -> str:
        return FIELD_NAMES.get(self.type, f"FIELD_{self.type}")


@dataclass
class TemplateDef:
    template_id: int
    fields: List[FieldSpec]

    @property
    def field_types(self) -> List[int]:
        return [f.type for f in self.fields]

    def field_length(self, field_type: int) -> int | None:
        for f in self.fields:
            if f.type == field_type:
                return f.length
        return None


@dataclass
class TemplateFlowset:
    templates: List[TemplateDef]


@dataclass
class OptionsFlowset:
    body: bytes


@dataclass
class DataFlowset:
    template_id: int
    #: Raw record bytes (flowset body minus the 4-byte flowset header).
    body: bytes


Flowset = TemplateFlowset | OptionsFlowset | DataFlowset


@dataclass
class Packet:
    version: int
    count: int
    uptime_ms: int
    unix_seconds: int
    seq: int
    source_id: int
    flowsets: List[Flowset]
    raw: bytes = field(repr=False, default=b"")


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("!H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("!I", buf, off)[0]


def parse_packet(data: bytes) -> Packet:
    """Parse one NetFlow v9 datagram.

    Data flowset record bodies are returned raw; use
    :func:`decode_data_body` together with the lane's template registry
    to turn them into field dictionaries.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise NetFlowParseError("datagram is not bytes")
    data = bytes(data)
    if len(data) < 20:
        raise NetFlowParseError(f"packet too short for v9 header: {len(data)} bytes")

    version = _u16(data, 0)
    if version != NFV9_VERSION:
        raise NetFlowParseError(f"unsupported NetFlow version: {version}")

    count = _u16(data, 2)
    uptime_ms = _u32(data, 4)
    unix_seconds = _u32(data, 8)
    seq = _u32(data, 12)
    source_id = _u32(data, 16)

    flowsets: List[Flowset] = []
    off = 20
    n = len(data)

    while off < n:
        # Trailing zero padding inside the UDP payload is tolerated.
        if n - off < 4:
            if data[off:] and any(b != 0 for b in data[off:]):
                raise NetFlowParseError(f"truncated flowset header at offset {off}")
            break

        fs_id = _u16(data, off)
        fs_len = _u16(data, off + 2)
        if fs_len < 4:
            raise NetFlowParseError(
                f"flowset {fs_id} at offset {off} has invalid length {fs_len}"
            )
        if off + fs_len > n:
            raise NetFlowParseError(
                f"flowset {fs_id} length {fs_len} exceeds packet at offset {off} "
                f"(packet {n} bytes)"
            )

        body = data[off + 4: off + fs_len]

        if fs_id == FLOWSET_TEMPLATE:
            templates = _parse_template_body(body)
            flowsets.append(TemplateFlowset(templates))
        elif fs_id == FLOWSET_OPTIONS:
            flowsets.append(OptionsFlowset(body=body))
        elif fs_id >= TEMPLATE_ID_MIN:
            flowsets.append(DataFlowset(template_id=fs_id, body=body))
        else:
            # Reserved flowset id (2..255): skip using the declared length.
            flowsets.append(OptionsFlowset(body=body))

        off += fs_len

    return Packet(
        version=version,
        count=count,
        uptime_ms=uptime_ms,
        unix_seconds=unix_seconds,
        seq=seq,
        source_id=source_id,
        flowsets=flowsets,
        raw=data,
    )


def _parse_template_body(body: bytes) -> List[TemplateDef]:
    templates: List[TemplateDef] = []
    p = 0
    n = len(body)
    while p < n:
        if n - p < 4:
            # Zero padding to the flowset boundary.
            if any(b != 0 for b in body[p:]):
                raise NetFlowParseError("truncated template record header")
            break
        template_id = _u16(body, p)
        field_count = _u16(body, p + 2)
        p += 4

        if field_count == 0:
            # Template withdrawal marker (or padding).
            continue

        fields: List[FieldSpec] = []
        for _ in range(field_count):
            if n - p < 4:
                raise NetFlowParseError("truncated template field descriptor")
            field_type = _u16(body, p)
            field_length = _u16(body, p + 2)
            p += 4
            if field_length == 0:
                raise NetFlowParseError(
                    f"variable-length field type {field_type} is not supported by "
                    "this collector"
                )
            fields.append(FieldSpec(type=field_type, length=field_length))

        templates.append(TemplateDef(template_id=template_id, fields=fields))

    return templates


def record_length(template: TemplateDef) -> int:
    total = sum(f.length for f in template.fields)
    if total <= 0:
        raise NetFlowParseError(f"template {template.template_id} has no fixed fields")
    return total


def decode_data_body(body: bytes, template: TemplateDef) -> List[Dict[int, int]]:
    """Decode a data flowset body using ``template``.

    Returns one ``{field_type: unsigned_integer}`` dict per record.
    """
    rec_len = record_length(template)
    if len(body) < rec_len:
        raise NetFlowParseError(
            f"data flowset for template {template.template_id} has {len(body)} "
            f"bytes, need {rec_len} per record"
        )

    record_count = len(body) // rec_len
    remainder = len(body) % rec_len
    if remainder and any(b != 0 for b in body[record_count * rec_len:]):
        raise NetFlowParseError(
            f"data flowset for template {template.template_id} has non-zero "
            "trailing bytes that do not form a record"
        )

    records: List[Dict[int, int]] = []
    for i in range(record_count):
        start = i * rec_len
        rec_bytes = body[start: start + rec_len]
        values: Dict[int, int] = {}
        cursor = 0
        for spec in template.fields:
            chunk = rec_bytes[cursor: cursor + spec.length]
            if len(chunk) != spec.length:
                raise NetFlowParseError(
                    f"record {i} of template {template.template_id} is truncated"
                )
            values[spec.type] = int.from_bytes(chunk, byteorder="big", signed=False)
            cursor += spec.length
        records.append(values)
    return records


# ---------------------------------------------------------------------------
# Encoder (used by the built-in sample sender and tests)
# ---------------------------------------------------------------------------

def _flowset(flowset_id: int, body: bytes) -> bytes:
    header = struct.pack("!HH", flowset_id, 4 + len(body))
    fs = header + body
    # Pad the flowset to a 4-byte boundary and include the padding in the
    # declared length so a length-driven parser stays aligned.
    pad = (-len(fs)) % 4
    if pad:
        fs = fs + b"\x00" * pad
        fs = struct.pack("!HH", flowset_id, len(fs)) + fs[4:]
    return fs


def encode_template_flowset(
    templates: Sequence[Tuple[int, Sequence[Tuple[int, int]]]],
) -> bytes:
    """Encode a Template FlowSet (id 0).

    ``templates`` is a list of ``(template_id, [(field_type, length), ...])``.
    """
    body = b""
    for template_id, fields in templates:
        body += struct.pack("!HH", template_id, len(fields))
        for field_type, field_length in fields:
            body += struct.pack("!HH", field_type, field_length)
    return _flowset(FLOWSET_TEMPLATE, body)


def encode_record(values: Dict[int, int], fields: Sequence[Tuple[int, int]]) -> bytes:
    out = b""
    for field_type, field_length in fields:
        value = int(values.get(field_type, 0))
        if value < 0 or value >= 1 << (8 * field_length):
            raise NetFlowError(
                f"value {value} does not fit {field_length} bytes for field {field_type}"
            )
        out += value.to_bytes(field_length, byteorder="big", signed=False)
    return out


def encode_data_flowset(
    template_id: int,
    records: Sequence[Dict[int, int]],
    fields: Sequence[Tuple[int, int]],
) -> bytes:
    body = b"".join(encode_record(rec, fields) for rec in records)
    return _flowset(template_id, body)


def build_packet(
    *,
    seq: int,
    source_id: int,
    flowsets: Sequence[bytes] = (),
    count: int = 0,
    uptime_ms: int | None = None,
    unix_seconds: int | None = None,
) -> bytes:
    """Assemble a complete NetFlow v9 UDP payload."""
    if uptime_ms is None:
        uptime_ms = int(time.monotonic() * 1000) % (1 << 32)
    if unix_seconds is None:
        unix_seconds = int(time.time())
    header = struct.pack(
        "!HHIIII",
        NFV9_VERSION,
        count & 0xFFFF,
        uptime_ms & 0xFFFFFFFF,
        unix_seconds & 0xFFFFFFFF,
        seq & 0xFFFFFFFF,
        source_id & 0xFFFFFFFF,
    )
    return header + b"".join(flowsets)


def build_template_packet(
    *,
    seq: int,
    source_id: int,
    template_id: int = DEFAULT_TEMPLATE_ID,
    fields: Sequence[Tuple[int, int]] = DEFAULT_TEMPLATE_FIELDS,
) -> bytes:
    tfs = encode_template_flowset([(template_id, fields)])
    return build_packet(seq=seq, source_id=source_id, flowsets=[tfs], count=1)


def build_data_packet(
    *,
    seq: int,
    source_id: int,
    records: Sequence[Dict[int, int]],
    template_id: int = DEFAULT_TEMPLATE_ID,
    fields: Sequence[Tuple[int, int]] = DEFAULT_TEMPLATE_FIELDS,
) -> bytes:
    dfs = encode_data_flowset(template_id, records, fields)
    return build_packet(
        seq=seq,
        source_id=source_id,
        flowsets=[dfs],
        count=len(records),
    )
