"""JSON with mid-stream corruption recovery."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ufp.record import Record, RecordKind, Severity


def _find_next_value_start(data: bytes, start: int) -> int:
    """Skip whitespace and stray bytes to next { or [."""
    for i in range(start, len(data)):
        if data[i : i + 1] in b"{[":
            return i
    return len(data)


def parse_json_stream(data: bytes) -> Iterator[Record]:
    offset = 0
    seq = 0
    while offset < len(data):
        while offset < len(data) and data[offset : offset + 1] in b" \t\r\n,":
            offset += 1
        if offset >= len(data):
            break
        start = offset
        try:
            decoded = data[offset:].decode("utf-8")
            obj, end_idx = json.JSONDecoder().raw_decode(decoded)
            offset = start + len(decoded[:end_idx].encode("utf-8"))
            yield Record(
                kind=RecordKind.DATA,
                format="json",
                type="value",
                payload=obj,
                sequence=seq,
                offset=start,
            )
            seq += 1
        except json.JSONDecodeError as exc:
            bad_end = start + (exc.pos or 0)
            yield Record(
                kind=RecordKind.ERROR,
                format="json",
                type="parse",
                offset=start,
                length=max(1, (exc.pos or 1)),
                reason=exc.msg,
                severity=Severity.MEDIUM,
            )
            offset = _find_next_value_start(data, bad_end + 1)
            if offset >= len(data):
                break
