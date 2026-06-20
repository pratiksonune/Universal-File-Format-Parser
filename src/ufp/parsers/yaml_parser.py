"""YAML → nested JSON-friendly structures."""

from __future__ import annotations

from collections.abc import Iterator

import yaml

from ufp.record import Record, RecordKind, Severity


def parse_yaml_bytes(data: bytes) -> Iterator[Record]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="yaml",
            type="encoding",
            offset=exc.start if hasattr(exc, "start") else 0,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        return

    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        offset = mark.index if mark else 0
        yield Record(
            kind=RecordKind.ERROR,
            format="yaml",
            type="parse",
            offset=offset,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        return

    for i, doc in enumerate(docs):
        yield Record(
            kind=RecordKind.DATA,
            format="yaml",
            type="document",
            payload=doc,
            sequence=i,
        )
