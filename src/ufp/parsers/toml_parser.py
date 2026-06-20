"""TOML → nested dict."""

from __future__ import annotations

import sys
from collections.abc import Iterator

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore

from ufp.record import Record, RecordKind, Severity


def parse_toml_bytes(data: bytes) -> Iterator[Record]:
    try:
        payload = tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="toml",
            type="encoding",
            offset=getattr(exc, "start", 0) or 0,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        return
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="toml",
            type="parse",
            offset=0,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        return

    yield Record(
        kind=RecordKind.DATA,
        format="toml",
        type="document",
        payload=payload,
    )
