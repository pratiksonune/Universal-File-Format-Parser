"""DOCX text in reading order."""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO

from docx import Document

from ufp.record import Record, RecordKind, Severity


def parse_docx_bytes(data: bytes) -> Iterator[Record]:
    try:
        doc = Document(BytesIO(data))
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="docx",
            type="open",
            offset=0,
            reason=str(exc),
            severity=Severity.HIGH,
        )
        return

    paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
    yield Record(
        kind=RecordKind.DATA,
        format="docx",
        type="document",
        payload={"paragraphs": paragraphs, "text": "\n".join(paragraphs)},
    )
