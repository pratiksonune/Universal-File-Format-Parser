"""PPTX text grouped by slide in order."""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO

from pptx import Presentation

from ufp.record import Record, RecordKind, Severity


def parse_pptx_bytes(data: bytes) -> Iterator[Record]:
    try:
        prs = Presentation(BytesIO(data))
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="pptx",
            type="open",
            offset=0,
            reason=str(exc),
            severity=Severity.HIGH,
        )
        return

    for slide_idx, slide in enumerate(prs.slides, start=1):
        texts: list[str] = []
        for shape in slide.shapes:
            if hasattr(shape, "text") and shape.text:
                texts.append(shape.text)
        yield Record(
            kind=RecordKind.DATA,
            format="pptx",
            type="slide",
            payload={"slide": slide_idx, "texts": texts, "text": "\n".join(texts)},
            sequence=slide_idx,
        )
