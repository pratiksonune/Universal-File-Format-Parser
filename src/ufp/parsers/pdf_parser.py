"""PDF text extraction with page numbers and xref damage tolerance."""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from ufp.limits import MAX_PDF_PAGES
from ufp.record import Record, RecordKind, Severity


def parse_pdf_bytes(data: bytes) -> Iterator[Record]:
    try:
        reader = PdfReader(BytesIO(data), strict=False)
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="pdf",
            type="open",
            offset=0,
            reason=f"cannot open PDF: {exc}",
            severity=Severity.HIGH,
        )
        return

    if reader.is_encrypted:
        yield Record(
            kind=RecordKind.ERROR,
            format="pdf",
            type="encrypted",
            reason="PDF is encrypted",
            severity=Severity.MEDIUM,
        )
        return

    pages = reader.pages[:MAX_PDF_PAGES]
    for i, page in enumerate(pages):
        try:
            text = page.extract_text() or ""
        except Exception as exc:
            yield Record(
                kind=RecordKind.ERROR,
                format="pdf",
                type="page",
                sequence=i + 1,
                reason=f"page {i + 1} extract failed: {exc}",
                severity=Severity.MEDIUM,
            )
            text = ""
        yield Record(
            kind=RecordKind.DATA,
            format="pdf",
            type="page",
            payload={"page": i + 1, "text": text},
            sequence=i + 1,
        )

    if len(reader.pages) > MAX_PDF_PAGES:
        yield Record(
            kind=RecordKind.WARNING,
            format="pdf",
            type="truncated",
            reason=f"only first {MAX_PDF_PAGES} pages extracted",
            severity=Severity.LOW,
        )

    # Report xref / trailer issues if strict read would fail
    try:
        _ = reader.trailer
    except PdfReadError as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="pdf",
            type="xref",
            offset=0,
            reason=f"damaged xref/trailer: {exc}",
            severity=Severity.MEDIUM,
        )
