"""Public entry point: parse(bytes) -> stream of Records."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Optional

from ufp.detect import DetectedFormat, detect
from ufp.media.ocr import parse_image_ocr
from ufp.parsers.csv_parser import parse_csv_bytes
from ufp.parsers.docx_parser import parse_docx_bytes
from ufp.parsers.json_stream import parse_json_stream
from ufp.parsers.pdf_parser import parse_pdf_bytes
from ufp.parsers.pptx_parser import parse_pptx_bytes
from ufp.parsers.toml_parser import parse_toml_bytes
from ufp.parsers.xml_parser import parse_xml_bytes
from ufp.parsers.xlsx_parser import parse_xlsx_bytes
from ufp.parsers.yaml_parser import parse_yaml_bytes
from ufp.record import Record, RecordKind, Severity
from ufp.security.scanner import scan_all


def parse(
    data: bytes,
    *,
    extension_hint: Optional[str] = None,
    parallel_media: bool = True,
) -> Iterator[Record]:
    """
    Detect format from bytes, scan for threats, then parse.

    Never raises to the caller — failures are error Records.
  """
    try:
        detection = detect(data, extension_hint)
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="unknown",
            type="detect",
            reason=str(exc),
            severity=Severity.HIGH,
        )
        return

    yield Record(
        kind=RecordKind.DATA,
        format="meta",
        type="detection",
        payload={
            "format": detection.format.value,
            "confidence": detection.confidence,
            "detail": detection.detail,
        },
    )

    try:
        yield from scan_all(data, detection.format.value)
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="security",
            type="scanner",
            reason=str(exc),
            severity=Severity.HIGH,
        )

    fmt = detection.format
    if fmt == DetectedFormat.ENCRYPTED:
        yield Record(
            kind=RecordKind.ERROR,
            format="encrypted",
            type="encrypted",
            reason=detection.detail or "file is encrypted",
            severity=Severity.MEDIUM,
        )
        return

    try:
        yield from _dispatch(fmt, data, parallel_media=parallel_media)
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format=fmt.value,
            type="parse",
            reason=f"unhandled: {type(exc).__name__}: {exc}",
            severity=Severity.CRITICAL,
        )


def _dispatch(
    fmt: DetectedFormat,
    data: bytes,
    *,
    parallel_media: bool,
) -> Iterator[Record]:
    if fmt in (DetectedFormat.CSV, DetectedFormat.TSV):
        yield from parse_csv_bytes(
            data,
            forced_delim="\t" if fmt == DetectedFormat.TSV else None,
            format_name=fmt.value,
        )
    elif fmt == DetectedFormat.XML:
        yield from parse_xml_bytes(data)
    elif fmt == DetectedFormat.YAML:
        yield from parse_yaml_bytes(data)
    elif fmt == DetectedFormat.TOML:
        yield from parse_toml_bytes(data)
    elif fmt == DetectedFormat.JSON:
        yield from parse_json_stream(data)
    elif fmt == DetectedFormat.PDF:
        yield from parse_pdf_bytes(data)
    elif fmt == DetectedFormat.DOCX:
        yield from parse_docx_bytes(data)
    elif fmt == DetectedFormat.PPTX:
        yield from parse_pptx_bytes(data)
    elif fmt == DetectedFormat.XLSX:
        yield from parse_xlsx_bytes(data)
    elif fmt in (
        DetectedFormat.PNG,
        DetectedFormat.JPEG,
        DetectedFormat.GIF,
        DetectedFormat.WEBP,
        DetectedFormat.TIFF,
        DetectedFormat.BMP,
    ):
        yield from parse_image_ocr(data, parallel=parallel_media)
    elif fmt == DetectedFormat.UNKNOWN:
        yield Record(
            kind=RecordKind.ERROR,
            format="unknown",
            type="unsupported",
            reason="could not detect format",
            severity=Severity.LOW,
        )
    else:
        yield Record(
            kind=RecordKind.WARNING,
            format=fmt.value,
            type="unsupported",
            reason=f"no parser registered for {fmt.value}",
            severity=Severity.LOW,
        )
