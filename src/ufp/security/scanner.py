"""Malware / exploit pattern screening — never execute payloads."""

from __future__ import annotations

import io
import re
import zipfile
from collections.abc import Iterator
from pathlib import PurePosixPath

from ufp.limits import (
    MAX_COMPRESSION_RATIO,
    MAX_ENTRY_NAME_LEN,
    MAX_UNCOMPRESSED_BYTES,
    MAX_ZIP_DEPTH,
    MAX_ZIP_ENTRIES,
)
from ufp.record import Record, RecordKind, Severity


def _warn(
    type_: str,
    reason: str,
    *,
    severity: Severity = Severity.HIGH,
    offset: int | None = None,
    meta: dict | None = None,
) -> Record:
    return Record(
        kind=RecordKind.WARNING,
        format="security",
        type=type_,
        reason=reason,
        severity=severity,
        offset=offset,
        meta=meta or {},
    )


def _path_traversal(name: str) -> bool:
    p = PurePosixPath(name.replace("\\", "/"))
    return ".." in p.parts or name.startswith("/") or bool(re.match(r"^[a-zA-Z]:", name))


def scan_zip_bomb(data: bytes, depth: int = 0) -> Iterator[Record]:
    if depth > MAX_ZIP_DEPTH:
        yield _warn("zip_depth", f"archive nesting exceeds {MAX_ZIP_DEPTH}", severity=Severity.CRITICAL)
        return
    if not data[:2] == b"PK":
        return

    total_uncompressed = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return

    if len(zf.infolist()) > MAX_ZIP_ENTRIES:
        yield _warn(
            "zip_entries",
            f"too many zip entries (>{MAX_ZIP_ENTRIES})",
            severity=Severity.CRITICAL,
        )
        return

    for info in zf.infolist():
        if len(info.filename) > MAX_ENTRY_NAME_LEN:
            yield _warn("zip_name", f"entry name too long: {info.filename[:80]}...", severity=Severity.HIGH)
            continue
        if _path_traversal(info.filename):
            yield _warn(
                "path_traversal",
                f"zip entry path traversal: {info.filename}",
                severity=Severity.CRITICAL,
            )
        comp = max(info.compress_size, 1)
        ratio = info.file_size / comp
        if ratio > MAX_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
            yield _warn(
                "zip_bomb",
                f"compression ratio {ratio:.0f}:1 on {info.filename}",
                severity=Severity.CRITICAL,
                meta={"compressed": info.compress_size, "uncompressed": info.file_size},
            )
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            yield _warn(
                "zip_bomb",
                f"aggregate uncompressed size exceeds {MAX_UNCOMPRESSED_BYTES}",
                severity=Severity.CRITICAL,
            )
            return
        # Nested zip — read header only, don't fully extract
        if info.filename.lower().endswith(".zip") and info.file_size < 10 * 1024 * 1024:
            try:
                nested = zf.read(info.filename)[:MAX_UNCOMPRESSED_BYTES]
                yield from scan_zip_bomb(nested, depth + 1)
            except Exception:
                pass


def scan_office_macros(data: bytes) -> Iterator[Record]:
    if data[:2] != b"PK":
        return
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = zf.namelist()
    except Exception:
        return
    macro_markers = ("vbaProject.bin", "vbaData.xml", "macrosheets/", "xl/vbaProject.bin")
    for m in macro_markers:
        if any(m in n for n in names):
            yield _warn(
                "office_macro",
                f"macro-enabled Office document ({m})",
                severity=Severity.HIGH,
            )
            break


def scan_pdf_js(data: bytes) -> Iterator[Record]:
    if b"%PDF" not in data[:1024]:
        return
    sample = data[: min(len(data), 2 * 1024 * 1024)].decode("latin-1", errors="ignore")
    patterns = [
        (r"/JavaScript", "pdf_javascript"),
        (r"/JS\s", "pdf_javascript"),
        (r"/Launch\b", "pdf_launch_action"),
        (r"/OpenAction", "pdf_open_action"),
        (r"/AA\s", "pdf_additional_actions"),
    ]
    for pat, type_ in patterns:
        if re.search(pat, sample):
            yield _warn(type_, f"PDF contains suspicious pattern: {pat}", severity=Severity.HIGH)


def scan_xml_attacks(data: bytes) -> Iterator[Record]:
    head = data[:4096]
    if b"<!ENTITY" in head and (b"SYSTEM" in head or b"PUBLIC" in head):
        yield _warn("xxe", "XML external entity declaration in input", severity=Severity.CRITICAL)
    entity_count = data.count(b"<!ENTITY")
    if entity_count >= 3 and b"<!DOCTYPE" in head:
        yield _warn("billion_laughs", "excessive entity declarations (billion laughs)", severity=Severity.CRITICAL)


def scan_all(data: bytes, detected_format: str) -> Iterator[Record]:
    """Run all applicable scanners. Trust boundary: we only read bytes, never exec."""
    yield from scan_xml_attacks(data)
    yield from scan_pdf_js(data)
    if detected_format in ("xlsx", "docx", "pptx", "zip", "encrypted") or data[:2] == b"PK":
        yield from scan_zip_bomb(data)
        if detected_format in ("xlsx", "docx", "pptx"):
            yield from scan_office_macros(data)
