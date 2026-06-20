"""Format detection from bytes — never trust the extension."""

from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class DetectedFormat(str, Enum):
    UNKNOWN = "unknown"
    ENCRYPTED = "encrypted"
    PDF = "pdf"
    ZIP = "zip"
    XLSX = "xlsx"
    DOCX = "docx"
    PPTX = "pptx"
    CSV = "csv"
    TSV = "tsv"
    XML = "xml"
    YAML = "yaml"
    TOML = "toml"
    JSON = "json"
    PNG = "png"
    JPEG = "jpeg"
    GIF = "gif"
    WEBP = "webp"
    TIFF = "tiff"
    BMP = "bmp"


@dataclass(frozen=True)
class DetectionResult:
    format: DetectedFormat
    confidence: float  # 0.0–1.0
    mime_hint: Optional[str] = None
    detail: Optional[str] = None


def _strip_bom(data: bytes) -> tuple[bytes, Optional[str]]:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:], "utf-8-bom"
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data[2:], "utf-16-bom"
    return data, None


def _sniff_pdf(data: bytes) -> bool:
    head = data[:1024]
    return head.startswith(b"%PDF-") or b"%PDF-" in head[:128]


def _sniff_zip(data: bytes) -> bool:
    return len(data) >= 4 and data[:2] == b"PK" and data[2:4] in (b"\x03\x04", b"\x05\x06", b"\x07\x08")


def _office_kind_from_zip(data: bytes) -> Optional[DetectedFormat]:
    """Distinguish XLSX / DOCX / PPTX by OOXML package layout."""
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = set(zf.namelist())
            if "xl/workbook.xml" in names or any(n.startswith("xl/") for n in names):
                return DetectedFormat.XLSX
            if "word/document.xml" in names or any(n.startswith("word/") for n in names):
                return DetectedFormat.DOCX
            if "ppt/presentation.xml" in names or any(n.startswith("ppt/") for n in names):
                return DetectedFormat.PPTX
            # [Content_Types].xml fallback
            if "[Content_Types].xml" in names:
                try:
                    ct = zf.read("[Content_Types].xml")[:8192].decode("utf-8", errors="replace")
                    if "spreadsheetml" in ct:
                        return DetectedFormat.XLSX
                    if "wordprocessingml" in ct:
                        return DetectedFormat.DOCX
                    if "presentationml" in ct:
                        return DetectedFormat.PPTX
                except Exception:
                    pass
    except Exception:
        return None
    return None


def _zip_encryption_flags(data: bytes) -> bool:
    """Detect traditional ZipCrypto / AES encrypted entries without password."""
    if len(data) < 30:
        return False
    # Local file header general purpose bit 0 = encrypted
    offset = 0
    seen = 0
    while offset + 30 <= len(data) and seen < 50:
        if data[offset : offset + 4] != b"PK\x03\x04":
            break
        flags = struct.unpack_from("<H", data, offset + 6)[0]
        if flags & 0x1:
            return True
        comp = struct.unpack_from("<H", data, offset + 8)[0]
        name_len = struct.unpack_from("<H", data, offset + 26)[0]
        extra_len = struct.unpack_from("<H", data, offset + 28)[0]
        comp_size = struct.unpack_from("<I", data, offset + 18)[0]
        skip = 30 + name_len + extra_len + comp_size
        if skip <= 0:
            break
        offset += skip
        seen += 1
    # Office Open XML encryption marker
    if b"EncryptedPackage" in data[:65536] or b"encryption" in data[:8192].lower():
        if b"EncryptionInfo" in data[:65536]:
            return True
    return False


def _pdf_encrypted(data: bytes) -> bool:
    sample = data[:65536].decode("latin-1", errors="ignore")
    if "/Encrypt" in sample:
        return True
    if re.search(r"/Filter\s*/Standard", sample):
        return True
    return False


def _office_encrypted(data: bytes) -> bool:
    if not _sniff_zip(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            if "EncryptionInfo" in zf.namelist() or "EncryptedPackage" in zf.namelist():
                return True
    except Exception:
        pass
    return _zip_encryption_flags(data)


def _sniff_text_format(data: bytes) -> tuple[Optional[DetectedFormat], float]:
    try:
        text = data[:8192].decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data[:8192].decode("latin-1")
        except Exception:
            return None, 0.0

    stripped = text.lstrip()
    if not stripped:
        return None, 0.0

    if stripped.startswith("{") or stripped.startswith("["):
        return DetectedFormat.JSON, 0.7
    if stripped.startswith("<?xml") or stripped.startswith("<"):
        return DetectedFormat.XML, 0.75
    if stripped.startswith("---") or re.match(r"^[\w-]+:\s", stripped):
        return DetectedFormat.YAML, 0.65
    if re.match(r"^\s*\[", stripped) and "=" in stripped[:500]:
        return DetectedFormat.TOML, 0.6
    if "\t" in stripped[:2000] and stripped.count("\t") > stripped.count(","):
        return DetectedFormat.TSV, 0.7
    if "," in stripped[:2000] or ";" in stripped[:2000]:
        return DetectedFormat.CSV, 0.6
    return None, 0.0


_IMAGE_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", DetectedFormat.PNG),
    (b"\xff\xd8\xff", DetectedFormat.JPEG),
    (b"GIF87a", DetectedFormat.GIF),
    (b"GIF89a", DetectedFormat.GIF),
    (b"RIFF", DetectedFormat.WEBP),  # needs WEBP at 8
    (b"II*\x00", DetectedFormat.TIFF),
    (b"MM\x00*", DetectedFormat.TIFF),
    (b"BM", DetectedFormat.BMP),
]


def detect(data: bytes, extension_hint: Optional[str] = None) -> DetectionResult:
    """
    Detect format from bytes. extension_hint is only a tiebreaker.
    """
    if not data:
        return DetectionResult(DetectedFormat.UNKNOWN, 0.0, detail="empty input")

    raw = data
    data, bom = _strip_bom(data)

    candidates: list[tuple[DetectedFormat, float, str]] = []

    # Encryption checks (PDF / ZIP-family) — high priority
    if _sniff_pdf(raw) or _sniff_pdf(data):
        if _pdf_encrypted(raw):
            return DetectionResult(
                DetectedFormat.ENCRYPTED,
                0.95,
                mime_hint="application/pdf",
                detail="pdf_encrypted",
            )
        candidates.append((DetectedFormat.PDF, 0.99, "magic %PDF"))

    if _sniff_zip(data):
        if _office_encrypted(data) or _zip_encryption_flags(data):
            return DetectionResult(
                DetectedFormat.ENCRYPTED,
                0.92,
                mime_hint="application/zip",
                detail="zip_or_office_encrypted",
            )
        office = _office_kind_from_zip(data)
        if office:
            candidates.append((office, 0.98, "ooxml zip layout"))
        else:
            candidates.append((DetectedFormat.ZIP, 0.85, "zip magic"))

    for magic, fmt in _IMAGE_MAGIC:
        if data.startswith(magic):
            if fmt == DetectedFormat.WEBP and len(data) >= 12 and data[8:12] != b"WEBP":
                continue
            candidates.append((fmt, 0.99, "image magic"))
            break

    text_fmt, text_conf = _sniff_text_format(data)
    if text_fmt:
        candidates.append((text_fmt, text_conf, "text heuristic"))

    if not candidates:
        # Extension tiebreaker only when sniffing failed
        if extension_hint:
            ext = extension_hint.lower().lstrip(".")
            ext_map = {
                "pdf": DetectedFormat.PDF,
                "csv": DetectedFormat.CSV,
                "tsv": DetectedFormat.TSV,
                "xml": DetectedFormat.XML,
                "yaml": DetectedFormat.YAML,
                "yml": DetectedFormat.YAML,
                "toml": DetectedFormat.TOML,
                "json": DetectedFormat.JSON,
                "xlsx": DetectedFormat.XLSX,
                "docx": DetectedFormat.DOCX,
                "pptx": DetectedFormat.PPTX,
                "zip": DetectedFormat.ZIP,
                "png": DetectedFormat.PNG,
                "jpg": DetectedFormat.JPEG,
                "jpeg": DetectedFormat.JPEG,
            }
            if ext in ext_map:
                return DetectionResult(ext_map[ext], 0.3, detail="extension tiebreaker only")
        return DetectionResult(DetectedFormat.UNKNOWN, 0.0)

    candidates.sort(key=lambda c: c[1], reverse=True)
    best = candidates[0]
    # If magic and text disagree, prefer higher confidence; report in detail
    if len(candidates) > 1 and candidates[1][1] > best[1] * 0.9:
        detail = f"primary={best[2]}; alternate={candidates[1][0].value}({candidates[1][1]:.2f})"
    else:
        detail = best[2]
    if bom:
        detail = f"{detail}; bom={bom}"

    return DetectionResult(best[0], best[1], detail=detail)
