import struct
from io import BytesIO
import zipfile

import pytest

from ufp.detect import DetectedFormat, detect


def test_pdf_renamed_csv():
    data = b"%PDF-1.4\n1 0 obj\nendobj\nxref\ntrailer\n%%EOF"
    r = detect(data, extension_hint="csv")
    assert r.format == DetectedFormat.PDF
    assert r.confidence > 0.9


def test_xlsx_not_plain_zip():
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'></Types>")
        zf.writestr("xl/workbook.xml", b"<workbook/>")
    data = buf.getvalue()
    r = detect(data, extension_hint="zip")
    assert r.format == DetectedFormat.XLSX


def test_docx_with_utf8_bom():
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", b"<w:document/>")
    data = b"\xef\xbb\xbf" + buf.getvalue()
    r = detect(data)
    assert r.format == DetectedFormat.DOCX


def test_encrypted_zip_flags():
    # Local file header: general-purpose bit 0 set at offset 6
    data = b"PK\x03\x04\x14\x00" + struct.pack("<H", 0x1) + b"\x00" * 22
    r = detect(data)
    assert r.format == DetectedFormat.ENCRYPTED


def test_pdf_encrypt_marker():
    data = b"%PDF-1.4\n/Encrypt /Filter /Standard\n%%EOF"
    r = detect(data)
    assert r.format == DetectedFormat.ENCRYPTED
