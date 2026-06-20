from pathlib import Path

import pytest

from ufp import parse
from ufp.record import RecordKind
from ufp.security.scanner import scan_all

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "generated"


def _warnings(records, type_substr: str):
    return [r for r in records if r.kind == RecordKind.WARNING and type_substr in r.type]


def test_zip_bomb_flagged():
    data = (FIXTURES / "zip_bomb.zip").read_bytes()
    w = _warnings(list(scan_all(data, "zip")), "zip_bomb")
    assert w


def test_path_traversal():
    data = (FIXTURES / "path_traversal.zip").read_bytes()
    w = _warnings(list(scan_all(data, "zip")), "path_traversal")
    assert w


def test_xxe_and_billion_laughs():
    for name, typ in [("xxe.xml", "xxe"), ("billion_laughs.xml", "billion_laughs")]:
        data = (FIXTURES / name).read_bytes()
        w = _warnings(list(scan_all(data, "xml")), typ)
        assert w, name


def test_pdf_js():
    data = (FIXTURES / "pdf_js.pdf").read_bytes()
    w = _warnings(list(scan_all(data, "pdf")), "pdf")
    assert w


def test_office_macro_marker():
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", b"<doc/>")
        zf.writestr("word/vbaProject.bin", b"fake")
    w = _warnings(list(scan_all(buf.getvalue(), "docx")), "office_macro")
    assert w
