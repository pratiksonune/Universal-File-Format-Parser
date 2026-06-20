#!/usr/bin/env python3
"""Generate malformed / malicious sample bytes for tests."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "fixtures" / "generated"
OUT.mkdir(parents=True, exist_ok=True)


def write(name: str, data: bytes) -> Path:
    p = OUT / name
    p.write_bytes(data)
    return p


def zip_bomb() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # Highly compressible payload
        zf.writestr("bomb.txt", b"0" * (5 * 1024 * 1024))
    return buf.getvalue()


def path_traversal_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/passwd", b"fake")
    return buf.getvalue()


def billion_laughs_xml() -> bytes:
    return b"""<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY a "1234567890">
 <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
 <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<root>&c;</root>
"""


def xxe_xml() -> bytes:
    return b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'


def corrupt_json() -> bytes:
    return b'{"ok":1}{"bad":' + b"x" * 20 + b'}{"ok":2}'


def truncated_xlsx_from(path: Path) -> bytes:
    if path.exists():
        data = path.read_bytes()
        return data[: max(1000, len(data) // 3)]
    # minimal fake zip header
    return b"PK\x03\x04" + b"\x00" * 100


def pdf_with_js() -> bytes:
    return b"""%PDF-1.4
1 0 obj<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert('x'))>>>>endobj
xref
0 1
trailer<</Root 1 0 R>>
%%EOF
"""


def main() -> None:
    write("zip_bomb.zip", zip_bomb())
    write("path_traversal.zip", path_traversal_zip())
    write("billion_laughs.xml", billion_laughs_xml())
    write("xxe.xml", xxe_xml())
    write("corrupt.json", corrupt_json())
    write("truncated.xlsx", truncated_xlsx())
    write("pdf_js.pdf", pdf_with_js())
    print(f"Wrote fixtures to {OUT}")


def truncated_xlsx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("xl/workbook.xml", b"<workbook/>")
        zf.writestr("xl/worksheets/sheet1.xml", b"<worksheet/>")
    data = buf.getvalue()
    return data[: len(data) // 2]


if __name__ == "__main__":
    main()
 