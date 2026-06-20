from ufp.parsers.toml_parser import parse_toml_bytes
from ufp.parsers.xml_parser import parse_xml_bytes
from ufp.parsers.yaml_parser import parse_yaml_bytes
from ufp.record import RecordKind


def test_xml_nested():
    data = b"<root><item id='1'><name>a</name></item></root>"
    rec = next(parse_xml_bytes(data))
    assert rec.kind == RecordKind.DATA
    assert "root" in rec.payload


def test_yaml_nested():
    data = b"map:\n  list:\n    - one\n    - two\n"
    rec = next(parse_yaml_bytes(data))
    assert rec.payload["map"]["list"] == ["one", "two"]


def test_toml_tables():
    data = b'[[people]]\nname = "Ann"\n'
    rec = next(parse_toml_bytes(data))
    assert rec.payload["people"][0]["name"] == "Ann"
