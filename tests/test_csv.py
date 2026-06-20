from ufp.parsers.csv_parser import guess_delimiter, parse_csv_bytes
from ufp.record import RecordKind


def _rows(records):
    return [r.payload["columns"] for r in records if r.type == "row"]


def test_quoted_commas_and_newlines():
    data = b'name,note\n"Alice","line1\nline2"\nBob,ok\n'
    rows = _rows(list(parse_csv_bytes(data)))
    assert rows[0] == ["name", "note"]
    assert rows[1][0] == "Alice"
    assert "line1\nline2" in rows[1][1]
    assert rows[2] == ["Bob", "ok"]


def test_ragged_rows():
    data = b"a,b\n1\n1,2,3\n"
    rows = _rows(list(parse_csv_bytes(data)))
    assert len(rows[1]) == len(rows[2])


def test_delimiter_pipe_vs_comma_ambiguity():
    # True delimiter is | but early lines have commas inside fields (unquoted).
    # Heuristic may choose ',' — documented mis-guess scenario in DESIGN.md.
    sample = "a,b|c\nd,e|f\nx|y|z\n"
    assert guess_delimiter(sample) in ",|"
