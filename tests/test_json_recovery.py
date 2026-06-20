from pathlib import Path

from ufp.parsers.json_stream import parse_json_stream
from ufp.record import RecordKind

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "generated"


def test_corrupt_json_recovers():
    data = (FIX / "corrupt.json").read_bytes() if (FIX / "corrupt.json").exists() else b'{"ok":1}{bad}{"ok":2}'
    records = list(parse_json_stream(data))
    kinds = [r.kind for r in records]
    assert RecordKind.ERROR in kinds
    assert RecordKind.DATA in kinds
    payloads = [r.payload for r in records if r.kind == RecordKind.DATA]
    assert payloads[0] == {"ok": 1}
    assert payloads[-1] == {"ok": 2}
