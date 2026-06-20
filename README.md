# Universal File & Format Parser (`ufp`)

Detect format from bytes, parse structured/text/document/media content, recover from corruption, and flag malicious patterns — all as a **stream of Records** (no escaping exceptions).

## Install

```bash
cd VISCR_ASSESMENT
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
# Optional OCR (requires Tesseract on PATH):
pip install -e ".[ocr]"
```

## Run tests

```bash
python scripts/generate_fixtures.py
pytest -q
```

## CLI

```bash
ufp-parse path/to/file.bin
```

## Five-line usage

```python
from ufp import parse

for rec in parse(open("data.bin", "rb").read()):
    if rec.kind == "data":
        print(rec.format, rec.type, rec.payload)
    else:
        print(rec.kind, rec.reason)
```

## Docs

- **DESIGN.md** — Record schema, detection, concurrency, security, write-up answers  
- **SCOPE.md** — what is complete vs cut  

## Language choice

**Python 3.10+** for strong ecosystem support (PDF, Office, XML, OCR) and picklable `ProcessPoolExecutor` workers for ordered parallel OCR.
