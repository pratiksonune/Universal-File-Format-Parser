# DESIGN.md — Universal File & Format Parser (`ufp`)

## 1. Record schema

Every emission from `parse(bytes)` is a **`Record`**:

| Field | Purpose |
|-------|---------|
| `kind` | `data` \| `error` \| `warning` |
| `format` | Logical format (`csv`, `pdf`, `security`, `meta`, …) |
| `type` | Subtype (`row`, `page`, `slide`, `zip_bomb`, `macro`, …) |
| `payload` | JSON-friendly body for `data` records |
| `offset` / `length` | Byte range in the original input when known |
| `reason` | Human-readable text for `error` / `warning` |
| `severity` | `info` … `critical` (warnings & security) |
| `sequence` | Stable ordering key (page, slide, row index) |
| `meta` | Extra structured context |

**Rules:** Exceptions never escape the library; they become `error` Records. Same bytes → same Record sequence (deterministic detection and parsers).

### Five-line usage

```python
from ufp import parse

data = open("report.pdf", "rb").read()
for record in parse(data):
    print(record.kind, record.format, record.type, record.payload or record.reason)
```

---

## 2. Public API

- **`parse(data: bytes, *, extension_hint=None, parallel_media=True) -> Iterator[Record]`**
  1. Emit `meta/detection` Record  
  2. Run security scanners (warnings only; no abort)  
  3. Dispatch to format parser (or encrypted / unknown error)

Extension hint is **tiebreaker only** when magic/heuristics fail.

---

## 3. Format detection (Task 2)

### XLSX vs DOCX vs PPTX (all ZIP)

Open as `ZipFile` (no full extract) and inspect:

1. **Path prefixes:** `xl/` → XLSX, `word/` → DOCX, `ppt/` → PPTX  
2. **`[Content_Types].xml`:** `spreadsheetml` / `wordprocessingml` / `presentationml`

Plain ZIP has none of these → `zip`.

### Magic vs content disagreement

We collect **candidates** with scores (0–1). Highest wins; if two are within 10%, `detail` notes the alternate. Extension adds at most 0.3 confidence only when sniffing finds nothing.

### Encryption without password

| Format | Signal |
|--------|--------|
| **PDF** | `/Encrypt`, `/Filter /Standard` in first 64 KiB |
| **ZIP / OOXML** | General-purpose bit 0 on local headers; `EncryptionInfo` + `EncryptedPackage` in ZIP listing |

Returns `encrypted` (not a crash, no decrypt attempt).

---

## 4. CSV delimiter guessing (Task 3)

For each candidate in `,;\t|`:

- Parse first ~20 non-empty lines with `csv.reader`  
- Score = (fraction of lines sharing the modal column count) × modal count  

**Wrong guess example:** `a,b|c` rows where the true delimiter is `|` but commas appear inside unquoted fields — column-count scoring may prefer `,` (see `test_delimiter_pipe_vs_comma_ambiguity`).

---

## 5. Dependencies (why Python)

| Library | Role |
|---------|------|
| `pypdf` | PDF text + tolerant xref |
| `python-docx` / `python-pptx` | OOXML text |
| `openpyxl` | XLSX grids |
| `defusedxml` + `lxml` | Safe XML |
| `pyyaml` | YAML |
| `tomli` | TOML |
| `Pillow` + optional `pytesseract` | OCR (Task 6) |

Python gives mature parsers and picklable process workers; we focus on composition, caps, and Record contract.

---

## 6. Concurrency & reorder buffer (Task 7)

**`OrderedWorkerStream`** uses `ProcessPoolExecutor`:

- Submit up to `2 × workers` tasks; store results in `buffer[index]`  
- Emit only when `next_index` is present  
- **Worst-case memory:** O(n) if index `0` finishes last — all other results wait in the buffer  
- **Hang:** when waiting for `next_index`, `future.result(timeout=WORKER_TIMEOUT_SEC)` then emit error Record and advance — stream never blocks forever  
- **Why processes not threads:** OCR/CPU-bound work avoids GIL; workers must be **top-level picklable functions**; pass **bytes + index**, not open handles or lambdas

---

## 7. Corruption recovery (Task 8)

| Format | Resync strategy | Garbage risk |
|--------|-----------------|--------------|
| **JSON stream** | On `JSONDecodeError`, error Record at `offset`, scan to next `{` or `[` | May mis-align on binary; next valid JSON might be wrong object |
| **PDF** | `strict=False`; per-page try/except; xref error as Record, pages already extracted kept | Damaged streams may yield partial/garbled text |
| **XLSX (ZIP)** | `BadZipFile` → list readable `xl/worksheets/*.xml` paths; full grid via openpyxl when intact | Partial XML does not rebuild grid — warnings only |

**Corrupt vs malicious:** Corrupt = unintentional damage (truncation, bad CRC, invalid UTF-8). Malicious = intentional abuse (zip bomb, XXE, macros, path traversal, PDF JS). Corrupt → `error` + recover data; malicious → `warning`/`security` with severity, no execution.

---

## 8. Malware scanner (Task 9)

**Trust boundary:** Scanner only reads bytes and ZIP central directory metadata — never executes macros, never expands bombs fully, never calls external URLs.

**Resource caps** (`limits.py`): max uncompressed aggregate, compression ratio, zip depth/entry count, XML depth/size, PDF page cap, worker timeout.

| Check | Detection |
|-------|-----------|
| Zip bomb | Ratio & aggregate uncompressed caps |
| Path traversal | `..` in entry names |
| XXE / billion laughs | `<!ENTITY` + `SYSTEM` / entity count |
| Office macros | `vbaProject.bin`, etc. |
| PDF JS | `/JavaScript`, `/Launch`, `/OpenAction` regex on bytes |

---

## 9. Architecture

```
parse()
  → detect() → meta Record
  → scan_all() → security warnings
  → dispatch → format parser → Records
```

Parsers live under `ufp/parsers/`; media OCR under `ufp/media/`; concurrency under `ufp/concurrent/`.

---

## 10. Scope honesty

See **SCOPE.md** for what is fully implemented vs partial (e.g. DOCX complex ordering, damaged PDF xref edge cases, OCR requires system Tesseract).
