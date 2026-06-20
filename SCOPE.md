# Scope note

## Fully implemented

- Record contract + `parse()` API  
- Format detection: PDF masquerading, OOXML vs ZIP, UTF-8 BOM + DOCX, encryption signals  
- CSV/TSV, XML (hardened), YAML, TOML, JSON stream recovery  
- PDF (per-page text + page numbers), PPTX (per-slide), DOCX (paragraph text), XLSX (2D grids)  
- Security scanner: zip bomb ratio, path traversal, XXE/billion-laughs patterns, Office macros, PDF JS  
- Process-pool reorder buffer with timeout and failing-worker tests  
- Automated tests + generated hostile fixtures  

## Partial

- **DOCX reading order:** paragraph-level only (not text boxes / headers).  
- **Truncated XLSX:** reports error + partial worksheet XML paths; full sparse grid recovery needs valid ZIP.  
- **Damaged PDF xref:** uses `pypdf` tolerant mode; exotic xref corruption may yield fewer pages.  
- **OCR:** requires optional `pytesseract` + system Tesseract; skipped gracefully if missing.  
- **Encrypted Office:** detected; no decryption.  

## Cut (time / risk)

- Audio/video Whisper pipeline (chose **image OCR** for Task 6).  
- Full native ZIP bomb nested extraction (metadata-only ratio checks).  
- Confidence-based multi-parser run when detection is ambiguous.  

## Why

Prioritized **no-crash**, detection edge cases, security caps, and ordered concurrency per grading rubric. A narrower, reliable library beats broad coverage that panics on hostile input.
