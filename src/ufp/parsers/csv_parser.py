"""CSV/TSV parser with delimiter guessing and ragged rows."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from typing import Optional

from ufp.record import Record, RecordKind


def guess_delimiter(sample: str, candidates: str = ",;\t|") -> str:
    """
    Score delimiters by consistency of field counts on the first N lines.
    Known failure mode: European decimals use comma as decimal separator in
    unquoted numeric columns while semicolon is the real delimiter — if the
    file has no header and many comma-containing numbers, we may pick ','.
    """
    lines = [ln for ln in sample.splitlines() if ln.strip()][:20]
    if not lines:
        return ","

    best_delim = ","
    best_score = -1.0
    for delim in candidates:
        counts = []
        for line in lines:
            try:
                row = next(csv.reader([line], delimiter=delim))
            except csv.Error:
                counts.append(-1)
                continue
            counts.append(len(row))
        if not counts or max(counts) <= 1:
            continue
        # Prefer stable column count and more than one column
        mode = max(set(counts), key=counts.count)
        stability = counts.count(mode) / len(counts)
        score = stability * mode
        if score > best_score:
            best_score = score
            best_delim = delim
    return best_delim


def parse_csv_bytes(
    data: bytes,
    *,
    forced_delim: Optional[str] = None,
    format_name: str = "csv",
) -> Iterator[Record]:
    text = data.decode("utf-8", errors="replace")
    delim = forced_delim or guess_delimiter(text[:4096])
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    rows_list = list(reader)
    max_cols = max((len(r) for r in rows_list), default=0)
    seq = 0
    for row in rows_list:
        padded = row + [""] * (max_cols - len(row))
        yield Record(
            kind=RecordKind.DATA,
            format=format_name,
            type="row",
            payload={"columns": padded, "delimiter": delim},
            sequence=seq,
        )
        seq += 1

    yield Record(
        kind=RecordKind.DATA,
        format=format_name,
        type="document",
        payload={"row_count": seq, "delimiter": delim, "column_count": max_cols},
    )
