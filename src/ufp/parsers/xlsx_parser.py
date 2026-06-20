"""XLSX → 2D arrays per sheet with sparse cell positions preserved."""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO
import zipfile

from openpyxl import load_workbook
from ufp.record import Record, RecordKind, Severity


def _sheet_to_grid(ws) -> list[list]:
    max_row = ws.max_row or 0
    max_col = ws.max_column or 0
    grid: list[list] = []
    for r in range(1, max_row + 1):
        row: list = []
        for c in range(1, max_col + 1):
            cell = ws.cell(row=r, column=c)
            row.append(cell.value)
        grid.append(row)
    return grid


def parse_xlsx_bytes(data: bytes) -> Iterator[Record]:
    truncated = False
    try:
        wb = load_workbook(BytesIO(data), read_only=True, data_only=True)
    except zipfile.BadZipFile as exc:
        # Truncated archive — attempt partial recovery via zip
        yield from _recover_truncated_xlsx(data, exc)
        return
    except Exception as exc:
        if "truncated" in str(exc).lower() or "unexpected end" in str(exc).lower():
            yield from _recover_truncated_xlsx(data, exc)
            return
        yield Record(
            kind=RecordKind.ERROR,
            format="xlsx",
            type="open",
            offset=0,
            reason=str(exc),
            severity=Severity.HIGH,
        )
        return

    for idx, name in enumerate(wb.sheetnames):
        try:
            ws = wb[name]
            grid = _sheet_to_grid(ws)
            yield Record(
                kind=RecordKind.DATA,
                format="xlsx",
                type="sheet",
                payload={"name": name, "rows": grid, "row_count": len(grid), "col_count": len(grid[0]) if grid else 0},
                sequence=idx,
            )
        except Exception as exc:
            yield Record(
                kind=RecordKind.ERROR,
                format="xlsx",
                type="sheet",
                sequence=idx,
                reason=f"sheet {name!r}: {exc}",
                severity=Severity.MEDIUM,
            )
    try:
        wb.close()
    except Exception:
        truncated = True

    if truncated:
        yield Record(
            kind=RecordKind.ERROR,
            format="xlsx",
            type="truncated",
            reason="workbook stream truncated",
            severity=Severity.MEDIUM,
        )


def _recover_truncated_xlsx(data: bytes, cause: Exception) -> Iterator[Record]:
    """Best-effort: parse any intact local zip entries for sheet XML."""
    yield Record(
        kind=RecordKind.ERROR,
        format="xlsx",
        type="truncated",
        offset=max(0, len(data) - 1),
        reason=f"truncated XLSX: {cause}",
        severity=Severity.MEDIUM,
    )
    try:
        zf = zipfile.ZipFile(BytesIO(data))
        sheet_files = sorted(n for n in zf.namelist() if n.startswith("xl/worksheets/") and n.endswith(".xml"))
        for i, path in enumerate(sheet_files):
            try:
                raw = zf.read(path)
                yield Record(
                    kind=RecordKind.WARNING,
                    format="xlsx",
                    type="partial_sheet",
                    payload={"path": path, "bytes": len(raw)},
                    sequence=i,
                    reason="partial XML only — full grid not recovered",
                )
            except Exception as exc:
                yield Record(
                    kind=RecordKind.ERROR,
                    format="xlsx",
                    type="sheet",
                    sequence=i,
                    reason=str(exc),
                    severity=Severity.MEDIUM,
                )
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="xlsx",
            type="recovery_failed",
            reason=str(exc),
            severity=Severity.HIGH,
        )
