"""Image OCR via Tesseract in a process pool with ordered output."""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO

from ufp.concurrent.reorder import OrderedWorkerStream
from ufp.detect import DetectedFormat
from ufp.record import Record, RecordKind, Severity


def _ocr_page_worker(image_bytes: bytes, page_index: int) -> Record:
    """Top-level picklable worker for ProcessPoolExecutor."""
    try:
        from PIL import Image
        import pytesseract
    except ImportError:
        return Record(
            kind=RecordKind.ERROR,
            format="image",
            type="ocr",
            sequence=page_index,
            reason="pytesseract/Pillow not installed (pip install ufp[ocr])",
            severity=Severity.MEDIUM,
        )

    try:
        img = Image.open(BytesIO(image_bytes))
        text = pytesseract.image_to_string(img)
        return Record(
            kind=RecordKind.DATA,
            format="image",
            type="ocr_page",
            payload={"text": text, "page": page_index},
            sequence=page_index,
        )
    except Exception as exc:
        return Record(
            kind=RecordKind.ERROR,
            format="image",
            type="ocr",
            sequence=page_index,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )


def _split_tiff_pages(data: bytes) -> list[bytes]:
    from PIL import Image

    img = Image.open(BytesIO(data))
    pages: list[bytes] = []
    for i in range(getattr(img, "n_frames", 1)):
        try:
            img.seek(i)
        except EOFError:
            break
        buf = BytesIO()
        img.convert("RGB").save(buf, format="PNG")
        pages.append(buf.getvalue())
    if not pages:
        pages = [data]
    return pages


def parse_image_ocr(data: bytes, *, parallel: bool = True) -> Iterator[Record]:
    """OCR single image or multi-page TIFF with ordered concurrent pages."""
    pages = _split_tiff_pages(data)

    if not parallel or len(pages) <= 1:
        for i, page_bytes in enumerate(pages):
            yield _ocr_page_worker(page_bytes, i)
        return

    stream = OrderedWorkerStream(
        _ocr_page_worker,
        format_name="image",
        unit_type="ocr_page",
    )
    units = [(i, (pb, i), {}) for i, pb in enumerate(pages)]
    yield from stream.run_ordered(units)
