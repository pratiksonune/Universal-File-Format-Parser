"""Hardened XML → nested dict (no external entities)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
import xml.etree.ElementTree as ET

import defusedxml.ElementTree as DefusedET

from ufp.limits import MAX_XML_DEPTH, MAX_XML_INPUT_BYTES
from ufp.record import Record, RecordKind, Severity


def _element_to_dict(elem: ET.Element, depth: int = 0) -> Any:
    if depth > MAX_XML_DEPTH:
        raise ValueError(f"XML depth exceeds {MAX_XML_DEPTH}")
    children = list(elem)
    text = (elem.text or "").strip()
    if not children:
        if text:
            return text
        return elem.attrib or ""
    result: dict[str, Any] = dict(elem.attrib)
    child_map: dict[str, list] = {}
    for child in children:
        tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        child_map.setdefault(tag, []).append(_element_to_dict(child, depth + 1))
    for k, v in child_map.items():
        result[k] = v[0] if len(v) == 1 else v
    if text:
        result["_text"] = text
    return result


def parse_xml_bytes(data: bytes) -> Iterator[Record]:
    if len(data) > MAX_XML_INPUT_BYTES:
        yield Record(
            kind=RecordKind.ERROR,
            format="xml",
            type="size_limit",
            offset=0,
            reason=f"input exceeds {MAX_XML_INPUT_BYTES} bytes",
            severity=Severity.HIGH,
        )
        return

    try:
        root = DefusedET.fromstring(data)
    except Exception as exc:
        yield Record(
            kind=RecordKind.ERROR,
            format="xml",
            type="parse",
            offset=0,
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        return

    try:
        payload = {root.tag.split("}")[-1]: _element_to_dict(root)}
    except ValueError as exc:
        yield Record(
            kind=RecordKind.WARNING,
            format="xml",
            type="depth_limit",
            reason=str(exc),
            severity=Severity.MEDIUM,
        )
        payload = {"_truncated": True}

    yield Record(
        kind=RecordKind.DATA,
        format="xml",
        type="document",
        payload=payload,
    )
