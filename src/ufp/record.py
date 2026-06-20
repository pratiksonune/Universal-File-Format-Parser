"""Unified Record contract — data, errors, and warnings never escape as exceptions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional


class RecordKind(str, Enum):
    DATA = "data"
    ERROR = "error"
    WARNING = "warning"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Record:
    """
    Single emission from parse().

    - kind: data | error | warning
    - format: detected or logical format (e.g. csv, pdf, security)
    - type: semantic subtype (e.g. row, page, zip_bomb, macro)
    - payload: JSON-friendly structure for data records
    - offset / length: byte range in source when applicable
    - reason: human-readable explanation for error/warning
    - severity: for warnings and security findings
    - sequence: monotonic index for ordering (page, slide, row chunk)
    - meta: extra structured context
    """

    kind: RecordKind
    format: str
    type: str
    payload: Any = None
    offset: Optional[int] = None
    length: Optional[int] = None
    reason: Optional[str] = None
    severity: Optional[Severity] = None
    sequence: Optional[int] = None
    meta: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "kind": self.kind.value,
            "format": self.format,
            "type": self.type,
        }
        if self.payload is not None:
            d["payload"] = self.payload
        if self.offset is not None:
            d["offset"] = self.offset
        if self.length is not None:
            d["length"] = self.length
        if self.reason is not None:
            d["reason"] = self.reason
        if self.severity is not None:
            d["severity"] = self.severity.value
        if self.sequence is not None:
            d["sequence"] = self.sequence
        if self.meta:
            d["meta"] = dict(self.meta)
        return d
