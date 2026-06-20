"""Universal File & Format Parser."""

from ufp.api import parse
from ufp.record import Record, RecordKind, Severity

__all__ = ["parse", "Record", "RecordKind", "Severity"]
__version__ = "0.1.0"
