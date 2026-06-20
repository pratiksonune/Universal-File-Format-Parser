"""CLI: ufp-parse <file>"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ufp import parse


def main() -> None:
    ap = argparse.ArgumentParser(description="Universal File Parser")
    ap.add_argument("path", type=Path)
    ap.add_argument("--ext", help="extension hint (tiebreaker only)", default=None)
    ap.add_argument("--no-parallel", action="store_true")
    args = ap.parse_args()
    data = args.path.read_bytes()
    for rec in parse(data, extension_hint=args.ext, parallel_media=not args.no_parallel):
        print(json.dumps(rec.to_dict(), default=str))


if __name__ == "__main__":
    main()
