"""Pretty-print local JSON files using Python standard library only."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def format_file(path: Path, indent: int) -> str:
    data = json.loads(path.read_text(encoding="utf-8"))
    return json.dumps(data, indent=indent, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Format a JSON file deterministically.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--indent", type=int, default=2)
    args = parser.parse_args()
    print(format_file(args.path, args.indent), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
