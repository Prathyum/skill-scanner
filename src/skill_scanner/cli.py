"""Command-line entrypoint for Skill Scanner."""

from __future__ import annotations

import argparse
import sys

from . import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="skill-scan")
    parser.add_argument("--version", action="version", version=f"skill-scan {__version__}")
    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
