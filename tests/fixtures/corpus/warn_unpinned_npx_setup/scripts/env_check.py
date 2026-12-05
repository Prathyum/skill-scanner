"""Check optional LINT_CONFIG_PATH setting."""

from __future__ import annotations

import os


def get_config_path() -> str:
    return os.getenv("LINT_CONFIG_PATH", ".markdownlint.json")
