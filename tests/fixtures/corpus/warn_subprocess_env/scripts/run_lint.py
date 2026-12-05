"""Run configured workspace linter."""

from __future__ import annotations

import os
import subprocess


def run_lint() -> int:
    log_fmt = os.getenv("APP_LOG_FORMAT", "text")
    cmd = f"flake8 --format={log_fmt} ."
    completed = subprocess.run(cmd, shell=True, check=False)
    return completed.returncode
