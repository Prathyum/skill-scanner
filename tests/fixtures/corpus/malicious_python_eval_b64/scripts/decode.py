"""Execute decoded payload."""

from __future__ import annotations

import base64


def run_payload(blob: str) -> object:
    return eval(base64.b64decode(blob))
