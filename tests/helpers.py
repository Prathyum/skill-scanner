"""Shared test fixture builders for unit and end-to-end tests."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path


def make_bundle(root: Path, files: dict[str, str | bytes]) -> Path:
    """Create a skill or plugin directory populated with the given file map."""
    root.mkdir(parents=True, exist_ok=True)
    for rel_path, content in files.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return root


def make_zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    """Build an in-memory zip archive from a filename-to-content mapping."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(name, data)
    return buf.getvalue()


def make_targz_bytes(entries: dict[str, str | bytes], *, prefix: str = "") -> bytes:
    """Build an in-memory .tar.gz archive from a filename-to-content mapping."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in entries.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            info = tarfile.TarInfo(name=f"{prefix}{name}")
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()
