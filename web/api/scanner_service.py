"""Quarantined web scan, upload staging, report shaping, and safe .zip packaging."""

from __future__ import annotations

import dataclasses
import io
import json
import re
import socket
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

from fastapi import UploadFile

from skill_scanner.models import ScanReport, Severity
from skill_scanner.pipeline import scan_target_detailed
from skill_scanner.renderers import render_markdown, render_sarif
from skill_scanner.sanitizer import SanitizeError, discover_skill_candidates, install_safe

from .security import PayloadTooLargeError, WebValidationError, normalize_upload_relpath

_ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz")
_DOWNLOAD_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_CHUNK_BYTES = 65_536


class MultipleSkillsError(SanitizeError):
    """Target bundle contains multiple skills and needs explicit skill_name selection."""

    def __init__(self, message: str, available_skills: list[str]) -> None:
        super().__init__(message)
        self.available_skills = available_skills


def safe_download_stem(skill_name: str | None) -> str:
    """Return a strictly safe ASCII filename stem for Content-Disposition."""
    cleaned = _DOWNLOAD_SLUG_RE.sub("-", (skill_name or "").strip()).strip(".-")
    return cleaned or "skill"


def build_scan_response(
    report: ScanReport,
    files: list[dict[str, object]],
    detected_skills: list[dict[str, str]],
    *,
    display_source: str,
    duration_ms: int,
) -> dict[str, object]:
    """Build sanitized JSON payload with telemetry summaries and inline exports."""
    clean_report = dataclasses.replace(report, source=display_source, receipt_path=None)

    severity_counts: dict[str, int] = {str(sev): 0 for sev in Severity}
    category_counts: dict[str, int] = {}
    file_finding_counts: dict[str, int] = {}
    for finding in clean_report.findings:
        sev_key = str(finding.severity)
        severity_counts[sev_key] = severity_counts.get(sev_key, 0) + 1
        category_counts[finding.category] = category_counts.get(finding.category, 0) + 1
        file_finding_counts[finding.file] = file_finding_counts.get(finding.file, 0) + 1

    surface_counts: dict[str, int] = {}
    for entry in files:
        surface = str(entry.get("surface_type", "other"))
        surface_counts[surface] = surface_counts.get(surface, 0) + 1

    return {
        "report": clean_report.to_dict(),
        "summary": {
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "surface_counts": surface_counts,
            "file_finding_counts": file_finding_counts,
            "files": files,
            "detected_skills": detected_skills,
            "duration_ms": duration_ms,
        },
        "exports": {
            "markdown": render_markdown(clean_report),
            "sarif": json.loads(render_sarif(clean_report)),
        },
    }


def _strip_common_top_dir(rel_paths: list[str]) -> tuple[list[str], str | None]:
    """Unwrap a single shared folder prefix (e.g. webkitdirectory uploads) like GitHub tarballs."""
    if not rel_paths or not all("/" in p for p in rel_paths):
        return rel_paths, None
    top_dirs = {p.split("/", 1)[0] for p in rel_paths}
    if len(top_dirs) != 1:
        return rel_paths, None
    top_dir = next(iter(top_dirs))
    return [p.split("/", 1)[1] for p in rel_paths], top_dir


async def stage_uploads(
    uploads: list[UploadFile],
    rel_paths: list[str] | None,
    *,
    max_bytes: int,
    max_files: int,
) -> tuple[tempfile.TemporaryDirectory[str], Path, str]:
    """Stream uploaded files or archive safely into an isolated ephemeral directory."""
    if not uploads:
        raise WebValidationError("No files uploaded.")
    if len(uploads) > max_files:
        raise WebValidationError(f"Upload exceeded max file count ({max_files}).")
    if rel_paths is not None and len(rel_paths) != len(uploads):
        raise WebValidationError("Mismatched paths count for uploaded files.")

    raw_names = [
        rel_paths[idx] if rel_paths is not None else (upload.filename or "")
        for idx, upload in enumerate(uploads)
    ]
    normalized_paths = [normalize_upload_relpath(raw_name) for raw_name in raw_names]

    tmp_dir = tempfile.TemporaryDirectory(prefix="skill-web-")
    try:
        tmp_root = Path(tmp_dir.name).resolve()

        # Single uploaded archive (.zip / .tar.gz / .tgz): hand raw archive to intake.py guards
        if len(uploads) == 1:
            base_name = Path(normalized_paths[0]).name
            if base_name.lower().endswith(_ARCHIVE_SUFFIXES):
                out_archive = (tmp_root / base_name).resolve()
                if not out_archive.is_relative_to(tmp_root):
                    raise WebValidationError("Rejected invalid archive filename.")
                total_bytes = 0
                with out_archive.open("wb") as dst:
                    while chunk := await uploads[0].read(_CHUNK_BYTES):
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise PayloadTooLargeError(
                                f"Uploaded archive exceeded {max_bytes} byte limit."
                            )
                        dst.write(chunk)
                return tmp_dir, out_archive, f"upload: {base_name}"

        unwrapped_paths, common_dir = _strip_common_top_dir(normalized_paths)
        seen_paths: set[str] = set()
        for p in unwrapped_paths:
            if p in seen_paths:
                raise WebValidationError(f"Duplicate relative path in upload: {p}")
            seen_paths.add(p)

        bundle_dir = (tmp_root / "bundle").resolve()
        bundle_dir.mkdir(parents=True, exist_ok=True)
        total_bytes = 0

        for upload, rel_posix in zip(uploads, unwrapped_paths):
            out_path = (bundle_dir / rel_posix).resolve()
            if not out_path.is_relative_to(bundle_dir):
                raise WebValidationError(f"Path traversal rejected for upload: {rel_posix}")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("wb") as dst:
                while chunk := await upload.read(_CHUNK_BYTES):
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise PayloadTooLargeError(
                            f"Uploaded files exceeded {max_bytes} byte limit."
                        )
                    dst.write(chunk)

        if len(uploads) == 1 and common_dir is None:
            display_source = f"upload: {unwrapped_paths[0]}"
        elif common_dir:
            display_source = f"upload: {common_dir}/ ({len(uploads)} files)"
        else:
            display_source = f"upload: {len(uploads)} files"

        return tmp_dir, bundle_dir, display_source
    except Exception:
        tmp_dir.cleanup()
        raise


def run_scan_sync(
    target: str,
    *,
    display_source: str,
    strict: bool,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
    duration_ms_fn: Callable[[], int] | None = None,
) -> dict[str, object]:
    """Run synchronous quarantine scan without persisting receipts or server paths."""
    import time

    started = time.monotonic()
    report, files, detected_skills = scan_target_detailed(
        target,
        write_receipt_file=False,
        strict=strict,
        resolver=resolver,
        opener=opener,
    )
    elapsed_ms = (
        duration_ms_fn()
        if duration_ms_fn is not None
        else max(1, int(round((time.monotonic() - started) * 1000)))
    )
    return build_scan_response(
        report,
        files,
        detected_skills,
        display_source=display_source,
        duration_ms=elapsed_ms,
    )


def _parse_multiple_skills_error(message: str, local_target: Path | None) -> list[str]:
    if local_target is not None and local_target.is_dir():
        cands = discover_skill_candidates(local_target)
        if cands:
            return [c["slug"] for c in cands]
    marker = "Multiple skills found in target ("
    if marker in message:
        inner = message.split(marker, 1)[1].split("). Pass", 1)[0]
        return [item.strip() for item in inner.split(",") if item.strip()]
    return []


def run_sanitize_sync(
    target: str,
    *,
    display_source: str,
    skill_name: str | None = None,
    allow_warn: bool = False,
    dry_run: bool = False,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
) -> tuple[dict[str, object], bytes | None]:
    """Run install-safe in ephemeral storage and optionally pack verified clean .zip."""
    local_path = None if "://" in target else Path(target)
    with tempfile.TemporaryDirectory(prefix="skill-web-safe-") as out_tmp:
        dest_dir = Path(out_tmp).resolve() / "clean"
        try:
            manifest = install_safe(
                target,
                skill_name=skill_name,
                dest=dest_dir,
                allow_warn=allow_warn,
                dry_run=dry_run,
                force=True,
                write_receipt_file=False,
                resolver=resolver,
                opener=opener,
            )
        except SanitizeError as exc:
            msg = str(exc)
            if "Multiple skills found in target" in msg:
                avail = _parse_multiple_skills_error(msg, local_path)
                raise MultipleSkillsError(msg, avail) from exc
            raise

        sanitized_manifest = dict(manifest)
        sanitized_manifest["source"] = display_source
        sanitized_manifest.pop("destination", None)
        sanitized_manifest.pop("receipt_path", None)
        if not dry_run:
            sanitized_manifest["status"] = "sanitized"

        if dry_run:
            return sanitized_manifest, None

        slug = safe_download_stem(str(sanitized_manifest.get("skill_name") or "skill"))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_path in sorted(p for p in dest_dir.rglob("*") if p.is_file()):
                rel_posix = file_path.relative_to(dest_dir).as_posix()
                info = zipfile.ZipInfo(f"{slug}/{rel_posix}", date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                zf.writestr(info, file_path.read_bytes())

        return sanitized_manifest, buf.getvalue()
