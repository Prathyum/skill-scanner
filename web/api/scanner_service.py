"""Quarantined web scan, upload staging, report shaping, and safe .zip packaging."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import re
import socket
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Callable

from fastapi import UploadFile

from skill_scanner.intake import StagedBundle, stage_target
from skill_scanner.inventory import build_inventory
from skill_scanner.models import (
    BundleInventory,
    CapabilityDiffItem,
    DeclaredCapabilities,
    Finding,
    ObservedCapabilities,
    ReviewBrief,
    ScanReport,
    Severity,
    Verdict,
    redact_source_url,
)
from skill_scanner.pipeline import scan_target, scan_target_detailed
from skill_scanner.renderers import render_markdown, render_sarif
from skill_scanner.sanitizer import (
    MultipleSkillsFoundError,
    SanitizeError,
    SkillNotFoundError,
    UnsafeSkillError,
    discover_skill_candidates_from_inventory,
    sanitize_staged_candidate,
    validate_skill_slug,
)
from skill_scanner.verdict import compute_score, determine_verdict

from .security import PayloadTooLargeError, WebValidationError, normalize_upload_relpath

_ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz")
_DOWNLOAD_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_CHUNK_BYTES = 65_536
_VERDICT_TO_SKILL_STATUS = {
    str(Verdict.PASS): "clean",
    str(Verdict.WARN): "warn",
    str(Verdict.BLOCK): "block",
}
_EXPORTS_AVAILABLE = ["markdown", "sarif", "json", "html"]


class ContentChangedError(Exception):
    """Target bundle digest or resolved source changed since scan (HTTP 409)."""

    def __init__(
        self,
        message: str,
        *,
        expected_bundle_sha256: str,
        actual_bundle_sha256: str,
    ) -> None:
        super().__init__(message)
        self.expected_bundle_sha256 = expected_bundle_sha256
        self.actual_bundle_sha256 = actual_bundle_sha256


class PreviewMismatchError(SanitizeError):
    """Sanitized preview digest does not match expected preview (HTTP 409)."""

    def __init__(
        self,
        message: str,
        expected_preview_digest: str = "",
        actual_preview_digest: str = "",
    ) -> None:
        super().__init__(message)
        self.expected_preview_digest = expected_preview_digest
        self.actual_preview_digest = actual_preview_digest


def check_deadline(deadline: float | None, stage: str = "") -> float | None:
    """Raise TimeoutError if cooperative worker deadline has expired; return remaining seconds."""
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        msg = f"Scan exceeded deadline during {stage}." if stage else "Scan exceeded deadline."
        raise TimeoutError(msg)
    return remaining


class _DeadlineResponseProxy:
    """Wrap an HTTP response stream so reads enforce the cooperative worker deadline."""

    def __init__(self, resp: object, deadline: float) -> None:
        self._resp = resp
        self._deadline = deadline

    def read(self, amt: int | None = -1) -> bytes:
        check_deadline(self._deadline, "remote read")
        if amt is None:
            return self._resp.read()  # type: ignore[attr-defined]
        return self._resp.read(amt)  # type: ignore[attr-defined]

    def __getattr__(self, name: str) -> object:
        return getattr(self._resp, name)

    def __enter__(self) -> _DeadlineResponseProxy:
        check_deadline(self._deadline, "remote read")
        enter = getattr(self._resp, "__enter__", None)
        if callable(enter):
            enter()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> object:
        exit_fn = getattr(self._resp, "__exit__", None)
        if callable(exit_fn):
            return exit_fn(exc_type, exc_val, exc_tb)
        close_fn = getattr(self._resp, "close", None)
        if callable(close_fn):
            close_fn()
        return False


def _wrap_deadline_opener(
    opener: Callable[[str, dict[str, str], float], object] | None,
    *,
    deadline: float | None,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
) -> Callable[[str, dict[str, str], float], object] | None:
    """Wrap outbound URL opener to enforce remaining cooperative worker deadline."""
    if deadline is None:
        return opener
    if opener is not None:

        def _wrapped(url: str, headers: dict[str, str], timeout: float) -> object:
            remaining = check_deadline(deadline, "remote fetch")
            assert remaining is not None
            effective = min(timeout, remaining) if timeout > 0 else remaining
            return _DeadlineResponseProxy(opener(url, headers, effective), deadline)

        return _wrapped

    from skill_scanner.intake import _default_opener, _resolve_and_validate_remote_url

    def _default_with_deadline(url: str, headers: dict[str, str], timeout: float) -> object:
        remaining = check_deadline(deadline, "remote fetch")
        assert remaining is not None
        effective = min(timeout, remaining) if timeout > 0 else remaining
        host, _port, validated_ip = _resolve_and_validate_remote_url(url, resolver=resolver)
        resp = _default_opener(
            url,
            headers,
            effective,
            validated_ip=validated_ip,
            server_hostname=host,
        )
        return _DeadlineResponseProxy(resp, deadline)

    return _default_with_deadline


def _build_verified_zip_and_output_sha(
    root_dir: Path,
    *,
    zip_prefix: str | None = None,
) -> tuple[bytes, str]:
    """Pack deterministic .zip from root_dir and compute content-bound SHA-256 over packed bytes."""
    files = sorted(
        (p.relative_to(root_dir).as_posix(), p)
        for p in root_dir.rglob("*")
        if p.is_file()
    )
    hasher = hashlib.sha256()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix, file_path in files:
            raw_bytes = file_path.read_bytes()
            file_sha = hashlib.sha256(raw_bytes).hexdigest()
            hasher.update(rel_posix.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(file_sha.encode("ascii"))
            hasher.update(b"\n")
            arc_name = f"{zip_prefix}/{rel_posix}" if zip_prefix else rel_posix
            if not zip_prefix:
                validate_skill_slug(rel_posix.split("/", 1)[0])
            info = zipfile.ZipInfo(arc_name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, raw_bytes)
    return buf.getvalue(), hasher.hexdigest()


def _compute_preview_digest(
    *,
    bundle_sha256: str,
    included_skill_ids: list[str],
    allow_warn: bool,
    kept_files: list[str],
    post_scan_verdict: str,
    post_scan_score: int,
    sanitized_output_sha256: str,
) -> str:
    """Compute deterministic SHA-256 hex digest binding previewed options and sanitized output bytes."""
    payload = {
        "bundle_sha256": bundle_sha256,
        "included_skill_ids": list(included_skill_ids),
        "allow_warn": bool(allow_warn),
        "kept_files": sorted(kept_files),
        "post_scan_verdict": str(post_scan_verdict),
        "post_scan_score": int(post_scan_score),
        "sanitized_output_sha256": str(sanitized_output_sha256),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def safe_download_stem(skill_name: str | None) -> str:
    """Return a strictly safe ASCII filename stem for Content-Disposition."""
    cleaned = _DOWNLOAD_SLUG_RE.sub("-", (skill_name or "").strip()).strip(".-")
    return cleaned or "skill"


def _file_in_subpath(rel_path: str, subpath: str) -> bool:
    if subpath == ".":
        return True
    return rel_path == subpath or rel_path.startswith(f"{subpath}/")


def build_scan_response(
    report: ScanReport,
    files: list[dict[str, object]],
    detected_skills: list[dict[str, str]],
    *,
    display_source: str,
    duration_ms: int,
    include_exports: bool = False,
) -> dict[str, object]:
    """Build sanitized JSON payload with telemetry summaries and optional exports."""
    clean_report = dataclasses.replace(report, source=redact_source_url(display_source), receipt_path=None)

    severity_counts: dict[str, int] = {str(sev): 0 for sev in Severity}
    category_counts: dict[str, int] = {}
    file_finding_counts: dict[str, int] = {}
    for finding in clean_report.findings:
        sev_key = str(finding.severity)
        severity_counts[sev_key] = severity_counts.get(sev_key, 0) + 1
        category_counts[finding.category] = category_counts.get(finding.category, 0) + 1
        file_finding_counts[finding.file] = file_finding_counts.get(finding.file, 0) + 1

    enriched_skills: list[dict[str, object]] = []
    matched_finding_ids: set[int] = set()
    for skill in detected_skills:
        subpath = str(skill.get("subpath") or ".")
        skill_findings = [
            (idx, f)
            for idx, f in enumerate(clean_report.findings)
            if _file_in_subpath(f.file, subpath)
        ]
        for idx, _f in skill_findings:
            matched_finding_ids.add(idx)

        only_findings = [f for _idx, f in skill_findings]
        max_sev = (
            max((f.severity for f in only_findings), key=lambda s: s.rank)
            if only_findings
            else None
        )
        skill_score = compute_score(only_findings)
        skill_verdict, _skill_code = determine_verdict(only_findings, skill_score)
        skill_status = _VERDICT_TO_SKILL_STATUS.get(str(skill_verdict), "block")

        enriched_skills.append(
            {
                **skill,
                "finding_count": len(skill_findings),
                "max_severity": str(max_sev) if max_sev is not None else None,
                "score": skill_score,
                "status": skill_status,
            }
        )

    repo_level_finding_count = len(clean_report.findings) - len(matched_finding_ids)

    surface_counts: dict[str, int] = {}
    for entry in files:
        surface = str(entry.get("surface_type", "other"))
        surface_counts[surface] = surface_counts.get(surface, 0) + 1

    payload: dict[str, object] = {
        "report": clean_report.to_dict(),
        "summary": {
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "surface_counts": surface_counts,
            "file_finding_counts": file_finding_counts,
            "files": files,
            "detected_skills": enriched_skills,
            "repo_level_finding_count": repo_level_finding_count,
            "duration_ms": duration_ms,
        },
        "exports_available": list(_EXPORTS_AVAILABLE),
    }
    if include_exports:
        payload["exports"] = {
            "markdown": render_markdown(clean_report),
            "sarif": json.loads(render_sarif(clean_report)),
        }
    return payload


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
    deadline: float | None = None,
) -> tuple[tempfile.TemporaryDirectory[str], Path, str]:
    """Stream uploaded files or archive safely into an isolated ephemeral directory."""
    check_deadline(deadline, "upload staging")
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
                    while True:
                        check_deadline(deadline, "upload staging")
                        chunk = await uploads[0].read(_CHUNK_BYTES)
                        if not chunk:
                            break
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
            check_deadline(deadline, "upload staging")
            out_path = (bundle_dir / rel_posix).resolve()
            if not out_path.is_relative_to(bundle_dir):
                raise WebValidationError(f"Path traversal rejected for upload: {rel_posix}")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("wb") as dst:
                while True:
                    check_deadline(deadline, "upload staging")
                    chunk = await upload.read(_CHUNK_BYTES)
                    if not chunk:
                        break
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
    include_exports: bool = False,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
    duration_ms_fn: Callable[[], int] | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Run synchronous quarantine scan without persisting receipts or server paths."""
    check_deadline(deadline, "pre-scan")
    started = time.monotonic()
    bounded_opener = _wrap_deadline_opener(opener, deadline=deadline, resolver=resolver)
    report, files, detected_skills = scan_target_detailed(
        target,
        write_receipt_file=False,
        strict=strict,
        resolver=resolver,
        opener=bounded_opener,
    )
    check_deadline(deadline, "post-scan")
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
        include_exports=include_exports,
    )


def _verify_expected_binding(
    inventory: BundleInventory,
    *,
    staged_resolved_source: str | None,
    expected_bundle_sha256: str | None,
    expected_resolved_source: str | None,
) -> None:
    """Enforce immutable bundle SHA-256 (and optional resolved_source) binding."""
    cleaned_sha = (expected_bundle_sha256 or "").strip().lower()
    if cleaned_sha and inventory.bundle_sha256.lower() != cleaned_sha:
        raise ContentChangedError(
            (
                f"Target bundle content changed since scan "
                f"(expected {cleaned_sha[:12]}..., got {inventory.bundle_sha256[:12]}...). "
                "Please run a fresh scan."
            ),
            expected_bundle_sha256=cleaned_sha,
            actual_bundle_sha256=inventory.bundle_sha256,
        )

    cleaned_src = (expected_resolved_source or "").strip()
    if cleaned_src and staged_resolved_source != cleaned_src:
        raise ContentChangedError(
            (
                f"Target resolved source changed since scan "
                f"(expected {cleaned_src}, got {staged_resolved_source or 'none'}). "
                "Please run a fresh scan."
            ),
            expected_bundle_sha256=cleaned_sha,
            actual_bundle_sha256=inventory.bundle_sha256,
        )


def _resolve_multi_candidates(
    candidates: list[dict[str, str]],
    *,
    skill_name: str | None,
    skill_names: list[str] | None,
    root_dir_name: str,
) -> list[dict[str, str]]:
    if skill_name == "__all_clean__" and not skill_names:
        return list(candidates)

    seen_ids: set[str] = set()
    selected: list[dict[str, str]] = []
    avail_slugs = ", ".join(c["slug"] for c in candidates)

    for raw in skill_names or []:
        cleaned = raw.strip()
        if not cleaned:
            continue

        exact_id = [c for c in candidates if c["id"] == cleaned]
        if not exact_id:
            exact_id = [c for c in candidates if c["id"].lower() == cleaned.lower()]
        if len(exact_id) == 1:
            cand = exact_id[0]
        else:
            wanted_lower = cleaned.lower()
            matches: list[dict[str, str]] = []
            for cand_item in candidates:
                subpath = cand_item["subpath"]
                dir_name = root_dir_name if subpath == "." else Path(subpath).name
                if (
                    cand_item["slug"].lower() == wanted_lower
                    or (cand_item.get("declared_name") and cand_item["declared_name"].lower() == wanted_lower)
                    or dir_name.lower() == wanted_lower
                ):
                    matches.append(cand_item)
            if not matches:
                raise SkillNotFoundError(
                    f"Skill '{cleaned}' not found. Available: {avail_slugs}",
                    requested=cleaned,
                    candidates=candidates,
                )
            if len(matches) > 1:
                avail_ids = ", ".join(c["id"] for c in matches)
                raise MultipleSkillsFoundError(
                    f"Multiple skills match '{cleaned}' ({avail_ids}). Select by candidate id.",
                    candidates=matches,
                )
            cand = matches[0]

        if cand["id"] not in seen_ids:
            seen_ids.add(cand["id"])
            selected.append(cand)

    if not selected:
        raise SanitizeError("Select at least one skill to sanitize.")
    return selected


def _derive_bundle_slug(display_source: str) -> str:
    src = (display_source or "").strip()
    if "github.com/" in src:
        parts = [p for p in src.split("github.com/", 1)[1].split("/") if p]
        if len(parts) >= 2:
            return safe_download_stem(parts[1])
    if src.startswith("upload:"):
        tail = src.split("upload:", 1)[1].strip().split("/")[0].split(" ")[0]
        for suffix in _ARCHIVE_SUFFIXES:
            if tail.lower().endswith(suffix):
                tail = tail[: -len(suffix)]
        return safe_download_stem(tail)
    return "skill-bundle"


def _run_multi_sanitize(
    staged: StagedBundle,
    inventory: BundleInventory,
    *,
    display_source: str,
    skill_name: str | None,
    skill_names: list[str] | None,
    allow_warn: bool,
    dry_run: bool,
    expected_preview_digest: str | None = None,
    deadline: float | None = None,
) -> tuple[dict[str, object], bytes | None]:
    check_deadline(deadline, "multi-skill discovery")
    candidates = discover_skill_candidates_from_inventory(inventory)
    if not candidates:
        raise SkillNotFoundError(
            f"No SKILL.md found inside target: {display_source}",
            candidates=[],
        )

    selected_candidates = _resolve_multi_candidates(
        candidates,
        skill_name=skill_name,
        skill_names=skill_names,
        root_dir_name=staged.root_path.name,
    )

    selected_ids = {c["id"] for c in selected_candidates}
    selected_subpaths = [c["subpath"] for c in selected_candidates]

    included_skills: list[str] = []
    included_candidates: list[dict[str, str]] = []
    skipped_skills: list[dict[str, str]] = []
    kept_files: list[str] = []
    stripped_items: list[dict[str, str]] = []
    sanitized_files: list[dict[str, object]] = []

    # Record repo-level harness/hook/rule files stripped outside selected skills
    repo_harness_names = {"hooks.json", "mcp_config.json", ".mcp.json", "plugin.json", "AGENTS.md", "GEMINI.md", "CLAUDE.md"}
    repo_harness_dirs = {"hooks", "rules", ".claude-plugin", ".antigravity-plugin", ".gemini-plugin"}
    for sf in staged.files:
        if any(_file_in_subpath(sf.rel_path, sub) for sub in selected_subpaths):
            continue
        parts = sf.rel_path.split("/")
        fname = parts[-1]
        if fname in repo_harness_names or any(p in repo_harness_dirs for p in parts[:-1]):
            stripped_items.append(
                {"path": sf.rel_path, "reason": "Stripped repo-level hook, config, or rule file"}
            )

    # Note unselected skills
    for c in candidates:
        if c["id"] not in selected_ids:
            skipped_skills.append(
                {"skill_name": c["slug"], "id": c["id"], "reason": "Excluded from selection"}
            )

    with tempfile.TemporaryDirectory(prefix="skill-web-safe-multi-") as out_tmp:
        dest_root = Path(out_tmp).resolve()
        for cand in selected_candidates:
            check_deadline(deadline, f"sanitizing {cand['id']}")
            folder_slug = validate_skill_slug(cand["slug"])
            skill_dest = dest_root / folder_slug
            try:
                manifest = sanitize_staged_candidate(
                    staged,
                    inventory,
                    candidate_id_or_name=cand["id"],
                    allow_warn=allow_warn,
                    dest_dir=skill_dest,
                    dry_run=False,
                    force=True,
                    write_receipt_file=False,
                    source_display=display_source,
                )
            except (UnsafeSkillError, SanitizeError) as exc:
                skipped_skills.append({"skill_name": folder_slug, "id": cand["id"], "reason": str(exc)})
                continue

            actual_slug = validate_skill_slug(str(manifest.get("skill_name") or folder_slug))
            included_skills.append(actual_slug)
            included_candidates.append(cand)
            for p in manifest.get("kept_files") or []:
                kept_files.append(f"{actual_slug}/{p}")
            for item in manifest.get("stripped_items") or []:
                if item.get("reason") != "Outside isolated skill directory":
                    stripped_items.append(
                        {
                            "path": f"{actual_slug}/{item.get('path', '')}",
                            "reason": str(item.get("reason") or ""),
                        }
                    )
            for item in manifest.get("sanitized_files") or []:
                sanitized_files.append(
                    {
                        "path": f"{actual_slug}/{item.get('path', '')}",
                        "actions": item.get("actions") or [],
                    }
                )

        if not included_skills:
            raise UnsafeSkillError("No clean skills could be extracted from this target.")

        check_deadline(deadline, "assembled post-scan")
        assembled_report = scan_target(str(dest_root), write_receipt_file=False)
        allowed_verdicts = {Verdict.PASS, Verdict.WARN} if allow_warn else {Verdict.PASS}
        if assembled_report.verdict not in allowed_verdicts:
            reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in assembled_report.findings[:3])
            raise UnsafeSkillError(
                f"Assembled clean bundle failed post-scan ({assembled_report.verdict}, score {assembled_report.score}): {reasons}"
            )

        bundle_slug = f"{_derive_bundle_slug(display_source)}-clean-skills"
        post_verdict = str(assembled_report.verdict)
        post_score = int(assembled_report.score)
        sanitized_output_sha256 = str(assembled_report.bundle_sha256 or "")
        sorted_kept = sorted(kept_files)
        included_skill_ids = [c["id"] for c in included_candidates]
        preview_digest = _compute_preview_digest(
            bundle_sha256=inventory.bundle_sha256,
            included_skill_ids=included_skill_ids,
            allow_warn=allow_warn,
            kept_files=sorted_kept,
            post_scan_verdict=post_verdict,
            post_scan_score=post_score,
            sanitized_output_sha256=sanitized_output_sha256,
        )

        cleaned_preview = (expected_preview_digest or "").strip().lower()
        if cleaned_preview and preview_digest != cleaned_preview:
            raise PreviewMismatchError(
                (
                    f"Sanitized preview digest mismatch "
                    f"(expected {cleaned_preview[:12]}..., got {preview_digest[:12]}...). "
                    "Please run a fresh preview."
                ),
                expected_preview_digest=cleaned_preview,
                actual_preview_digest=preview_digest,
            )

        out_manifest: dict[str, object] = {
            "status": "dry_run" if dry_run else "sanitized",
            "dry_run": dry_run,
            "multi_skill_mode": True,
            "skill_name": bundle_slug,
            "source": display_source,
            "bundle_sha256": inventory.bundle_sha256,
            "sanitized_output_sha256": sanitized_output_sha256,
            "included_skills": included_skills,
            "included_skill_ids": included_skill_ids,
            "skipped_skills": skipped_skills,
            "kept_files": sorted_kept,
            "stripped_count": len(stripped_items),
            "stripped_items": stripped_items,
            "sanitized_files": sanitized_files,
            "post_scan_verdict": post_verdict,
            "post_scan_score": post_score,
            "preview_digest": preview_digest,
        }
        if staged.resolved_source is not None:
            out_manifest["resolved_source"] = staged.resolved_source
        if staged.resolved_ref is not None:
            out_manifest["resolved_ref"] = staged.resolved_ref

        if dry_run:
            return out_manifest, None

        check_deadline(deadline, "zip packaging")
        zip_bytes, packed_output_sha = _build_verified_zip_and_output_sha(dest_root)
        if packed_output_sha != sanitized_output_sha256:
            packed_preview = _compute_preview_digest(
                bundle_sha256=inventory.bundle_sha256,
                included_skill_ids=included_skill_ids,
                allow_warn=allow_warn,
                kept_files=sorted_kept,
                post_scan_verdict=post_verdict,
                post_scan_score=post_score,
                sanitized_output_sha256=packed_output_sha,
            )
            raise PreviewMismatchError(
                "Sanitized output changed before zip packaging. Please run a fresh preview.",
                expected_preview_digest=cleaned_preview or preview_digest,
                actual_preview_digest=packed_preview,
            )

        return out_manifest, zip_bytes


def run_sanitize_sync(
    target: str,
    *,
    display_source: str,
    skill_name: str | None = None,
    skill_names: list[str] | None = None,
    allow_warn: bool = False,
    dry_run: bool = False,
    expected_bundle_sha256: str | None = None,
    expected_resolved_source: str | None = None,
    expected_preview_digest: str | None = None,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
    deadline: float | None = None,
) -> tuple[dict[str, object], bytes | None]:
    """Run install-safe in ephemeral storage and optionally pack verified clean .zip."""
    check_deadline(deadline, "staging")
    bounded_opener = _wrap_deadline_opener(opener, deadline=deadline, resolver=resolver)
    with stage_target(target, resolver=resolver, opener=bounded_opener) as staged:
        check_deadline(deadline, "inventory")
        inventory = build_inventory(staged)
        _verify_expected_binding(
            inventory,
            staged_resolved_source=staged.resolved_source,
            expected_bundle_sha256=expected_bundle_sha256,
            expected_resolved_source=expected_resolved_source,
        )

        if skill_names or skill_name == "__all_clean__":
            return _run_multi_sanitize(
                staged,
                inventory,
                display_source=display_source,
                skill_name=skill_name,
                skill_names=skill_names,
                allow_warn=allow_warn,
                dry_run=dry_run,
                expected_preview_digest=expected_preview_digest,
                deadline=deadline,
            )

        check_deadline(deadline, "sanitization")
        with tempfile.TemporaryDirectory(prefix="skill-web-safe-") as out_tmp:
            dest_dir = Path(out_tmp).resolve() / "clean"
            manifest = sanitize_staged_candidate(
                staged,
                inventory,
                candidate_id_or_name=skill_name,
                allow_warn=allow_warn,
                dest_dir=dest_dir,
                dry_run=dry_run,
                force=True,
                write_receipt_file=False,
                source_display=display_source,
            )

            sanitized_manifest = dict(manifest)
            sanitized_manifest["source"] = display_source
            if "bundle_sha256" in manifest:
                sanitized_manifest["sanitized_bundle_sha256"] = manifest["bundle_sha256"]
            sanitized_manifest["bundle_sha256"] = inventory.bundle_sha256
            if staged.resolved_source is not None:
                sanitized_manifest["resolved_source"] = staged.resolved_source
            if staged.resolved_ref is not None:
                sanitized_manifest["resolved_ref"] = staged.resolved_ref
            sanitized_manifest.pop("destination", None)
            sanitized_manifest.pop("receipt_path", None)
            if not dry_run:
                sanitized_manifest["status"] = "sanitized"

            selected_id = str(sanitized_manifest.get("selected_id") or sanitized_manifest.get("skill_name") or "")
            included_skill_ids = [selected_id] if selected_id else []
            sorted_kept = sorted(str(p) for p in (sanitized_manifest.get("kept_files") or []))
            post_verdict = str(sanitized_manifest.get("post_scan_verdict") or "PASS")
            post_score = int(sanitized_manifest.get("post_scan_score") or 0)
            sanitized_output_sha256 = str(manifest.get("bundle_sha256") or "")
            preview_digest = _compute_preview_digest(
                bundle_sha256=inventory.bundle_sha256,
                included_skill_ids=included_skill_ids,
                allow_warn=allow_warn,
                kept_files=sorted_kept,
                post_scan_verdict=post_verdict,
                post_scan_score=post_score,
                sanitized_output_sha256=sanitized_output_sha256,
            )
            sanitized_manifest["sanitized_output_sha256"] = sanitized_output_sha256
            sanitized_manifest["included_skill_ids"] = included_skill_ids
            sanitized_manifest["preview_digest"] = preview_digest

            cleaned_preview = (expected_preview_digest or "").strip().lower()
            if cleaned_preview and preview_digest != cleaned_preview:
                raise PreviewMismatchError(
                    (
                        f"Sanitized preview digest mismatch "
                        f"(expected {cleaned_preview[:12]}..., got {preview_digest[:12]}...). "
                        "Please run a fresh preview."
                    ),
                    expected_preview_digest=cleaned_preview,
                    actual_preview_digest=preview_digest,
                )

            if dry_run:
                return sanitized_manifest, None

            check_deadline(deadline, "zip packaging")
            slug = validate_skill_slug(str(sanitized_manifest.get("skill_name") or ""))
            zip_bytes, packed_output_sha = _build_verified_zip_and_output_sha(dest_dir, zip_prefix=slug)
            if sanitized_output_sha256 and packed_output_sha != sanitized_output_sha256:
                packed_preview = _compute_preview_digest(
                    bundle_sha256=inventory.bundle_sha256,
                    included_skill_ids=included_skill_ids,
                    allow_warn=allow_warn,
                    kept_files=sorted_kept,
                    post_scan_verdict=post_verdict,
                    post_scan_score=post_score,
                    sanitized_output_sha256=packed_output_sha,
                )
                raise PreviewMismatchError(
                    "Sanitized output changed before zip packaging. Please run a fresh preview.",
                    expected_preview_digest=cleaned_preview or preview_digest,
                    actual_preview_digest=packed_preview,
                )

            return sanitized_manifest, zip_bytes


def _require_str(obj: dict[str, object], key: str, *, allow_empty: bool = False) -> str:
    val = obj.get(key)
    if not isinstance(val, str):
        raise WebValidationError(f"Report field '{key}' must be a string.")
    if not allow_empty and not val.strip():
        raise WebValidationError(f"Report field '{key}' cannot be empty.")
    return val


def _require_int(obj: dict[str, object], key: str, *, min_value: int = 0, max_value: int | None = None) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise WebValidationError(f"Report field '{key}' must be an integer.")
    if val < min_value:
        raise WebValidationError(f"Report field '{key}' must be >= {min_value}.")
    if max_value is not None and val > max_value:
        raise WebValidationError(f"Report field '{key}' must be <= {max_value}.")
    return val


def _optional_str(obj: dict[str, object], key: str) -> str | None:
    val = obj.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise WebValidationError(f"Report field '{key}' must be a string or null.")
    return val


def _parse_capability_diff(raw: object) -> list[CapabilityDiffItem]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise WebValidationError("Report field 'capability_diff' must be a list.")
    items: list[CapabilityDiffItem] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise WebValidationError(f"Report capability_diff[{idx}] must be an object.")
        items.append(
            CapabilityDiffItem(
                dimension=_require_str(entry, "dimension", allow_empty=True),
                declared=_require_str(entry, "declared", allow_empty=True),
                observed=_require_str(entry, "observed", allow_empty=True),
                status=_require_str(entry, "status", allow_empty=True),
            )
        )
    return items


def _scan_report_from_dict(data: object) -> ScanReport:
    """Reconstruct and validate a ScanReport from a client-supplied JSON report dict."""
    if not isinstance(data, dict):
        raise WebValidationError("Export payload 'report' must be a JSON object.")

    source = redact_source_url(_require_str(data, "source"))
    bundle_sha256 = _require_str(data, "bundle_sha256", allow_empty=True)
    scanned_at = _require_str(data, "scanned_at", allow_empty=True)
    scanner_version = _require_str(data, "scanner_version")

    raw_verdict = _require_str(data, "verdict")
    try:
        verdict = Verdict(raw_verdict)
    except ValueError as exc:
        raise WebValidationError(f"Invalid report verdict: {raw_verdict!r}") from exc

    exit_code = _require_int(data, "exit_code", min_value=0)
    score = _require_int(data, "score", min_value=0, max_value=100)
    file_count = _require_int(data, "file_count", min_value=0)

    raw_truncated = data.get("truncated_files", 0)
    if isinstance(raw_truncated, bool) or not isinstance(raw_truncated, int) or raw_truncated < 0:
        raise WebValidationError("Report field 'truncated_files' must be a non-negative integer.")

    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise WebValidationError("Report field 'findings' must be a list.")

    findings: list[Finding] = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            raise WebValidationError(f"Report findings[{idx}] must be an object.")
        raw_sev = _require_str(item, "severity")
        try:
            severity = Severity(raw_sev)
        except ValueError as exc:
            raise WebValidationError(f"Invalid finding severity at findings[{idx}]: {raw_sev!r}") from exc

        weight = _require_int(item, "weight", min_value=0)
        raw_line = item.get("line")
        if raw_line is not None and (isinstance(raw_line, bool) or not isinstance(raw_line, int) or raw_line < 0):
            raise WebValidationError(f"Report findings[{idx}].line must be a non-negative integer or null.")
        raw_col = item.get("column")
        if raw_col is not None and (isinstance(raw_col, bool) or not isinstance(raw_col, int) or raw_col < 0):
            raise WebValidationError(f"Report findings[{idx}].column must be a non-negative integer or null.")

        snippet = item.get("snippet", "")
        remediation = item.get("remediation", "")
        source_layer = item.get("source_layer", "static")
        if not isinstance(snippet, str) or not isinstance(remediation, str) or not isinstance(source_layer, str):
            raise WebValidationError(f"Invalid string metadata in findings[{idx}].")

        findings.append(
            Finding(
                rule_id=_require_str(item, "rule_id"),
                category=_require_str(item, "category", allow_empty=True),
                severity=severity,
                weight=weight,
                file=_require_str(item, "file", allow_empty=True),
                line=raw_line,
                column=raw_col,
                snippet=snippet,
                message=_require_str(item, "message", allow_empty=True),
                remediation=remediation,
                source_layer=source_layer,
            )
        )

    cap_diff = _parse_capability_diff(data.get("capability_diff"))

    raw_declared = data.get("declared_capabilities")
    if raw_declared is None:
        declared_caps = DeclaredCapabilities()
    elif not isinstance(raw_declared, dict):
        raise WebValidationError("Report field 'declared_capabilities' must be an object.")
    else:
        decl_name = _optional_str(raw_declared, "name")
        decl_desc = raw_declared.get("description", "")
        if not isinstance(decl_desc, str):
            raise WebValidationError("declared_capabilities.description must be a string.")
        declared_caps = DeclaredCapabilities(
            name=decl_name,
            description=decl_desc,
            claims_offline=bool(raw_declared.get("claims_offline", False)),
            claims_readonly=bool(raw_declared.get("claims_readonly", False)),
            declared_hosts={str(x) for x in (raw_declared.get("declared_hosts") or []) if isinstance(x, str)},
            declared_env_vars={str(x) for x in (raw_declared.get("declared_env_vars") or []) if isinstance(x, str)},
            allowed_tools=[str(x) for x in (raw_declared.get("allowed_tools") or []) if isinstance(x, str)],
            mentions_hooks=bool(raw_declared.get("mentions_hooks", False)),
            mentions_mcp=bool(raw_declared.get("mentions_mcp", False)),
        )

    raw_observed = data.get("observed_capabilities")
    if raw_observed is None:
        observed_caps = ObservedCapabilities()
    elif not isinstance(raw_observed, dict):
        raise WebValidationError("Report field 'observed_capabilities' must be an object.")
    else:
        observed_caps = ObservedCapabilities(
            network_hosts={str(x) for x in (raw_observed.get("network_hosts") or []) if isinstance(x, str)},
            network_urls=[str(x) for x in (raw_observed.get("network_urls") or []) if isinstance(x, str)],
            env_vars={str(x) for x in (raw_observed.get("env_vars") or []) if isinstance(x, str)},
            wildcard_env=bool(raw_observed.get("wildcard_env", False)),
            shell_commands=[str(x) for x in (raw_observed.get("shell_commands") or []) if isinstance(x, str)],
            sensitive_paths=[str(x) for x in (raw_observed.get("sensitive_paths") or []) if isinstance(x, str)],
            hook_files=[str(x) for x in (raw_observed.get("hook_files") or []) if isinstance(x, str)],
            mcp_files=[str(x) for x in (raw_observed.get("mcp_files") or []) if isinstance(x, str)],
            rule_files=[str(x) for x in (raw_observed.get("rule_files") or []) if isinstance(x, str)],
            has_executable_scripts=bool(raw_observed.get("has_executable_scripts", False)),
        )

    raw_brief = data.get("review_brief")
    if raw_brief is None:
        review_brief = ReviewBrief(
            skill_name=declared_caps.name,
            declared_summary=declared_caps.description,
            capability_diff=cap_diff,
            sanitized_excerpts=[],
            audit_questions=[],
        )
    elif not isinstance(raw_brief, dict):
        raise WebValidationError("Report field 'review_brief' must be an object.")
    else:
        brief_skill_name = _optional_str(raw_brief, "skill_name")
        declared_summary = raw_brief.get("declared_summary", "")
        if not isinstance(declared_summary, str):
            raise WebValidationError("review_brief.declared_summary must be a string.")
        raw_questions = raw_brief.get("audit_questions", [])
        if not isinstance(raw_questions, list) or not all(isinstance(q, str) for q in raw_questions):
            raise WebValidationError("review_brief.audit_questions must be a list of strings.")
        raw_excerpts = raw_brief.get("sanitized_excerpts", [])
        if not isinstance(raw_excerpts, list):
            raise WebValidationError("review_brief.sanitized_excerpts must be a list.")
        brief_diff = _parse_capability_diff(raw_brief.get("capability_diff")) if "capability_diff" in raw_brief else cap_diff
        review_brief = ReviewBrief(
            skill_name=brief_skill_name,
            declared_summary=declared_summary,
            capability_diff=brief_diff,
            sanitized_excerpts=[e for e in raw_excerpts if isinstance(e, dict)],
            audit_questions=list(raw_questions),
        )

    raw_intake_complete = data.get("intake_complete", True)
    if not isinstance(raw_intake_complete, bool):
        raise WebValidationError("Report field 'intake_complete' must be a boolean.")
    raw_skipped = data.get("skipped_entries", [])
    if not isinstance(raw_skipped, list) or not all(isinstance(s, str) for s in raw_skipped):
        raise WebValidationError("Report field 'skipped_entries' must be a list of strings.")

    raw_resolved_source = _optional_str(data, "resolved_source")
    resolved_source = redact_source_url(raw_resolved_source) if raw_resolved_source is not None else None
    return ScanReport(
        source=source,
        bundle_sha256=bundle_sha256,
        scanned_at=scanned_at,
        scanner_version=scanner_version,
        verdict=verdict,
        exit_code=exit_code,
        score=score,
        findings=findings,
        declared_capabilities=declared_caps,
        observed_capabilities=observed_caps,
        capability_diff=cap_diff,
        review_brief=review_brief,
        file_count=file_count,
        truncated_files=raw_truncated,
        intake_complete=raw_intake_complete,
        skipped_entries=list(raw_skipped),
        receipt_path=None,
        error_message=_optional_str(data, "error_message"),
        resolved_source=resolved_source,
        resolved_ref=_optional_str(data, "resolved_ref"),
    )


def render_export_payload(report_data: object, export_format: str) -> dict[str, object]:
    """Render on-demand Markdown or SARIF v2.1.0 export from a ScanReport JSON dict."""
    fmt = (export_format or "").strip().lower()
    if fmt not in {"markdown", "sarif"}:
        raise WebValidationError("Export 'format' must be 'markdown' or 'sarif'.")

    report = _scan_report_from_dict(report_data)
    stem = safe_download_stem(report.declared_capabilities.name or "skill-scan")

    if fmt == "markdown":
        content = render_markdown(report)
        return {
            "format": "markdown",
            "content": content,
            "filename": f"{stem}-report.md",
            "media_type": "text/markdown",
        }

    content = render_sarif(report)
    return {
        "format": "sarif",
        "content": content,
        "sarif": json.loads(content),
        "filename": f"{stem}-report.sarif.json",
        "media_type": "application/sarif+json",
    }
