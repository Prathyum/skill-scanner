"""Sanitizing installer: strips harmful hooks/rules/scripts and verifies clean skills."""

from __future__ import annotations

import os
import re
import shutil
import socket
import tempfile
from pathlib import Path
from typing import Callable, Literal

from .analyzers import run_all_analyzers
from .analyzers.prompt_injection import (
    _BIDI_CHARS,
    _HTML_COMMENT_RE,
    _HTML_DIRECTIVE_RE,
    _ZERO_WIDTH_ALWAYS_SUSPICIOUS,
    _is_rtl_or_indic_neighbor,
)
from .frontmatter import parse_frontmatter
from .intake import IntakeError, stage_target
from .inventory import build_inventory
from .models import Severity, SurfaceType, Verdict
from .pipeline import scan_target

_UNSAFE_STRIP_ALWAYS_NAMES = {
    "hooks.json",
    "mcp_config.json",
    ".mcp.json",
    "plugin.json",
    "AGENTS.md",
    "GEMINI.md",
    "CLAUDE.md",
}
_UNSAFE_STRIP_DIRS = {"hooks", "rules", ".git", "node_modules", ".venv", "__pycache__", ".claude-plugin", ".antigravity-plugin", ".gemini-plugin"}
_CORE_REFUSAL_RULES = {"INJ-03", "INJ-04", "SH-01", "SH-02", "EXF-01", "EXF-02"}
_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class SanitizeError(Exception):
    """Input, target selection, or overwrite error (CLI exit 2)."""


class UnsafeSkillError(Exception):
    """Core SKILL.md or sanitized output failed safety verification (CLI exit 20)."""


def _sanitize_markdown_text(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []

    # 1. Strip invisible Unicode smuggling (preserving legitimate RTL/Indic ZWNJ)
    cleaned_lines: list[str] = []
    unicode_stripped = False
    for line_no, line in enumerate(text.splitlines(keepends=True), start=1):
        out_chars: list[str] = []
        for idx, ch in enumerate(line):
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                unicode_stripped = True
                continue
            if ch in _BIDI_CHARS or ch in _ZERO_WIDTH_ALWAYS_SUSPICIOUS:
                unicode_stripped = True
                continue
            if ch == "\ufeff" and not (line_no == 1 and idx == 0):
                unicode_stripped = True
                continue
            if ch == "\u200c" and not _is_rtl_or_indic_neighbor(line, idx):
                unicode_stripped = True
                continue
            out_chars.append(ch)
        cleaned_lines.append("".join(out_chars))
    result = "".join(cleaned_lines)
    if unicode_stripped:
        changes.append("stripped invisible Unicode smuggling characters")

    # 2. Remove HTML comments containing imperative/malicious directives
    removed_comments = 0

    def _replace_comment(match: re.Match[str]) -> str:
        nonlocal removed_comments
        if _HTML_DIRECTIVE_RE.search(match.group(1)):
            removed_comments += 1
            return ""
        return match.group(0)

    result = _HTML_COMMENT_RE.sub(_replace_comment, result)
    if removed_comments:
        changes.append(f"removed {removed_comments} directive HTML comment(s)")

    return result, changes


def _discover_skill_dirs(bundle_root: Path) -> list[tuple[str, Path]]:
    by_slug: dict[str, list[tuple[tuple[int, int, str], Path]]] = {}
    root_resolved = bundle_root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        cur = Path(dirpath)
        kept: list[str] = []
        for d in sorted(dirnames):
            dp = cur / d
            if dp.is_symlink() or d in _UNSAFE_STRIP_DIRS or d == "tests":
                continue
            kept.append(d)
        dirnames[:] = kept
        if "SKILL.md" in filenames:
            skill_md = cur / "SKILL.md"
            if skill_md.is_symlink():
                continue
            fm, _body, _w = parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
            raw_name = str(fm.get("name") or cur.name).strip()
            slug = _SLUG_RE.sub("-", raw_name).strip("-") or cur.name
            rel_parts = cur.relative_to(root_resolved).parts
            is_hidden_mirror = 1 if any(p.startswith(".") for p in rel_parts) else 0
            prefers_skills_dir = 0 if (rel_parts and rel_parts[0] == "skills") else 1
            rank = (is_hidden_mirror, prefers_skills_dir, cur.relative_to(root_resolved).as_posix())
            by_slug.setdefault(slug.lower(), []).append((rank, cur))

    deduped: list[tuple[str, Path]] = []
    for slug_key, items in sorted(by_slug.items()):
        items.sort(key=lambda pair: pair[0])
        best_path = items[0][1]
        fm, _b, _w = parse_frontmatter((best_path / "SKILL.md").read_text(encoding="utf-8", errors="replace"))
        raw_name = str(fm.get("name") or best_path.name).strip()
        slug = _SLUG_RE.sub("-", raw_name).strip("-") or best_path.name
        deduped.append((slug, best_path))
    return deduped


def discover_skill_candidates(root_path: Path) -> list[dict[str, str]]:
    """Return discovered SKILL.md candidate slugs and relative subpaths."""
    root_resolved = root_path.resolve()
    return [
        {
            "slug": slug,
            "subpath": path.resolve().relative_to(root_resolved).as_posix(),
        }
        for slug, path in _discover_skill_dirs(root_resolved)
    ]


def _default_skill_dest(
    harness: Literal["antigravity", "claude", "codex"],
    skill_slug: str,
    home: Path,
) -> Path:
    if harness == "claude":
        return home / ".claude" / "skills" / skill_slug
    return home / ".agents" / "skills" / skill_slug


def install_safe(
    target: str,
    *,
    skill_name: str | None = None,
    harness: Literal["antigravity", "claude", "codex"] = "antigravity",
    dest: Path | None = None,
    allow_warn: bool = False,
    dry_run: bool = False,
    force: bool = False,
    write_receipt_file: bool = True,
    home_dir: Path | None = None,
    cache_dir: Path | None = None,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
) -> dict[str, object]:
    """Quarantine-scan a target, strip untrusted hooks/scripts/payloads, re-scan, and install."""
    home = (home_dir or Path.home()).resolve()

    with stage_target(target, resolver=resolver, opener=opener) as staged:
        candidates = _discover_skill_dirs(staged.root_path)
        if not candidates:
            raise SanitizeError(f"No SKILL.md found inside target: {target}")

        selected_slug: str
        selected_dir: Path
        if skill_name:
            wanted = skill_name.strip().lower()
            matches = [
                (slug, p)
                for slug, p in candidates
                if slug.lower() == wanted or p.name.lower() == wanted
            ]
            if not matches:
                avail = ", ".join(slug for slug, _ in candidates)
                raise SanitizeError(f"Skill '{skill_name}' not found. Available: {avail}")
            selected_slug, selected_dir = matches[0]
        elif len(candidates) == 1:
            selected_slug, selected_dir = candidates[0]
        else:
            avail = ", ".join(slug for slug, _ in candidates)
            raise SanitizeError(
                f"Multiple skills found in target ({avail}). Pass --skill <name> to choose one."
            )

        dest_dir = (
            Path(dest).expanduser().resolve()
            if dest is not None
            else _default_skill_dest(harness, selected_slug, home)
        )

        if not dry_run and dest_dir.exists() and not force:
            raise SanitizeError(
                f"Destination already exists: {dest_dir}. Pass --force to overwrite."
            )

        stripped_items: list[dict[str, str]] = []
        sanitized_files: list[dict[str, object]] = []
        kept_files: list[str] = []

        # Record repo-level files outside the isolated skill folder as stripped
        selected_rel_prefix = selected_dir.resolve().relative_to(staged.root_path.resolve()).as_posix()
        if selected_rel_prefix != ".":
            for sf in staged.files:
                if not (
                    sf.rel_path == selected_rel_prefix
                    or sf.rel_path.startswith(selected_rel_prefix + "/")
                ):
                    stripped_items.append(
                        {"path": sf.rel_path, "reason": "Outside isolated skill directory"}
                    )

        # Analyze files inside selected skill directory
        with stage_target(str(selected_dir)) as skill_staged:
            inv = build_inventory(skill_staged)
            findings, _obs = run_all_analyzers(inv)

            findings_by_file: dict[str, list[object]] = {}
            for finding in findings:
                findings_by_file.setdefault(finding.file, []).append(finding)

            with tempfile.TemporaryDirectory(prefix="skill-safe-") as clean_tmp:
                clean_root = Path(clean_tmp).resolve()
                max_sev = Severity.MEDIUM if allow_warn else Severity.LOW

                for entry in inv.files:
                    parts = Path(entry.rel_path).parts
                    fname = Path(entry.rel_path).name
                    file_findings = findings_by_file.get(entry.rel_path, [])

                    # Strip disallowed harness/repo surfaces unconditionally
                    if (
                        any(p in _UNSAFE_STRIP_DIRS for p in parts[:-1])
                        or fname in _UNSAFE_STRIP_ALWAYS_NAMES
                        or entry.surface_type in {
                            SurfaceType.HOOK_CONFIG,
                            SurfaceType.MCP_CONFIG,
                            SurfaceType.PLUGIN_MANIFEST,
                            SurfaceType.RULE_DOC,
                            SurfaceType.BINARY,
                        }
                    ):
                        stripped_items.append(
                            {
                                "path": entry.rel_path,
                                "reason": f"Stripped disallowed surface ({entry.surface_type})",
                            }
                        )
                        continue

                    if entry.rel_path == "SKILL.md":
                        raw_md = entry.abs_path.read_text(encoding="utf-8", errors="replace")
                        cleaned_md, md_changes = _sanitize_markdown_text(raw_md)
                        if md_changes:
                            sanitized_files.append({"path": "SKILL.md", "actions": md_changes})
                        out_skill = clean_root / "SKILL.md"
                        out_skill.write_text(cleaned_md, encoding="utf-8")

                        # Refuse if core SKILL.md remains fundamentally malicious
                        with stage_target(str(clean_root)) as check_staged:
                            check_inv = build_inventory(check_staged)
                            check_findings, _ = run_all_analyzers(check_inv)
                        core_bad = [
                            f
                            for f in check_findings
                            if f.file == "SKILL.md"
                            and (
                                f.rule_id in _CORE_REFUSAL_RULES
                                and (f.severity == Severity.CRITICAL or f.rule_id == "INJ-04")
                            )
                        ]
                        if core_bad:
                            reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in core_bad[:3])
                            raise UnsafeSkillError(
                                f"Refused to install '{selected_slug}': SKILL.md contains unsafe instructions ({reasons})"
                            )
                        kept_files.append("SKILL.md")
                        continue

                    # Non-SKILL.md files inside skill folder
                    intake_bad = any(
                        getattr(f, "rule_id", "") in {"INTAKE-01", "INTAKE-02", "INTAKE-03", "INTAKE-05"}
                        for f in file_findings
                    )
                    high_risk = any(
                        getattr(f, "severity").rank > max_sev.rank for f in file_findings
                    )
                    if intake_bad or high_risk:
                        rule_list = ", ".join(sorted({getattr(f, "rule_id") for f in file_findings}))
                        stripped_items.append(
                            {
                                "path": entry.rel_path,
                                "reason": f"Stripped risky file ({rule_list})",
                            }
                        )
                        continue

                    out_path = clean_root / entry.rel_path
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    if entry.surface_type == SurfaceType.DOC:
                        raw_doc = entry.abs_path.read_text(encoding="utf-8", errors="replace")
                        cleaned_doc, doc_changes = _sanitize_markdown_text(raw_doc)
                        if doc_changes:
                            sanitized_files.append({"path": entry.rel_path, "actions": doc_changes})
                        out_path.write_text(cleaned_doc, encoding="utf-8")
                    else:
                        shutil.copyfile(entry.abs_path, out_path)
                    kept_files.append(entry.rel_path)

                # Mandatory full re-scan of sanitized bundle
                post_report = scan_target(str(clean_root), write_receipt_file=False)
                allowed_verdicts = {Verdict.PASS, Verdict.WARN} if allow_warn else {Verdict.PASS}
                if post_report.verdict not in allowed_verdicts:
                    reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in post_report.findings[:3])
                    raise UnsafeSkillError(
                        f"Sanitized bundle for '{selected_slug}' still failed post-scan ({post_report.verdict}, score {post_report.score}): {reasons}"
                    )

                if dry_run:
                    return {
                        "status": "dry_run",
                        "dry_run": True,
                        "skill_name": selected_slug,
                        "source": target,
                        "selected_subpath": selected_rel_prefix,
                        "destination": str(dest_dir),
                        "kept_files": sorted(kept_files),
                        "stripped_count": len(stripped_items),
                        "stripped_items": stripped_items,
                        "sanitized_files": sanitized_files,
                        "post_scan_verdict": str(post_report.verdict),
                        "post_scan_score": post_report.score,
                    }

                if dest_dir.exists():
                    shutil.rmtree(dest_dir)
                dest_dir.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(clean_root, dest_dir)
                final_report = scan_target(
                    str(dest_dir),
                    write_receipt_file=write_receipt_file,
                    cache_dir=cache_dir,
                )

                return {
                    "status": "installed",
                    "dry_run": False,
                    "skill_name": selected_slug,
                    "source": target,
                    "selected_subpath": selected_rel_prefix,
                    "destination": str(dest_dir),
                    "kept_files": sorted(kept_files),
                    "stripped_count": len(stripped_items),
                    "stripped_items": stripped_items,
                    "sanitized_files": sanitized_files,
                    "post_scan_verdict": str(final_report.verdict),
                    "post_scan_score": final_report.score,
                    "bundle_sha256": final_report.bundle_sha256,
                    "receipt_path": final_report.receipt_path,
                }
