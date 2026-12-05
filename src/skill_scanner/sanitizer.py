"""Sanitizing installer: strips harmful hooks/rules/scripts and verifies clean skills."""

from __future__ import annotations

import dataclasses
import hashlib
import os
import re
import shutil
import socket
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .analyzers import run_all_analyzers
from .analyzers.prompt_injection import (
    _BIDI_CHARS,
    _HTML_COMMENT_RE,
    _HTML_DIRECTIVE_RE,
    _ZERO_WIDTH_ALWAYS_SUSPICIOUS,
    _is_rtl_or_indic_neighbor,
)
from .frontmatter import parse_frontmatter
from .intake import IntakeError, StagedBundle, stage_target
from .inventory import build_inventory, classify_surface, compute_bundle_sha256
from .models import BundleInventory, FileEntry, Finding, Severity, SurfaceType, Verdict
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
_VALID_SKILL_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ROOT_CANDIDATE_ID = "__root__"
_EPHEMERAL_DIR_PREFIXES = ("skill-scan-", "skill-web-", "skill-safe-", "skill-scanner-", "tmp")


class SanitizeError(Exception):
    """Input, target selection, or overwrite error (CLI exit 2)."""


class SkillNotFoundError(SanitizeError):
    """Requested skill candidate was not found inside the bundle."""

    def __init__(
        self,
        message: str,
        *,
        requested: str = "",
        candidates: list[dict[str, str]] | None = None,
    ) -> None:
        super().__init__(message)
        self.requested = requested
        self.candidates = list(candidates) if candidates is not None else []


class MultipleSkillsFoundError(SanitizeError):
    """Multiple distinct skills matched or exist in the bundle."""

    def __init__(
        self,
        message: str,
        *,
        candidates: list[dict[str, str]] | None = None,
    ) -> None:
        super().__init__(message)
        self.candidates = list(candidates) if candidates is not None else []


class UnsafeSkillError(Exception):
    """Core SKILL.md or sanitized output failed safety verification (CLI exit 20)."""


def validate_skill_slug(slug: str) -> str:
    """Validate that a skill slug / install folder name is a single safe path segment."""
    if not isinstance(slug, str) or not slug:
        raise SanitizeError("Invalid skill name: skill slug must be a non-empty string.")
    if slug in {".", ".."}:
        raise SanitizeError(
            f"Invalid skill name '{slug}': relative directory segments are not allowed."
        )
    if "/" in slug or "\\" in slug or "\x00" in slug:
        raise SanitizeError(
            f"Invalid skill name '{slug}': path separators and NUL bytes are not allowed."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in slug):
        raise SanitizeError(
            f"Invalid skill name '{slug}': control characters are not allowed."
        )
    if not _VALID_SKILL_SLUG_RE.fullmatch(slug):
        raise SanitizeError(
            f"Invalid skill name '{slug}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$."
        )
    return slug


def _validate_skill_selector(skill_name: str) -> str:
    """Validate caller-supplied --skill selector without blocking valid candidate subpaths."""
    if not isinstance(skill_name, str):
        raise SanitizeError("Invalid skill name: must be a string.")
    if "\x00" in skill_name or "\\" in skill_name or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in skill_name
    ):
        raise SanitizeError(f"Invalid skill name '{skill_name}': invalid characters.")
    cleaned = skill_name.strip()
    if not cleaned:
        raise SanitizeError("Invalid skill name: skill name cannot be empty.")
    if cleaned in {".", ".."} or cleaned.startswith("/") or cleaned.endswith("/"):
        raise SanitizeError(
            f"Invalid skill name '{skill_name}': relative traversal or absolute paths are not allowed."
        )
    parts = cleaned.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        raise SanitizeError(
            f"Invalid skill name '{skill_name}': path traversal segments are not allowed."
        )
    return cleaned


def _derive_safe_slug(
    declared_name: str,
    *,
    has_explicit_name: bool,
    dir_name: str,
    strict: bool,
) -> str:
    """Derive and validate an install folder slug from SKILL.md metadata or directory name."""
    raw_source = declared_name if has_explicit_name else dir_name
    if strict:
        if has_explicit_name and not declared_name:
            raise SanitizeError("Invalid skill name in SKILL.md frontmatter: 'name' cannot be empty.")
        if raw_source in {".", ".."} or "/" in raw_source or "\\" in raw_source or "\x00" in raw_source:
            raise SanitizeError(f"Invalid skill name '{raw_source}': path separators or traversal segments are not allowed.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_source):
            raise SanitizeError(f"Invalid skill name '{raw_source}': control characters are not allowed.")
        if raw_source.startswith((".", "-", "_")):
            raise SanitizeError(f"Invalid skill name '{raw_source}': must start with an alphanumeric character.")
        candidate = _SLUG_RE.sub("-", raw_source).strip(".-")
        return validate_skill_slug(candidate)

    # Non-strict mode for read-only scanning: never crash on hostile frontmatter,
    # but always return a strictly valid fallback slug.
    for source in (raw_source, dir_name, "skill"):
        if (
            source
            and source not in {".", ".."}
            and "/" not in source
            and "\\" not in source
            and "\x00" not in source
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in source)
            and not source.startswith((".", "-", "_"))
        ):
            cleaned = _SLUG_RE.sub("-", source).strip(".-")[:128]
            if cleaned and _VALID_SKILL_SLUG_RE.fullmatch(cleaned):
                return cleaned
    return "skill"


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


@dataclass(frozen=True)
class _SkillCandidateRecord:
    rel_subpath: str
    skill_dir: Path
    declared_name: str
    has_explicit_name: bool
    dir_name: str
    is_hidden_mirror: bool
    base_slug: str
    final_slug: str

    def to_public(self) -> dict[str, str]:
        # Separate stable root identity ("__root__") from output slug across CLI/API/UI.
        candidate_id = ROOT_CANDIDATE_ID if self.rel_subpath == "." else self.rel_subpath
        return {
            "id": candidate_id,
            "subpath": self.rel_subpath,
            "slug": self.final_slug,
            "declared_name": self.declared_name,
        }


def _collect_candidate_records(
    root_resolved: Path,
    skill_docs: list[tuple[str, Path]],
) -> list[_SkillCandidateRecord]:
    raw_items: list[tuple[str, Path, str, bool, str, bool, str]] = []
    for rel_subpath, skill_md_path in sorted(skill_docs, key=lambda pair: pair[0]):
        rel_parts = () if rel_subpath == "." else tuple(rel_subpath.split("/"))
        if any(part in _UNSAFE_STRIP_DIRS or part == "tests" for part in rel_parts):
            continue
        if skill_md_path.is_symlink():
            continue
        skill_dir = root_resolved if rel_subpath == "." else (root_resolved / rel_subpath)
        fm, _body, _w = parse_frontmatter(skill_md_path.read_text(encoding="utf-8", errors="replace"))
        has_explicit_name = "name" in fm and fm["name"] is not None
        declared_name = str(fm["name"]).strip() if has_explicit_name else ""
        dir_name = root_resolved.name if rel_subpath == "." else Path(rel_subpath).name
        if rel_subpath == "." and not has_explicit_name:
            if dir_name.startswith(_EPHEMERAL_DIR_PREFIXES) or dir_name in {"bundle", "clean"}:
                dir_name = "root-skill"
        is_hidden_mirror = any(part.startswith(".") for part in rel_parts)
        base_slug = _derive_safe_slug(
            declared_name,
            has_explicit_name=has_explicit_name,
            dir_name=dir_name,
            strict=False,
        )
        raw_items.append(
            (rel_subpath, skill_dir, declared_name, has_explicit_name, dir_name, is_hidden_mirror, base_slug)
        )

    # Deduplicate hidden dotdir harness mirrors ONLY when a canonical non-hidden
    # counterpart with the same declared name or base slug exists.
    canonical_keys: set[str] = set()
    for _sub, _sdir, declared_name, _has_exp, _dname, is_hidden, base_slug in raw_items:
        if not is_hidden:
            canonical_keys.add(base_slug.lower())
            if declared_name:
                canonical_keys.add(declared_name.lower())

    filtered: list[tuple[str, Path, str, bool, str, bool, str]] = []
    for item in raw_items:
        _sub, _sdir, declared_name, _has_exp, _dname, is_hidden, base_slug = item
        if is_hidden and (
            base_slug.lower() in canonical_keys
            or (declared_name and declared_name.lower() in canonical_keys)
        ):
            continue
        filtered.append(item)

    # Count base_slug occurrences among kept candidates so distinct non-hidden skills
    # with duplicate declared `name:` keep unique install slugs.
    slug_counts: dict[str, int] = {}
    for item in filtered:
        key = item[6].lower()
        slug_counts[key] = slug_counts.get(key, 0) + 1

    used_slugs: set[str] = set()
    records: list[_SkillCandidateRecord] = []
    for rel_subpath, skill_dir, declared_name, has_explicit_name, dir_name, is_hidden, base_slug in filtered:
        if slug_counts[base_slug.lower()] == 1 and base_slug.lower() not in used_slugs:
            final_slug = base_slug
        else:
            raw_disambig = rel_subpath if rel_subpath != "." else base_slug
            candidate_slug = _derive_safe_slug(
                raw_disambig.replace("/", "-"),
                has_explicit_name=True,
                dir_name=dir_name,
                strict=False,
            )
            final_slug = candidate_slug
            suffix = 2
            while final_slug.lower() in used_slugs:
                trimmed = candidate_slug[: max(1, 128 - len(f"-{suffix}"))]
                final_slug = f"{trimmed}-{suffix}"
                suffix += 1
        used_slugs.add(final_slug.lower())
        records.append(
            _SkillCandidateRecord(
                rel_subpath=rel_subpath,
                skill_dir=skill_dir,
                declared_name=declared_name,
                has_explicit_name=has_explicit_name,
                dir_name=dir_name,
                is_hidden_mirror=is_hidden,
                base_slug=base_slug,
                final_slug=final_slug,
            )
        )

    records.sort(key=lambda rec: (rec.final_slug.lower(), rec.rel_subpath))
    return records


def discover_skill_candidates_from_inventory(inventory: BundleInventory) -> list[dict[str, str]]:
    """Discover SKILL.md candidates directly from an already-staged BundleInventory."""
    root_resolved = inventory.root_path.resolve()
    skill_docs: list[tuple[str, Path]] = []
    for entry in inventory.files:
        if Path(entry.rel_path).name != "SKILL.md":
            continue
        rel_subpath = "." if entry.rel_path == "SKILL.md" else Path(entry.rel_path).parent.as_posix()
        skill_docs.append((rel_subpath, entry.abs_path))
    return [rec.to_public() for rec in _collect_candidate_records(root_resolved, skill_docs)]


def _walk_skill_docs(root_resolved: Path) -> list[tuple[str, Path]]:
    skill_docs: list[tuple[str, Path]] = []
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
            rel_subpath = cur.relative_to(root_resolved).as_posix()
            skill_docs.append((rel_subpath, skill_md))
    return skill_docs


def _discover_skill_dirs(bundle_root: Path) -> list[tuple[str, Path]]:
    root_resolved = bundle_root.resolve()
    records = _collect_candidate_records(root_resolved, _walk_skill_docs(root_resolved))
    return [(rec.final_slug, rec.skill_dir) for rec in records]


def discover_skill_candidates(
    root_path: Path,
    *,
    inventory: BundleInventory | None = None,
) -> list[dict[str, str]]:
    """Return discovered SKILL.md candidate IDs, slugs, declared names, and subpaths."""
    if inventory is not None:
        return discover_skill_candidates_from_inventory(inventory)
    root_resolved = root_path.resolve()
    records = _collect_candidate_records(root_resolved, _walk_skill_docs(root_resolved))
    return [rec.to_public() for rec in records]


def _default_skill_dest(
    skill_slug: str,
    home: Path,
) -> Path:
    return home / ".agents" / "skills" / skill_slug


def _known_skills_roots(home: Path, cwd: Path | None = None) -> set[Path]:
    roots = [
        home / ".agents" / "skills",
        home / ".agents" / "plugins",
        home / ".claude" / "skills",
        home / ".claude" / "plugins",
        home / ".gemini" / "config" / "plugins",
        home / ".config" / "opencode" / "skills",
    ]
    if cwd is not None:
        roots.extend(
            [
                cwd / ".agents" / "skills",
                cwd / ".agents" / "plugins",
                cwd / ".claude" / "skills",
                cwd / ".claude" / "plugins",
            ]
        )
    resolved: set[Path] = set()
    for root in roots:
        try:
            resolved.add(root.resolve())
        except OSError:
            resolved.add(root)
    return resolved


def _is_skills_container_dir(path: Path, home: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    try:
        cwd = Path.cwd()
    except OSError:
        cwd = None
    if resolved in _known_skills_roots(home, cwd):
        return True
    if not resolved.is_dir():
        return False
    if (resolved / "SKILL.md").is_file():
        return False
    try:
        for child in resolved.iterdir():
            if child.is_dir() and not child.is_symlink() and (child / "SKILL.md").is_file():
                return True
    except OSError:
        return False
    return False


def _resolve_and_contain_dest(
    *,
    dest: Path | None,
    skill_slug: str,
    home_dir: Path | None,
    treat_dest_as_root: bool = False,
) -> tuple[Path, Path]:
    """Validate and resolve destination path without mutating the filesystem."""
    validated_slug = validate_skill_slug(skill_slug)
    home = (Path(home_dir).expanduser() if home_dir is not None else Path.home()).resolve()
    real_home = Path.home().resolve()

    if dest is None:
        skills_root = home / ".agents" / "skills"
        for ancestor in (skills_root.parent, skills_root):
            if ancestor.is_symlink():
                try:
                    anc_resolved = ancestor.resolve()
                except OSError as exc:
                    raise SanitizeError(f"Unresolvable symlink in skills root path: {ancestor}") from exc
                if not anc_resolved.is_relative_to(home) or anc_resolved == home:
                    raise SanitizeError(
                        f"Refusing to install through symlinked skills directory outside home: {ancestor} -> {anc_resolved}"
                    )
        resolved_root = skills_root.resolve()
        if not resolved_root.is_relative_to(home) or resolved_root == home:
            raise SanitizeError(f"Skills root escapes home directory: {resolved_root}")

        raw_dest = skills_root / validated_slug
        for candidate_link in (raw_dest, resolved_root / validated_slug):
            if candidate_link.is_symlink():
                try:
                    link_resolved = candidate_link.resolve()
                except OSError as exc:
                    raise SanitizeError(f"Unresolvable destination symlink: {candidate_link}") from exc
                if not link_resolved.is_relative_to(resolved_root) or link_resolved == resolved_root:
                    raise SanitizeError(
                        f"Destination is an escaping symlink outside skills root: {candidate_link} -> {link_resolved}"
                    )

        dest_dir = (resolved_root / validated_slug).resolve()
        if not dest_dir.is_relative_to(resolved_root) or dest_dir == resolved_root:
            raise SanitizeError(
                f"Resolved destination escapes skills root: {dest_dir} (root: {resolved_root})"
            )
        return dest_dir, raw_dest

    raw_dest = Path(dest).expanduser()
    if not raw_dest.parts or raw_dest.name in {"", ".."}:
        raise SanitizeError(f"Invalid destination path: {dest}")

    parent_resolved = raw_dest.parent.resolve()
    if raw_dest.is_symlink():
        try:
            link_resolved = raw_dest.resolve()
        except OSError as exc:
            raise SanitizeError(f"Unresolvable destination symlink: {raw_dest}") from exc
        if not link_resolved.is_relative_to(parent_resolved) or link_resolved == parent_resolved:
            raise SanitizeError(
                f"Destination is an escaping symlink outside parent directory: {raw_dest} -> {link_resolved}"
            )

    dest_dir = raw_dest.resolve()
    if dest_dir == Path(dest_dir.anchor):
        raise SanitizeError(f"Refusing to install directly into filesystem root: {dest_dir}")
    if dest_dir == home or dest_dir == real_home:
        raise SanitizeError(f"Refusing to install directly into home directory: {dest_dir}")

    if treat_dest_as_root or _is_skills_container_dir(dest_dir, home):
        raw_child = raw_dest / validated_slug
        for candidate_link in (raw_child, dest_dir / validated_slug):
            if candidate_link.is_symlink():
                try:
                    link_resolved = candidate_link.resolve()
                except OSError as exc:
                    raise SanitizeError(f"Unresolvable destination symlink: {candidate_link}") from exc
                if not link_resolved.is_relative_to(dest_dir) or link_resolved == dest_dir:
                    raise SanitizeError(
                        f"Destination is an escaping symlink outside skills root: {candidate_link} -> {link_resolved}"
                    )
        resolved_child = (dest_dir / validated_slug).resolve()
        if not resolved_child.is_relative_to(dest_dir) or resolved_child == dest_dir:
            raise SanitizeError(
                f"Resolved destination escapes skills root: {resolved_child} (root: {dest_dir})"
            )
        return resolved_child, raw_child

    try:
        cwd = Path.cwd()
    except OSError:
        cwd = None
    if dest_dir in _known_skills_roots(home, cwd) or _is_skills_container_dir(dest_dir, home):
        raise SanitizeError(f"Refusing to overwrite skills root directory: {dest_dir}")

    return dest_dir, raw_dest


def _select_candidate(
    candidates: list[dict[str, str]],
    *,
    skill_name: str | None,
    root_dir_name: str,
    target_label: str,
) -> dict[str, str]:
    if not candidates:
        raise SkillNotFoundError(
            f"No SKILL.md found inside target: {target_label}",
            requested=skill_name or "",
            candidates=[],
        )

    if skill_name is not None:
        cleaned = _validate_skill_selector(skill_name)
        if cleaned == ROOT_CANDIDATE_ID:
            root_matches = [c for c in candidates if c["subpath"] == "."]
            if len(root_matches) == 1:
                return root_matches[0]
        exact_id = [c for c in candidates if c["id"] == cleaned]
        if not exact_id:
            exact_id = [c for c in candidates if c["id"].lower() == cleaned.lower()]
        if len(exact_id) == 1:
            return exact_id[0]
        if len(exact_id) > 1:
            avail = ", ".join(c["slug"] for c in exact_id)
            raise MultipleSkillsFoundError(
                f"Multiple skills found in target ({avail}). Pass --skill <name> to choose one.",
                candidates=exact_id,
            )

        wanted_lower = cleaned.lower()
        matches: list[dict[str, str]] = []
        for cand in candidates:
            subpath = cand["subpath"]
            dir_name = root_dir_name if subpath == "." else Path(subpath).name
            if (
                cand["slug"].lower() == wanted_lower
                or (cand.get("declared_name") and cand["declared_name"].lower() == wanted_lower)
                or dir_name.lower() == wanted_lower
            ):
                matches.append(cand)
        if not matches:
            avail = ", ".join(c["slug"] for c in candidates)
            raise SkillNotFoundError(
                f"Skill '{skill_name}' not found. Available: {avail}",
                requested=skill_name,
                candidates=candidates,
            )
        if len(matches) > 1:
            avail = ", ".join(c["id"] for c in matches)
            raise MultipleSkillsFoundError(
                f"Multiple skills found in target ({avail}). Pass --skill <id> to choose one.",
                candidates=matches,
            )
        return matches[0]

    if len(candidates) == 1:
        return candidates[0]

    avail = ", ".join(c["slug"] for c in candidates)
    raise MultipleSkillsFoundError(
        f"Multiple skills found in target ({avail}). Pass --skill <name> to choose one, or --all to install all.",
        candidates=candidates,
    )


def _slice_inventory_for_candidate(
    inventory: BundleInventory,
    subpath: str,
) -> tuple[BundleInventory, list[dict[str, str]]]:
    """Slice an already-staged BundleInventory to a single candidate subpath."""
    if subpath == ".":
        return inventory, []

    prefix = f"{subpath}/"
    stripped_outside = [
        {"path": entry.rel_path, "reason": "Outside isolated skill directory"}
        for entry in inventory.files
        if not (entry.rel_path == subpath or entry.rel_path.startswith(prefix))
    ]

    exec_files = {
        f.file[len(prefix):]
        for f in inventory.intake_findings
        if f.rule_id == "INTAKE-02" and f.file.startswith(prefix)
    }

    sliced_entries: list[FileEntry] = []
    for entry in inventory.files:
        if not entry.rel_path.startswith(prefix):
            continue
        sub_rel = entry.rel_path[len(prefix):]
        if not sub_rel:
            continue
        surface = classify_surface(sub_rel, entry.is_binary, is_exec_finding=sub_rel in exec_files)
        sliced_entries.append(
            FileEntry(
                rel_path=sub_rel,
                abs_path=entry.abs_path,
                surface_type=surface,
                size_bytes=entry.size_bytes,
                sha256=entry.sha256,
                is_binary=entry.is_binary,
            )
        )

    sliced_intake: list[Finding] = []
    for finding in inventory.intake_findings:
        if finding.file.startswith(prefix):
            sliced_intake.append(dataclasses.replace(finding, file=finding.file[len(prefix):]))
        elif finding.file == subpath:
            sliced_intake.append(dataclasses.replace(finding, file="."))
        elif finding.file == "." and finding.rule_id == "INTAKE-04":
            sliced_intake.append(finding)

    frontmatter: dict[str, object] = {}
    fm_warnings: list[str] = []
    skill_body = ""
    skill_doc = next((e for e in sliced_entries if e.rel_path == "SKILL.md"), None)
    if skill_doc is not None:
        raw_text = skill_doc.abs_path.read_text(encoding="utf-8", errors="replace")
        frontmatter, skill_body, fm_warnings = parse_frontmatter(raw_text)

    candidate_root = (inventory.root_path / subpath).resolve()
    sliced_inv = BundleInventory(
        root_path=candidate_root,
        source=inventory.source,
        bundle_sha256=compute_bundle_sha256(sliced_entries),
        files=sliced_entries,
        frontmatter=frontmatter,
        frontmatter_warnings=fm_warnings,
        skill_body=skill_body,
        intake_findings=sliced_intake,
        truncated_files=inventory.truncated_files,
    )
    return sliced_inv, stripped_outside


def _validate_selected_candidate_slug(
    candidate: dict[str, str],
    candidate_inv: BundleInventory,
    *,
    root_dir_name: str,
) -> str:
    """Strictly validate the selected candidate's declared name and install folder slug."""
    fm = candidate_inv.frontmatter
    has_explicit_name = "name" in fm and fm["name"] is not None
    declared_name = str(fm["name"]).strip() if has_explicit_name else ""
    dir_name = root_dir_name if candidate["subpath"] == "." else Path(candidate["subpath"]).name
    # Validate raw declared name / directory name so malicious frontmatter like `../evil` is rejected.
    _derive_safe_slug(
        declared_name,
        has_explicit_name=has_explicit_name,
        dir_name=dir_name,
        strict=True,
    )
    return validate_skill_slug(candidate["slug"])


def _check_cleaned_skill_md(clean_root: Path, skill_md_path: Path, cleaned_md: str, selected_slug: str) -> None:
    cleaned_bytes = cleaned_md.encode("utf-8")
    check_fm, check_body, check_fm_warn = parse_frontmatter(cleaned_md)
    check_entry = FileEntry(
        rel_path="SKILL.md",
        abs_path=skill_md_path,
        surface_type=SurfaceType.SKILL_DOC,
        size_bytes=len(cleaned_bytes),
        sha256=hashlib.sha256(cleaned_bytes).hexdigest(),
        is_binary=False,
    )
    check_inv = BundleInventory(
        root_path=clean_root,
        source=str(clean_root),
        bundle_sha256=compute_bundle_sha256([check_entry]),
        files=[check_entry],
        frontmatter=check_fm,
        frontmatter_warnings=check_fm_warn,
        skill_body=check_body,
        intake_findings=[],
        truncated_files=0,
    )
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


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def sanitize_staged_candidate(
    staged: StagedBundle,
    inventory: BundleInventory,
    *,
    candidate_id_or_name: str | None = None,
    skill_name: str | None = None,
    allow_warn: bool = False,
    dest_dir: Path | None = None,
    treat_dest_as_root: bool = False,
    dry_run: bool = False,
    force: bool = False,
    write_receipt_file: bool = True,
    home_dir: Path | None = None,
    cache_dir: Path | None = None,
    source_display: str | None = None,
) -> dict[str, object]:
    """Sanitize and install (or dry-run) one candidate from an already-staged StagedBundle + BundleInventory."""
    selector = candidate_id_or_name if candidate_id_or_name is not None else skill_name
    source_label = source_display if source_display is not None else staged.source
    root_dir_name = staged.root_path.name

    candidates = discover_skill_candidates_from_inventory(inventory)
    selected = _select_candidate(
        candidates,
        skill_name=selector,
        root_dir_name=root_dir_name,
        target_label=source_label,
    )

    candidate_inv, stripped_items = _slice_inventory_for_candidate(inventory, selected["subpath"])
    selected_slug = _validate_selected_candidate_slug(
        selected, candidate_inv, root_dir_name=root_dir_name
    )

    resolved_dest, raw_dest = _resolve_and_contain_dest(
        dest=dest_dir,
        skill_slug=selected_slug,
        home_dir=home_dir,
        treat_dest_as_root=treat_dest_as_root,
    )

    if not dry_run and not force and (resolved_dest.exists() or raw_dest.is_symlink()):
        raise SanitizeError(
            f"Destination already exists: {resolved_dest}. Pass --force to overwrite this skill folder."
        )

    findings, _obs = run_all_analyzers(candidate_inv)
    findings_by_file: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_file.setdefault(finding.file, []).append(finding)

    sanitized_files: list[dict[str, object]] = []
    kept_files: list[str] = []
    max_sev = Severity.MEDIUM if allow_warn else Severity.LOW
    allowed_verdicts = {Verdict.PASS, Verdict.WARN} if allow_warn else {Verdict.PASS}

    def _populate_clean_dir(clean_root: Path) -> None:
        for entry in candidate_inv.files:
            parts = Path(entry.rel_path).parts
            fname = Path(entry.rel_path).name
            file_findings = findings_by_file.get(entry.rel_path, [])

            if (
                any(p in _UNSAFE_STRIP_DIRS for p in parts[:-1])
                or fname in _UNSAFE_STRIP_ALWAYS_NAMES
                or entry.surface_type
                in {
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
                _check_cleaned_skill_md(clean_root, out_skill, cleaned_md, selected_slug)
                kept_files.append("SKILL.md")
                continue

            intake_bad = any(
                f.rule_id in {"INTAKE-01", "INTAKE-02", "INTAKE-03", "INTAKE-05"}
                for f in file_findings
            )
            high_risk = any(f.severity.rank > max_sev.rank for f in file_findings)
            if intake_bad or high_risk:
                rule_list = ", ".join(sorted({f.rule_id for f in file_findings}))
                stripped_items.append(
                    {
                        "path": entry.rel_path,
                        "reason": f"Stripped risky file ({rule_list})",
                    }
                )
                continue

            out_path = (clean_root / entry.rel_path).resolve()
            if not out_path.is_relative_to(clean_root) or out_path == clean_root:
                raise SanitizeError(f"Refused unsafe staged output path: {entry.rel_path}")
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

    if dry_run:
        with tempfile.TemporaryDirectory(prefix="skill-safe-") as clean_tmp:
            clean_root = Path(clean_tmp).resolve()
            _populate_clean_dir(clean_root)
            post_report = scan_target(str(clean_root), write_receipt_file=False)
            if post_report.verdict not in allowed_verdicts:
                reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in post_report.findings[:3])
                raise UnsafeSkillError(
                    f"Sanitized bundle for '{selected_slug}' still failed post-scan ({post_report.verdict}, score {post_report.score}): {reasons}"
                )
            return {
                "status": "dry_run",
                "dry_run": True,
                "skill_name": selected_slug,
                "selected_id": selected["id"],
                "source": source_label,
                "selected_subpath": selected["subpath"],
                "destination": str(resolved_dest),
                "kept_files": sorted(kept_files),
                "stripped_count": len(stripped_items),
                "stripped_items": stripped_items,
                "sanitized_files": sanitized_files,
                "post_scan_verdict": str(post_report.verdict),
                "post_scan_score": post_report.score,
                "bundle_sha256": post_report.bundle_sha256,
            }

    # Check SKILL.md core refusal before creating any parent directories on disk
    skill_doc_entry = next((e for e in candidate_inv.files if e.rel_path == "SKILL.md"), None)
    if skill_doc_entry is not None:
        raw_md_pre = skill_doc_entry.abs_path.read_text(encoding="utf-8", errors="replace")
        cleaned_md_pre, _ = _sanitize_markdown_text(raw_md_pre)
        with tempfile.TemporaryDirectory(prefix="skill-safe-pre-") as pre_tmp:
            pre_root = Path(pre_tmp).resolve()
            pre_skill = pre_root / "SKILL.md"
            pre_skill.write_text(cleaned_md_pre, encoding="utf-8")
            _check_cleaned_skill_md(pre_root, pre_skill, cleaned_md_pre, selected_slug)

    resolved_dest.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(
            prefix=f".{resolved_dest.name}.staging-",
            dir=str(resolved_dest.parent),
        )
    ).resolve()
    backup_dir: Path | None = None
    moved_to_backup = False
    replaced_dest = False

    try:
        _populate_clean_dir(staging_dir)
        post_report = scan_target(str(staging_dir), write_receipt_file=False)
        if post_report.verdict not in allowed_verdicts:
            reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in post_report.findings[:3])
            raise UnsafeSkillError(
                f"Sanitized bundle for '{selected_slug}' still failed post-scan ({post_report.verdict}, score {post_report.score}): {reasons}"
            )

        if resolved_dest.exists() or resolved_dest.is_symlink():
            if not force:
                raise SanitizeError(
                    f"Destination already exists: {resolved_dest}. Pass --force to overwrite this skill folder."
                )
            backup_dir = resolved_dest.with_name(
                f".{resolved_dest.name}.bak-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            )
            resolved_dest.rename(backup_dir)
            moved_to_backup = True

        staging_dir.rename(resolved_dest)
        replaced_dest = True

        final_report = scan_target(
            str(resolved_dest),
            write_receipt_file=write_receipt_file,
            cache_dir=cache_dir,
        )
        if final_report.verdict not in allowed_verdicts:
            reasons = "; ".join(f"{f.rule_id}: {f.message}" for f in final_report.findings[:3])
            raise UnsafeSkillError(
                f"Installed bundle for '{selected_slug}' failed verification ({final_report.verdict}, score {final_report.score}): {reasons}"
            )
    except Exception:
        if replaced_dest and (resolved_dest.exists() or resolved_dest.is_symlink()):
            try:
                if not staging_dir.exists():
                    resolved_dest.rename(staging_dir)
                else:
                    _remove_path(resolved_dest)
            except OSError:
                _remove_path(resolved_dest)
        if moved_to_backup and backup_dir is not None and (backup_dir.exists() or backup_dir.is_symlink()):
            if not (resolved_dest.exists() or resolved_dest.is_symlink()):
                backup_dir.rename(resolved_dest)
        raise
    finally:
        if staging_dir.exists() or staging_dir.is_symlink():
            _remove_path(staging_dir)

    if backup_dir is not None and (backup_dir.exists() or backup_dir.is_symlink()):
        _remove_path(backup_dir)

    return {
        "status": "installed",
        "dry_run": False,
        "skill_name": selected_slug,
        "selected_id": selected["id"],
        "source": source_label,
        "selected_subpath": selected["subpath"],
        "destination": str(resolved_dest),
        "kept_files": sorted(kept_files),
        "stripped_count": len(stripped_items),
        "stripped_items": stripped_items,
        "sanitized_files": sanitized_files,
        "post_scan_verdict": str(final_report.verdict),
        "post_scan_score": final_report.score,
        "bundle_sha256": final_report.bundle_sha256,
        "receipt_path": final_report.receipt_path,
    }


def install_safe(
    target: str,
    *,
    skill_name: str | None = None,
    install_all: bool = False,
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
    if install_all and skill_name is not None:
        raise SanitizeError("Cannot combine --all with --skill.")
    if skill_name is not None:
        _validate_skill_selector(skill_name)
    if dest is not None:
        _resolve_and_contain_dest(
            dest=dest,
            skill_slug="dest-check",
            home_dir=home_dir,
            treat_dest_as_root=install_all,
        )

    with stage_target(target, resolver=resolver, opener=opener) as staged:
        inventory = build_inventory(staged)
        if not install_all:
            return sanitize_staged_candidate(
                staged,
                inventory,
                candidate_id_or_name=skill_name,
                allow_warn=allow_warn,
                dest_dir=dest,
                dry_run=dry_run,
                force=force,
                write_receipt_file=write_receipt_file,
                home_dir=home_dir,
                cache_dir=cache_dir,
                source_display=target,
            )

        candidates = discover_skill_candidates_from_inventory(inventory)
        if not candidates:
            raise SkillNotFoundError(
                f"No SKILL.md found inside target: {target}",
                requested="",
                candidates=[],
            )

        results: list[dict[str, object]] = []
        failed: list[dict[str, object]] = []
        for cand in candidates:
            try:
                res = sanitize_staged_candidate(
                    staged,
                    inventory,
                    candidate_id_or_name=cand["id"],
                    allow_warn=allow_warn,
                    dest_dir=dest,
                    treat_dest_as_root=True,
                    dry_run=dry_run,
                    force=force,
                    write_receipt_file=write_receipt_file,
                    home_dir=home_dir,
                    cache_dir=cache_dir,
                    source_display=target,
                )
                results.append(res)
            except UnsafeSkillError as exc:
                failed.append(
                    {
                        "skill_name": cand["slug"],
                        "id": cand["id"],
                        "error_type": "unsafe",
                        "reason": str(exc),
                    }
                )
            except (SanitizeError, OSError) as exc:
                failed.append(
                    {
                        "skill_name": cand["slug"],
                        "id": cand["id"],
                        "error_type": "error",
                        "reason": str(exc),
                    }
                )

        home = (Path(home_dir).expanduser() if home_dir is not None else Path.home()).resolve()
        dest_root = (
            Path(dest).expanduser().resolve()
            if dest is not None
            else (home / ".agents" / "skills").resolve()
        )
        return {
            "status": "dry_run" if dry_run else ("installed" if not failed else "partial"),
            "dry_run": dry_run,
            "batch": True,
            "source": target,
            "destination_root": str(dest_root),
            "total_candidates": len(candidates),
            "installed_count": len(results),
            "failed_count": len(failed),
            "skills": results,
            "failed": failed,
        }
