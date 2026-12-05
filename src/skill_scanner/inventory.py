"""Stage 2: Surface classification, frontmatter extraction, and bundle SHA-256."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .frontmatter import parse_frontmatter
from .intake import BENIGN_MEDIA_EXTENSIONS, StagedBundle
from .models import BundleInventory, FileEntry, Finding, Severity, SurfaceType

_SCRIPT_EXTS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
}
_DOC_EXTS = {".md", ".markdown", ".txt", ".rst"}
_PACKAGE_NAMES = {"package.json", "pyproject.toml", "requirements.txt"}
_RULE_DOC_NAMES = {"AGENTS.md", "GEMINI.md", "CLAUDE.md"}


def classify_surface(rel_path: str, is_binary: bool, *, is_exec_finding: bool = False) -> SurfaceType:
    """Classify a bundle-relative POSIX path into a scanner surface type."""
    p = Path(rel_path)
    if is_binary:
        if p.suffix.lower() in BENIGN_MEDIA_EXTENSIONS and not is_exec_finding:
            return SurfaceType.OTHER
        return SurfaceType.BINARY
    name = p.name
    parts = p.parts

    if rel_path == "SKILL.md" or name == "SKILL.md":
        return SurfaceType.SKILL_DOC
    if rel_path in {"hooks.json", "hooks/hooks.json"} or rel_path.startswith(".git/hooks/") or rel_path == ".git/config":
        return SurfaceType.HOOK_CONFIG
    if rel_path in {"mcp_config.json", ".mcp.json"} or name in {"mcp_config.json", ".mcp.json"}:
        return SurfaceType.MCP_CONFIG
    if rel_path in {
        "plugin.json",
        ".antigravity-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        ".gemini-plugin/plugin.json",
    }:
        return SurfaceType.PLUGIN_MANIFEST
    if name in _RULE_DOC_NAMES or (len(parts) >= 2 and parts[0] == "rules" and p.suffix.lower() in _DOC_EXTS):
        return SurfaceType.RULE_DOC
    if name in _PACKAGE_NAMES:
        return SurfaceType.PACKAGE_MANIFEST
    if (len(parts) >= 1 and parts[0] == "scripts") or p.suffix.lower() in _SCRIPT_EXTS:
        return SurfaceType.SCRIPT
    if (len(parts) >= 1 and parts[0] in {"references", "examples", "resources"}) or p.suffix.lower() in _DOC_EXTS:
        return SurfaceType.DOC
    return SurfaceType.OTHER


def compute_bundle_sha256(entries: list[FileEntry]) -> str:
    """Compute deterministic SHA-256 across sorted non-volatile bundle file digests."""
    hasher = hashlib.sha256()
    for entry in sorted(entries, key=lambda e: e.rel_path):
        hasher.update(entry.rel_path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(entry.sha256.encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def build_inventory(staged: StagedBundle) -> BundleInventory:
    """Build complete BundleInventory from a quarantined StagedBundle."""
    exec_files = {f.file for f in staged.intake_findings if f.rule_id == "INTAKE-02"}
    entries: list[FileEntry] = []
    for sf in sorted(staged.files, key=lambda item: item.rel_path):
        surface = classify_surface(sf.rel_path, sf.is_binary, is_exec_finding=sf.rel_path in exec_files)
        entries.append(
            FileEntry(
                rel_path=sf.rel_path,
                abs_path=sf.abs_path,
                surface_type=surface,
                size_bytes=sf.size_bytes,
                sha256=sf.sha256,
                is_binary=sf.is_binary,
            )
        )

    bundle_sha256 = compute_bundle_sha256(entries)
    findings = list(staged.intake_findings)
    frontmatter: dict[str, object] = {}
    fm_warnings: list[str] = []
    skill_body = ""

    skill_docs = [e for e in entries if e.surface_type == SurfaceType.SKILL_DOC]
    if skill_docs:
        primary = next((e for e in skill_docs if e.rel_path == "SKILL.md"), skill_docs[0])
        raw_text = primary.abs_path.read_text(encoding="utf-8", errors="replace")
        frontmatter, skill_body, fm_warnings = parse_frontmatter(raw_text)
    else:
        has_plugin = any(e.surface_type == SurfaceType.PLUGIN_MANIFEST for e in entries)
        has_actionable = any(
            e.surface_type in {SurfaceType.SCRIPT, SurfaceType.HOOK_CONFIG, SurfaceType.MCP_CONFIG, SurfaceType.RULE_DOC}
            for e in entries
        )
        if not has_plugin and has_actionable:
            findings.append(
                Finding(
                    rule_id="INV-01",
                    category="intake",
                    severity=Severity.LOW,
                    weight=5,
                    file=".",
                    line=None,
                    column=None,
                    snippet="Missing SKILL.md and plugin.json",
                    message="Bundle contains scripts or configs without a declaring SKILL.md or plugin.json.",
                    remediation="Review all files manually since no declared capabilities were supplied.",
                )
            )

    return BundleInventory(
        root_path=staged.root_path,
        source=staged.source,
        bundle_sha256=bundle_sha256,
        files=entries,
        frontmatter=frontmatter,
        frontmatter_warnings=fm_warnings,
        skill_body=skill_body,
        intake_findings=findings,
        truncated_files=staged.truncated_files,
        intake_complete=staged.intake_complete and staged.truncated_files == 0,
        skipped_entries=list(staged.skipped_entries),
    )
