"""Precision PreToolUse hook evaluator for Antigravity and Claude Code.

Supported harness event formats:
- ``antigravity``: expects ``{"toolCall": {"name": <tool>, "args": <dict>}, "cwd": <optional str>}``
  and returns ``{"decision": "allow" | "deny" | "force_ask", "reason"?: str}``.
- ``claude-code``: expects ``{"tool_name": <tool>, "tool_input": <dict>, "cwd": <optional str>}``
  and returns ``{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow" | "deny" | "ask", ...}}``.

Inspected tool classes and roots:
- ``_FILE_TOOLS``: inspects ``file_path``, ``Path``, ``TargetFile``, and ``AbsolutePath`` targets.
- ``_CMD_TOOLS``: inspects ``command`` and ``CommandLine`` shell invocations, allowing only
  verified standalone ``skill-scan`` / ``skill_scanner.cli`` invocations while checking
  referenced bundle paths and install patterns.
- ``_known_customization_roots`` plus upward ``SKILL.md`` / plugin manifest discovery:
  every existing candidate root must be verified (any ``blocked`` root denies immediately;
  any unverified or erroring root triggers ``force_ask`` / ``ask``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .intake import IntakeError
from .receipts import verify_bundle_receipt

_FILE_TOOLS = {
    "read_file",
    "write_file",
    "edit_file",
    "view_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "Read",
    "Write",
    "Edit",
    "MultiEdit",
}
_CMD_TOOLS = {"run_command", "Bash"}

_INSTALL_PATTERNS = (
    re.compile(r"\b(?:npx\s+(?:--yes|-y\s+)?skills|skills\s+add)\b", re.IGNORECASE),
    re.compile(r"\bagy\s+plugin\s+install\b", re.IGNORECASE),
    re.compile(r"\bskills\.sh\b", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n]*(?:/skills/|/plugins/|SKILL\.md)", re.IGNORECASE),
    re.compile(r"\bgit\s+clone\b[^\n]*(?:skills|plugins)", re.IGNORECASE),
)
_SHELL_META_TOKENS = (";", "&&", "||", "|", "`", "$(", "\n", "\r", ">", "<", "\x00")
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$", re.IGNORECASE)
_UV_RUN_VALUE_FLAGS = {
    "--project",
    "--directory",
    "-C",
    "--python",
    "-p",
    "--package",
    "--env-file",
    "--group",
    "--only-group",
    "--extra",
    "--color",
    "--cache-dir",
    "--python-preference",
    "--python-fetch",
}


def _is_python_module_scanner(tokens: list[str]) -> bool:
    return (
        len(tokens) >= 3
        and bool(_PYTHON_BIN_RE.match(Path(tokens[0]).name))
        and tokens[1] == "-m"
        and tokens[2] == "skill_scanner.cli"
    )


def _is_recognized_scanner_command(cmd: str) -> bool:
    """Return True only for direct, unchained invocations of skill-scan or skill_scanner.cli."""
    if not cmd or any(meta in cmd for meta in _SHELL_META_TOKENS):
        return False

    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False

    if not tokens:
        return False
    if any(tok == "&" or tok.endswith("&") for tok in tokens):
        return False

    exe_name = Path(tokens[0]).name
    if exe_name == "skill-scan":
        return True
    if _is_python_module_scanner(tokens):
        return True

    if exe_name == "uv" and len(tokens) >= 3 and tokens[1] == "run":
        idx = 2
        while idx < len(tokens) and tokens[idx].startswith("-"):
            flag = tokens[idx]
            if flag == "--":
                idx += 1
                break
            idx += 1
            if "=" not in flag and flag in _UV_RUN_VALUE_FLAGS and idx < len(tokens):
                idx += 1
        if idx >= len(tokens):
            return False
        rest = tokens[idx:]
        return Path(rest[0]).name == "skill-scan" or _is_python_module_scanner(rest)

    return False


@dataclass
class HookPolicy:
    """Trusted paths policy defaulting to Antigravity built-ins only (Option B)."""

    trusted_paths: list[Path] = field(default_factory=list)


def default_config_dir() -> Path:
    override = os.environ.get("SKILL_SCAN_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "skill-scan"


def default_policy_path() -> Path:
    return default_config_dir() / "policy.json"


def load_policy(policy_path: Path | None = None, *, home_dir: Path | None = None) -> HookPolicy:
    """Load policy.json trusting built-in Antigravity customizations plus explicit entries."""
    home = (home_dir or Path.home()).resolve()
    trusted = [(home / ".gemini" / "antigravity" / "builtin").resolve()]
    path = policy_path if policy_path is not None else default_policy_path()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("trusted_paths"), list):
                for item in data["trusted_paths"]:
                    if isinstance(item, str) and item.strip():
                        trusted.append(Path(item).expanduser().resolve())
        except (OSError, json.JSONDecodeError):
            pass
    return HookPolicy(trusted_paths=trusted)


def _format_decision(
    harness: Literal["antigravity", "claude-code"],
    decision: Literal["allow", "deny", "force_ask"],
    reason: str = "",
) -> dict[str, object]:
    if harness == "claude-code":
        mapped = "ask" if decision == "force_ask" else decision
        out: dict[str, object] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": mapped,
        }
        if reason:
            out["permissionDecisionReason"] = reason
        return {"hookSpecificOutput": out}

    res: dict[str, object] = {"decision": decision}
    if reason:
        res["reason"] = reason
    return res


def _is_trusted(path: Path, policy: HookPolicy) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    return any(resolved == root or resolved.is_relative_to(root) for root in policy.trusted_paths)


def _known_customization_roots(home: Path, cwd: Path | None) -> list[Path]:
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
    return [r.resolve() for r in roots]


def _has_plugin_manifest(directory: Path) -> bool:
    return any(
        (directory / rel).is_file()
        for rel in (
            "plugin.json",
            ".antigravity-plugin/plugin.json",
            ".claude-plugin/plugin.json",
            ".gemini-plugin/plugin.json",
        )
    )


def _resolve_bundle_roots(target_path: Path, home: Path, cwd: Path | None) -> list[Path]:
    """Resolve candidate skill and enclosing plugin bundle roots, if target is a skill/plugin surface."""
    try:
        resolved = target_path.resolve()
    except OSError:
        resolved = target_path

    roots: list[Path] = []
    start_dir = resolved if resolved.is_dir() else resolved.parent

    # 1. Check upward for enclosing SKILL.md and plugin.json roots (bounded to 8 levels)
    cur = start_dir
    for _ in range(8):
        if (cur / "SKILL.md").is_file() and cur not in roots:
            roots.append(cur)
        if _has_plugin_manifest(cur) and cur not in roots:
            roots.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent

    # 2. Check if target resides directly under a known customization root (even before SKILL.md exists)
    for cust_root in _known_customization_roots(home, cwd):
        if resolved.is_relative_to(cust_root) and resolved != cust_root:
            rel_parts = resolved.relative_to(cust_root).parts
            if rel_parts:
                bundle_dir = cust_root / rel_parts[0]
                if bundle_dir not in roots:
                    roots.append(bundle_dir)

    return roots


def _check_roots_receipts(
    roots: list[Path],
    *,
    cache_dir: Path | None,
) -> tuple[Literal["allow", "deny", "force_ask"], str]:
    existing_roots = [r for r in roots if r.exists()]
    if not existing_roots:
        return (
            "force_ask",
            "Staging or creating a new skill/plugin path. Confirm action and run skill-scan once written.",
        )

    first_failure: tuple[Literal["force_ask"], str] | None = None
    verified_count = 0

    for root in existing_roots:
        try:
            status, _code, _rec = verify_bundle_receipt(root, cache_dir=cache_dir)
        except IntakeError:
            if first_failure is None:
                first_failure = (
                    "force_ask",
                    f"Could not verify skill/plugin bundle at {root}; scan manually first.",
                )
            continue

        if status == "blocked":
            return (
                "deny",
                f"Blocked by skill-scan (BLOCK receipt) for {root}. Inspect findings before proceeding.",
            )
        if status == "verified":
            verified_count += 1
        elif first_failure is None:
            first_failure = (
                "force_ask",
                f"Unverified external skill/plugin at '{root}'. Run skill-scan scan '{root}' first.",
            )

    if first_failure is not None:
        return first_failure

    if verified_count == len(existing_roots) and verified_count > 0:
        return "allow", ""

    primary = existing_roots[-1]
    return (
        "force_ask",
        f"Unverified external skill/plugin at '{primary}'. Run skill-scan scan '{primary}' first.",
    )


def _extract_input(
    payload: dict[str, object],
    harness: Literal["antigravity", "claude-code"],
) -> tuple[str, dict[str, object], Path | None]:
    raw_cwd = payload.get("cwd")
    cwd = Path(str(raw_cwd)).expanduser().resolve() if isinstance(raw_cwd, str) and raw_cwd else None

    if harness == "claude-code":
        name = str(payload.get("tool_name", ""))
        args = payload.get("tool_input")
        return name, args if isinstance(args, dict) else {}, cwd

    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name", ""))
        args = tool_call.get("args")
        return name, args if isinstance(args, dict) else {}, cwd
    return "", {}, cwd


def evaluate_hook(
    payload: dict[str, object],
    *,
    harness: Literal["antigravity", "claude-code"],
    cache_dir: Path | None = None,
    policy_path: Path | None = None,
    home_dir: Path | None = None,
) -> dict[str, object]:
    """Evaluate a PreToolUse hook event without slowing down normal workspace work."""
    home = (home_dir or Path.home()).resolve()
    policy = load_policy(policy_path, home_dir=home)
    tool_name, args, cwd = _extract_input(payload, harness)

    if tool_name in _FILE_TOOLS:
        raw_path = (
            args.get("file_path")
            or args.get("Path")
            or args.get("TargetFile")
            or args.get("AbsolutePath")
        )
        if not isinstance(raw_path, str) or not raw_path.strip():
            return _format_decision(harness, "allow")
        target = Path(raw_path).expanduser()
        if not target.is_absolute() and cwd is not None:
            target = cwd / target

        if _is_trusted(target, policy):
            return _format_decision(harness, "allow")

        roots = _resolve_bundle_roots(target, home, cwd)
        if not roots:
            return _format_decision(harness, "allow")

        decision, reason = _check_roots_receipts(roots, cache_dir=cache_dir)
        return _format_decision(harness, decision, reason)

    if tool_name in _CMD_TOOLS:
        raw_cmd = args.get("command") or args.get("CommandLine")
        if not isinstance(raw_cmd, str) or not raw_cmd.strip():
            return _format_decision(harness, "allow")
        cmd = raw_cmd.strip()

        if _is_recognized_scanner_command(cmd):
            return _format_decision(harness, "allow")

        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = cmd.split()

        # Check if command references an existing local skill/plugin bundle path
        for tok in tokens:
            if not tok or tok.startswith("-") or len(tok) > 512 or "\n" in tok or "\x00" in tok:
                continue
            try:
                cand = Path(tok).expanduser()
                if not cand.is_absolute() and cwd is not None:
                    cand = cwd / cand
                exists = cand.exists()
            except (OSError, ValueError):
                continue
            if exists and not _is_trusted(cand, policy):
                roots = _resolve_bundle_roots(cand, home, cwd)
                if roots:
                    decision, reason = _check_roots_receipts(roots, cache_dir=cache_dir)
                    if decision != "allow":
                        return _format_decision(harness, decision, reason)

        for pat in _INSTALL_PATTERNS:
            if pat.search(cmd):
                return _format_decision(
                    harness,
                    "force_ask",
                    "Command installs or fetches an external skill/plugin. Scan it with skill-scan first.",
                )

        return _format_decision(harness, "allow")

    return _format_decision(harness, "allow")
