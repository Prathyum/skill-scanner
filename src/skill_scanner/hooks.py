"""Precision PreToolUse hook evaluator supporting standard agent hook schemas.

Supported PreToolUse event formats (auto-detected by default):
- ``tool-call``: expects ``{"toolCall": {"name": <tool>, "args": <dict>}, "cwd": <optional str>}``
  and returns ``{"decision": "allow" | "deny" | "force_ask", "reason"?: str}``.
- ``hook-output``: expects ``{"tool_name": <tool>, "tool_input": <dict>, "cwd": <optional str>}``
  and returns ``{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow" | "deny" | "ask", ...}}``.

Inspected tool classes and roots:
- ``_FILE_TOOLS``: inspects ``file_path``, ``Path``, ``TargetFile``, and ``AbsolutePath`` targets.
- ``_CMD_TOOLS``: inspects ``command`` and ``CommandLine`` shell invocations, allowing only
  verified standalone ``skill-scan`` / ``skill_scanner.cli`` invocations while checking
  referenced bundle paths and install patterns.
- ``_known_customization_roots`` plus upward ``SKILL.md`` / plugin manifest discovery:
  every existing candidate root must be verified (any ``blocked`` root denies immediately;
  expired receipts are automatically re-scanned; any unverified or erroring root triggers
  ``force_ask`` / ``ask``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .intake import IntakeError
from .receipts import is_receipt_expired, verify_bundle_receipt

HookFormat = Literal["auto", "tool-call", "hook-output"]
_ResolvedHookFormat = Literal["tool-call", "hook-output"]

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
_MALFORMED_PAYLOAD_REASON = "Malformed PreToolUse hook event payload; review action manually."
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


def _trusted_bin_set(policy: HookPolicy) -> set[Path]:
    bins: set[Path] = set()
    for p in policy.trusted_scanner_bins:
        try:
            bins.add(p.expanduser().resolve())
        except OSError:
            continue
    return bins


def _is_trusted_executable(
    tok: str,
    kind: Literal["skill-scan", "python", "uv"],
    policy: HookPolicy,
    cwd: Path | None,
) -> bool:
    trusted_bins = _trusted_bin_set(policy)
    if "/" in tok or "\\" in tok:
        cand = Path(tok).expanduser()
        if not cand.is_absolute():
            cand = (cwd if cwd is not None else Path.cwd()) / cand
        try:
            resolved = cand.resolve()
        except OSError:
            return False
        return resolved in trusted_bins

    if cwd is not None:
        shadow = cwd / tok
        try:
            if shadow.exists() and shadow.resolve() not in trusted_bins:
                return False
        except OSError:
            return False

    if kind == "skill-scan":
        if tok != "skill-scan":
            return False
        which_bin = shutil.which("skill-scan")
        if which_bin is not None:
            try:
                return Path(which_bin).resolve() in trusted_bins
            except OSError:
                return False
        return any(b.name == "skill-scan" for b in trusted_bins)

    if kind == "python":
        if not _PYTHON_BIN_RE.match(tok):
            return False
        which_py = shutil.which(tok)
        if which_py is not None:
            try:
                return Path(which_py).resolve() in trusted_bins
            except OSError:
                return False
        try:
            return Path(sys.executable).resolve() in trusted_bins
        except OSError:
            return False

    if kind == "uv":
        if tok != "uv":
            return False
        which_uv = shutil.which("uv")
        if which_uv is not None:
            try:
                return Path(which_uv).resolve() in trusted_bins
            except OSError:
                return False
        return any(b.name == "uv" for b in trusted_bins)

    return False


def _is_recognized_scanner_command(
    cmd: str,
    policy: HookPolicy | None = None,
    *,
    cwd: Path | None = None,
) -> bool:
    """Return True only for direct, unchained invocations of trusted skill-scan binaries."""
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

    active_policy = policy if policy is not None else load_policy()
    exe_name = Path(tokens[0]).name
    if exe_name == "skill-scan":
        return _is_trusted_executable(tokens[0], "skill-scan", active_policy, cwd)
    if _is_python_module_scanner(tokens):
        return _is_trusted_executable(tokens[0], "python", active_policy, cwd)

    if exe_name == "uv" and len(tokens) >= 3 and tokens[1] == "run":
        if not _is_trusted_executable(tokens[0], "uv", active_policy, cwd):
            return False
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
        if Path(rest[0]).name == "skill-scan":
            return _is_trusted_executable(rest[0], "skill-scan", active_policy, cwd)
        if _is_python_module_scanner(rest):
            return _is_trusted_executable(rest[0], "python", active_policy, cwd)

    return False


@dataclass
class HookPolicy:
    """Trusted paths policy defaulting to built-in customizations only (Option B)."""

    trusted_paths: list[Path] = field(default_factory=list)
    trusted_scanner_bins: list[Path] = field(default_factory=list)


def default_config_dir() -> Path:
    override = os.environ.get("SKILL_SCAN_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "skill-scan"


def default_policy_path() -> Path:
    return default_config_dir() / "policy.json"


def load_policy(policy_path: Path | None = None, *, home_dir: Path | None = None) -> HookPolicy:
    """Load policy.json trusting built-in customization roots plus explicit entries."""
    home = (home_dir or Path.home()).resolve()
    trusted = [(home / ".gemini" / "antigravity" / "builtin").resolve()]
    trusted_bins: list[Path] = []

    def _add_bin(candidate: Path) -> None:
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            return
        if resolved not in trusted_bins:
            trusted_bins.append(resolved)

    repo_root = Path(__file__).resolve().parent.parent.parent
    exe_path = Path(sys.executable)
    exe_resolved = exe_path.resolve()
    _add_bin(exe_resolved)
    _add_bin(exe_resolved.parent / "skill-scan")
    _add_bin(exe_path.parent / "skill-scan")
    _add_bin(repo_root / ".venv" / "bin" / "skill-scan")
    for bin_name in ("skill-scan", "uv", "python3", "python"):
        located = shutil.which(bin_name)
        if located:
            _add_bin(Path(located))

    path = policy_path if policy_path is not None else default_policy_path()
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("trusted_scanner_bins"), list):
                for item in data["trusted_scanner_bins"]:
                    if isinstance(item, str) and item.strip():
                        _add_bin(Path(item))
            if isinstance(data, dict) and isinstance(data.get("trusted_paths"), list):
                for item in data["trusted_paths"]:
                    if isinstance(item, str) and item.strip():
                        resolved_tp = Path(item).expanduser().resolve()
                        trusted.append(resolved_tp)
                        if ".venv" in resolved_tp.parts and "bin" in resolved_tp.parts:
                            if resolved_tp.name == "bin" and resolved_tp.parent.name == ".venv":
                                _add_bin(resolved_tp / "skill-scan")
                            else:
                                _add_bin(resolved_tp)
    except (OSError, json.JSONDecodeError):
        pass
    return HookPolicy(trusted_paths=trusted, trusted_scanner_bins=trusted_bins)


def _detect_hook_format(payload: object, hook_format: HookFormat) -> _ResolvedHookFormat:
    if hook_format == "tool-call":
        return "tool-call"
    if hook_format == "hook-output":
        return "hook-output"
    if isinstance(payload, dict) and ("tool_name" in payload or "tool_input" in payload):
        return "hook-output"
    return "tool-call"


def _format_decision(
    hook_format: _ResolvedHookFormat,
    decision: Literal["allow", "deny", "force_ask"],
    reason: str = "",
) -> dict[str, object]:
    if hook_format == "hook-output":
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
            status, _code, rec = verify_bundle_receipt(root, cache_dir=cache_dir)
        except IntakeError:
            if first_failure is None:
                first_failure = (
                    "force_ask",
                    f"Could not verify skill/plugin bundle at {root}; scan manually first.",
                )
            continue

        if status == "unverified" and rec is not None and is_receipt_expired(rec):
            from .pipeline import scan_target

            try:
                scan_target(str(root), cache_dir=cache_dir)
                status, _code, rec = verify_bundle_receipt(root, cache_dir=cache_dir)
            except IntakeError:
                if first_failure is None:
                    first_failure = (
                        "force_ask",
                        f"Automatic rescan failed for skill/plugin bundle at {root}; scan manually first.",
                    )
                continue

            if status == "unverified" and rec is not None and rec.verdict == "WARN":
                if first_failure is None:
                    first_failure = (
                        "force_ask",
                        f"Automatic rescan of '{root}' returned WARN (score {rec.score}/100). If the user allows this action, ask whether they want to run `skill-scan approve '{root}'` to approve it for 7 days.",
                    )
                continue

        if status == "blocked":
            return (
                "deny",
                f"Blocked by skill-scan (BLOCK receipt) for {root}. Inspect findings before proceeding.",
            )
        if status == "verified":
            verified_count += 1
        elif status == "unverified" and rec is not None and rec.verdict == "WARN":
            if first_failure is None:
                first_failure = (
                    "force_ask",
                    f"Skill/plugin at '{root}' has an unapproved WARN receipt (score {rec.score}/100). If the user allows this action, ask whether they want to run `skill-scan approve '{root}'` to approve it for 7 days.",
                )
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


def _validate_hook_payload(
    payload: dict[str, object],
    hook_format: _ResolvedHookFormat,
) -> tuple[bool, str]:
    """Verify PreToolUse hook event shape; fail closed on malformed payloads."""
    if not isinstance(payload, dict):
        return False, _MALFORMED_PAYLOAD_REASON

    if "cwd" in payload and payload["cwd"] is not None and not isinstance(payload["cwd"], str):
        return False, _MALFORMED_PAYLOAD_REASON

    if hook_format == "tool-call":
        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            return False, _MALFORMED_PAYLOAD_REASON
        name = tool_call.get("name")
        if not isinstance(name, str) or not name.strip():
            return False, _MALFORMED_PAYLOAD_REASON
        args = tool_call.get("args")
        if not isinstance(args, dict):
            return False, _MALFORMED_PAYLOAD_REASON
        return True, ""

    if hook_format == "hook-output":
        name = payload.get("tool_name")
        if not isinstance(name, str) or not name.strip():
            return False, _MALFORMED_PAYLOAD_REASON
        tool_input = payload.get("tool_input")
        if not isinstance(tool_input, dict):
            return False, _MALFORMED_PAYLOAD_REASON
        return True, ""

    return False, _MALFORMED_PAYLOAD_REASON


def _extract_input(
    payload: dict[str, object],
    hook_format: _ResolvedHookFormat,
) -> tuple[str, dict[str, object], Path | None]:
    raw_cwd = payload.get("cwd")
    cwd = Path(str(raw_cwd)).expanduser().resolve() if isinstance(raw_cwd, str) and raw_cwd else None

    if hook_format == "hook-output":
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
    hook_format: HookFormat = "auto",
    cache_dir: Path | None = None,
    policy_path: Path | None = None,
    home_dir: Path | None = None,
    **_legacy: object,
) -> dict[str, object]:
    """Evaluate a PreToolUse hook event without slowing down normal workspace work."""
    if hook_format == "auto" and "harness" in _legacy:
        hook_format = "hook-output" if _legacy["harness"] == "claude-code" else "tool-call"
    effective_format = _detect_hook_format(payload, hook_format)
    valid, err_reason = _validate_hook_payload(payload, effective_format)
    if not valid:
        return _format_decision(effective_format, "force_ask", err_reason)

    home = (home_dir or Path.home()).resolve()
    policy = load_policy(policy_path, home_dir=home)
    tool_name, args, cwd = _extract_input(payload, effective_format)

    if tool_name in _FILE_TOOLS:
        for key in ("file_path", "Path", "TargetFile", "AbsolutePath"):
            val = args.get(key)
            if val is not None and not isinstance(val, str):
                return _format_decision(effective_format, "force_ask", _MALFORMED_PAYLOAD_REASON)
        raw_path = (
            args.get("file_path")
            or args.get("Path")
            or args.get("TargetFile")
            or args.get("AbsolutePath")
        )
        if not isinstance(raw_path, str) or not raw_path.strip():
            return _format_decision(effective_format, "allow")
        target = Path(raw_path).expanduser()
        if not target.is_absolute() and cwd is not None:
            target = cwd / target

        if _is_trusted(target, policy):
            return _format_decision(effective_format, "allow")

        roots = _resolve_bundle_roots(target, home, cwd)
        if not roots:
            return _format_decision(effective_format, "allow")

        decision, reason = _check_roots_receipts(roots, cache_dir=cache_dir)
        return _format_decision(effective_format, decision, reason)

    if tool_name in _CMD_TOOLS:
        for key in ("command", "CommandLine"):
            val = args.get(key)
            if val is not None and not isinstance(val, str):
                return _format_decision(effective_format, "force_ask", _MALFORMED_PAYLOAD_REASON)
        raw_cmd = args.get("command") or args.get("CommandLine")
        if not isinstance(raw_cmd, str) or not raw_cmd.strip():
            return _format_decision(effective_format, "allow")
        cmd = raw_cmd.strip()

        if _is_recognized_scanner_command(cmd, policy=policy, cwd=cwd):
            return _format_decision(effective_format, "allow")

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
                        return _format_decision(effective_format, decision, reason)

        for pat in _INSTALL_PATTERNS:
            if pat.search(cmd):
                return _format_decision(
                    effective_format,
                    "force_ask",
                    "Command installs or fetches an external skill/plugin. Scan it with skill-scan first.",
                )

        return _format_decision(effective_format, "allow")

    return _format_decision(effective_format, "allow")
