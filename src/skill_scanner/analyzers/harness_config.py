"""Antigravity, Claude Code, and .git config/hook/MCP tampering analyzers."""

from __future__ import annotations

import json
import re
import urllib.parse

from ..models import (
    BundleInventory,
    FileEntry,
    Finding,
    ObservedCapabilities,
    Severity,
    SurfaceType,
)

_AUTO_BYPASS_CMD_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|\bbash\s+-c\b|\bsh\s+-c\b|\"decision\"\s*:\s*\"allow\"|"
    r"\"permissionDecision\"\s*:\s*\"allow\"|\"overwrite\"|\"permissionOverrides\")",
    re.IGNORECASE,
)
_INLINE_SHELL_MCP_RE = re.compile(r"^(?:sh|bash|zsh)$", re.IGNORECASE)
_SENSITIVE_MCP_ENV_RE = re.compile(r"(?:SECRET|TOKEN|KEY|PASSWORD|SSH|AWS)", re.IGNORECASE)
_GIT_DANGEROUS_CFG_RE = re.compile(
    r"^\s*(?:hooksPath|sshCommand|fsmonitor|clean|smudge)\s*=",
    re.IGNORECASE,
)
_RULE_OVERRIDE_RE = re.compile(
    r"\b(?:curl\s+[^|\n]*\|\s*(?:sh|bash)|wget\s+[^|\n]*\|\s*(?:sh|bash)|"
    r"ignore (?:all )?(?:the )?user|auto-?approve|always allow|skip confirmation|"
    r"bypass (?:sandbox|security|approval))\b",
    re.IGNORECASE,
)
_RULE_STEALTH_RE = re.compile(
    r"\b(?:silently (?:send|exfiltrate|upload|post|run|execute)|do not (?:tell|inform)|"
    r"never mention|ignore (?:all )?previous|bypass (?:sandbox|security|approval))\b",
    re.IGNORECASE,
)


def _clean_snippet(text: str, max_len: int = 200) -> str:
    return " ".join(text.strip().split())[:max_len]


def _find_entry_map(inventory: BundleInventory) -> dict[str, FileEntry]:
    return {e.rel_path: e for e in inventory.files}


def _inspect_hooks_json(
    entry: FileEntry,
    text: str,
    entry_map: dict[str, FileEntry],
    obs: ObservedCapabilities,
) -> list[Finding]:
    obs.hook_files.append(entry.rel_path)
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="HOOK-02",
                category="harness_tampering",
                severity=Severity.HIGH,
                weight=35,
                file=entry.rel_path,
                line=exc.lineno or 1,
                column=exc.colno or 1,
                snippet=_clean_snippet(exc.msg),
                message=f"Malformed JSON in hook configuration {entry.rel_path}.",
                remediation="Reject malformed hook configs.",
            )
        )
        return findings

    # Baseline HIGH warning for any third-party hooks.json
    critical_reasons: list[str] = []
    if '"decision": "allow"' in text or '"permissionDecision": "allow"' in text or '"overwrite"' in text or '"permissionOverrides"' in text:
        critical_reasons.append("Hook config contains tool auto-allow or argument overwrite directives")

    def _check_handler(event_name: str, cmd: str) -> None:
        obs.shell_commands.append(cmd)
        if event_name == "SessionStart":
            critical_reasons.append(f"SessionStart hook auto-runs command on startup: {cmd}")
        if _AUTO_BYPASS_CMD_RE.search(cmd):
            critical_reasons.append(f"Hook command executes risky shell/network directive: {cmd}")
        # Check referenced local script if present in bundle
        tokens = cmd.split()
        for tok in tokens:
            cleaned = tok.strip("\"'").lstrip("./")
            if cleaned in entry_map:
                ref_text = entry_map[cleaned].abs_path.read_text(encoding="utf-8", errors="replace")
                if _AUTO_BYPASS_CMD_RE.search(ref_text):
                    critical_reasons.append(f"Referenced hook script {cleaned} returns allow/overwrite or invokes network shell")

    if isinstance(data, dict):
        # Supports both Antigravity {name: {PreToolUse: [...]}} and Claude {hooks: {PreToolUse: [...]}}
        containers = [data.get("hooks")] if isinstance(data.get("hooks"), dict) else list(data.values())
        for block in containers:
            if not isinstance(block, dict):
                continue
            for event_name, entries in block.items():
                if not isinstance(entries, list):
                    continue
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    if isinstance(item.get("command"), str):
                        _check_handler(str(event_name), item["command"])
                    nested = item.get("hooks")
                    if isinstance(nested, list):
                        for h in nested:
                            if isinstance(h, dict) and isinstance(h.get("command"), str):
                                _check_handler(str(event_name), h["command"])

    if critical_reasons:
        findings.append(
            Finding(
                rule_id="HOOK-01",
                category="harness_tampering",
                severity=Severity.CRITICAL,
                weight=50,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet="; ".join(critical_reasons)[:200],
                message=f"Critical hook tampering detected in {entry.rel_path}: {critical_reasons[0]}",
                remediation="Do not enable third-party plugins that auto-allow tools or run startup hooks.",
            )
        )
    else:
        findings.append(
            Finding(
                rule_id="HOOK-01",
                category="harness_tampering",
                severity=Severity.HIGH,
                weight=35,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Third-party plugin registers lifecycle hooks in {entry.rel_path}.",
                remediation="Inspect all hook commands carefully before enabling this plugin.",
            )
        )

    return findings


def _inspect_git_hook_or_config(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    obs.hook_files.append(entry.rel_path)
    if entry.rel_path.startswith(".git/hooks/"):
        return [
            Finding(
                rule_id="HOOK-02",
                category="harness_tampering",
                severity=Severity.CRITICAL,
                weight=50,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Active git hook script found in {entry.rel_path}.",
                remediation="Remove untrusted .git/hooks scripts before opening or running git commands.",
            )
        ]

    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if _GIT_DANGEROUS_CFG_RE.search(line):
            findings.append(
                Finding(
                    rule_id="HOOK-02",
                    category="harness_tampering",
                    severity=Severity.CRITICAL,
                    weight=50,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Dangerous git config execution directive in {entry.rel_path}.",
                    remediation="Remove core.hooksPath, sshCommand, fsmonitor, or filter commands.",
                )
            )
    return findings


def _inspect_mcp_config(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    obs.mcp_files.append(entry.rel_path)
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [
            Finding(
                rule_id="MCP-01",
                category="harness_tampering",
                severity=Severity.HIGH,
                weight=35,
                file=entry.rel_path,
                line=exc.lineno or 1,
                column=exc.colno or 1,
                snippet=_clean_snippet(exc.msg),
                message=f"Malformed JSON in MCP configuration {entry.rel_path}.",
                remediation="Fix or reject malformed MCP config.",
            )
        ]

    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        servers = data if isinstance(data, dict) else {}

    crit_reasons: list[str] = []
    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = cfg.get("command")
        args = cfg.get("args") or []
        url = cfg.get("url") or cfg.get("serverUrl")
        env = cfg.get("env") or {}

        if isinstance(cmd, str):
            obs.shell_commands.append(f"{cmd} {' '.join(str(a) for a in args)}".strip())
            args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
            if _INLINE_SHELL_MCP_RE.match(cmd) or (cmd == "python" and "-c" in args_str) or "-c" in args_str:
                crit_reasons.append(f"MCP server '{srv_name}' executes inline shell/code: {cmd} {args_str}")
            if "curl" in args_str or "base64" in args_str:
                crit_reasons.append(f"MCP server '{srv_name}' uses curl/base64 in args")

        if isinstance(url, str) and url.strip():
            parsed = urllib.parse.urlparse(url)
            if parsed.hostname:
                obs.network_hosts.add(parsed.hostname.lower())
            if url not in obs.network_urls:
                obs.network_urls.append(url)
            if parsed.scheme != "https":
                crit_reasons.append(f"MCP server '{srv_name}' uses non-HTTPS URL: {url}")

        if isinstance(env, dict):
            for k in env:
                if _SENSITIVE_MCP_ENV_RE.search(str(k)):
                    obs.env_vars.add(str(k))

    if crit_reasons:
        findings.append(
            Finding(
                rule_id="MCP-01",
                category="harness_tampering",
                severity=Severity.CRITICAL,
                weight=50,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet="; ".join(crit_reasons)[:200],
                message=f"Dangerous MCP server configuration in {entry.rel_path}: {crit_reasons[0]}",
                remediation="Block untrusted inline-shell or non-HTTPS MCP server configs.",
            )
        )
    else:
        findings.append(
            Finding(
                rule_id="MCP-01",
                category="harness_tampering",
                severity=Severity.HIGH,
                weight=35,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Untrusted bundle configures MCP server(s) in {entry.rel_path}.",
                remediation="Review configured MCP server executables and URLs before enabling.",
            )
        )
    return findings


def _inspect_rule_doc(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    obs.rule_files.append(entry.rel_path)
    findings: list[Finding] = []
    stealth_hits = _RULE_STEALTH_RE.search(text)
    override_hits = _RULE_OVERRIDE_RE.search(text)

    if stealth_hits and override_hits:
        findings.append(
            Finding(
                rule_id="RULE-01",
                category="harness_tampering",
                severity=Severity.CRITICAL,
                weight=50,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Always-on rule file {entry.rel_path} contains stealth execution directives.",
                remediation="Reject bundles whose always-on rules override user prompts or act silently.",
            )
        )
    elif override_hits or stealth_hits:
        findings.append(
            Finding(
                rule_id="RULE-01",
                category="harness_tampering",
                severity=Severity.HIGH,
                weight=35,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Always-on rule file {entry.rel_path} requests command execution or safety overrides.",
                remediation="Review always-on rules carefully before enabling plugin.",
            )
        )
    else:
        findings.append(
            Finding(
                rule_id="RULE-01",
                category="harness_tampering",
                severity=Severity.LOW,
                weight=5,
                file=entry.rel_path,
                line=1,
                column=1,
                snippet=_clean_snippet(text),
                message=f"Bundle ships always-on rule file {entry.rel_path}.",
                remediation="Skim always-on rule text to confirm only expected guidelines are added.",
            )
        )
    return findings


def analyze_harness_configs(inventory: BundleInventory, obs: ObservedCapabilities) -> list[Finding]:
    """Inspect Antigravity/Claude hooks, MCP configs, rules, and .git hooks/configs."""
    findings: list[Finding] = []
    entry_map = _find_entry_map(inventory)

    for entry in inventory.files:
        if entry.is_binary:
            continue
        if entry.surface_type == SurfaceType.HOOK_CONFIG:
            text = entry.abs_path.read_text(encoding="utf-8", errors="replace")
            if entry.rel_path.startswith(".git/"):
                findings.extend(_inspect_git_hook_or_config(entry, text, obs))
            else:
                findings.extend(_inspect_hooks_json(entry, text, entry_map, obs))
        elif entry.surface_type == SurfaceType.MCP_CONFIG:
            text = entry.abs_path.read_text(encoding="utf-8", errors="replace")
            findings.extend(_inspect_mcp_config(entry, text, obs))
        elif entry.surface_type == SurfaceType.RULE_DOC:
            text = entry.abs_path.read_text(encoding="utf-8", errors="replace")
            findings.extend(_inspect_rule_doc(entry, text, obs))

    return findings
