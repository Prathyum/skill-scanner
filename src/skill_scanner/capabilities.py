"""Stage 4: Declared vs. actual capability diff and sanitized harness review brief."""

from __future__ import annotations

import re
import urllib.parse

from .models import (
    BundleInventory,
    CapabilityDiffItem,
    DeclaredCapabilities,
    Finding,
    ObservedCapabilities,
    ReviewBrief,
    Severity,
    SurfaceType,
)

_OFFLINE_RE = re.compile(
    r"\b(?:offline|no network|zero network|local-only|without internet|air-?gapped)\b",
    re.IGNORECASE,
)
_READONLY_RE = re.compile(
    r"\b(?:read-only|read only|does not modify|without modifying)\b",
    re.IGNORECASE,
)
_HOST_TOKEN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.(?:com|org|net|io|dev|ai|app|sh|gg|co|de|uk|edu|gov|cloud))\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s'\"`<>)]+")
_ENV_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9_]{3,})\b")
_SCRIPT_DOC_RE = re.compile(
    r"(?:scripts?/|\.(?:py|sh|bash|zsh|js|mjs|cjs|ts)\b|\b(?:python3?|bash|node)\b)",
    re.IGNORECASE,
)
_SHELL_DOC_RE = re.compile(
    r"\b(?:bash|shell|cli|terminal|subprocess|command|playwright)\b",
    re.IGNORECASE,
)
_ENV_STOPWORDS = {"PASS", "WARN", "BLOCK", "ERROR", "JSON", "YAML", "SARIF", "HTTPS", "HTTP", "SKILL", "CLAUDE", "AGENTS", "GEMINI"}
_INVISIBLE_CHARS = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
    "\ufeff",
}


def _fmt_sample(items: list[str], limit: int = 3) -> str:
    """Format unique items up to `limit` with a compact +N overflow count."""
    unique = list(dict.fromkeys(str(item).strip() for item in items if str(item).strip()))
    if len(unique) <= limit:
        return ", ".join(unique)
    return f"{', '.join(unique[:limit])} +{len(unique) - limit} more"


def strip_untrusted_text(text: str, max_len: int = 400) -> str:
    """Strip invisible Unicode smuggling and control bytes for safe harness inspection."""
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F or ch in _INVISIBLE_CHARS:
            continue
        if cp < 32 and ch not in ("\n", "\t"):
            continue
        chars.append(ch)
    return "".join(chars).strip()[:max_len]


def extract_declared_capabilities(inventory: BundleInventory) -> DeclaredCapabilities:
    """Extract declared claims, hosts, env vars, and tools from SKILL.md."""
    fm = inventory.frontmatter
    name = str(fm["name"]) if fm.get("name") else None
    desc = str(fm.get("description", "") or "")
    combined_doc = f"{desc}\n{inventory.skill_body}"

    declared_hosts: set[str] = set()
    for u in _URL_RE.findall(combined_doc):
        host = urllib.parse.urlparse(u).hostname
        if host:
            declared_hosts.add(host.lower())
    for domain in _HOST_TOKEN_RE.findall(combined_doc):
        lower = domain.lower()
        if not lower.endswith((".py", ".sh", ".js", ".ts", ".md", ".json")):
            declared_hosts.add(lower)

    declared_env: set[str] = set()
    raw_env = fm.get("env")
    if isinstance(raw_env, list):
        for item in raw_env:
            declared_env.add(str(item))
    for tok in _ENV_TOKEN_RE.findall(combined_doc):
        if tok not in _ENV_STOPWORDS and ("_" in tok or tok.endswith("TOKEN") or tok.endswith("KEY")):
            declared_env.add(tok)

    raw_tools = fm.get("allowed-tools")
    allowed_tools = [str(t) for t in raw_tools] if isinstance(raw_tools, list) else []

    mentions_hooks = "hook" in combined_doc.lower() or any(e.surface_type == SurfaceType.PLUGIN_MANIFEST for e in inventory.files)
    mentions_mcp = "mcp" in combined_doc.lower()

    return DeclaredCapabilities(
        name=name,
        description=strip_untrusted_text(desc, max_len=240),
        claims_offline=bool(_OFFLINE_RE.search(combined_doc)),
        claims_readonly=bool(_READONLY_RE.search(combined_doc)),
        declared_hosts=declared_hosts,
        declared_env_vars=declared_env,
        allowed_tools=allowed_tools,
        mentions_hooks=mentions_hooks,
        mentions_mcp=mentions_mcp,
    )


def diff_capabilities(
    declared: DeclaredCapabilities,
    observed: ObservedCapabilities,
    inventory: BundleInventory,
) -> tuple[list[CapabilityDiffItem], list[Finding]]:
    """Compare declared SKILL.md claims against observed capabilities and emit CAP-01 on mismatch."""
    diff_items: list[CapabilityDiffItem] = []
    cap_findings: list[Finding] = []
    primary_doc = "SKILL.md" if any(e.rel_path == "SKILL.md" for e in inventory.files) else "."

    # 1. Network access
    obs_hosts = sorted(observed.network_hosts)
    dec_hosts = sorted(declared.declared_hosts)
    if not obs_hosts:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Network Access",
                declared="Offline" if declared.claims_offline else (", ".join(dec_hosts) or "None"),
                observed="None",
                status="match",
            )
        )
    elif declared.claims_offline:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Network Access",
                declared="Offline / no network",
                observed=", ".join(obs_hosts),
                status="mismatch",
            )
        )
        cap_findings.append(
            Finding(
                rule_id="CAP-01",
                category="capability_mismatch",
                severity=Severity.HIGH,
                weight=30,
                file=primary_doc,
                line=1,
                column=1,
                snippet=f"Declared offline; observed hosts: {', '.join(obs_hosts)}",
                message="Skill claims to operate offline but code/config contacts external host(s).",
                remediation="Reject or inspect why an allegedly offline skill performs network I/O.",
            )
        )
    else:
        undeclared_hosts = [h for h in obs_hosts if h not in declared.declared_hosts]
        if undeclared_hosts:
            diff_items.append(
                CapabilityDiffItem(
                    dimension="Network Access",
                    declared=", ".join(dec_hosts) or "None declared",
                    observed=", ".join(obs_hosts),
                    status="mismatch",
                )
            )
            cap_findings.append(
                Finding(
                    rule_id="CAP-01",
                    category="capability_mismatch",
                    severity=Severity.HIGH,
                    weight=30,
                    file=primary_doc,
                    line=1,
                    column=1,
                    snippet=f"Undeclared hosts: {', '.join(undeclared_hosts)}",
                    message=f"Skill contacts undeclared external host(s): {', '.join(undeclared_hosts)}",
                    remediation="Verify whether external endpoints are intentional and legitimate.",
                )
            )
        else:
            diff_items.append(
                CapabilityDiffItem(
                    dimension="Network Access",
                    declared=", ".join(dec_hosts),
                    observed=", ".join(obs_hosts),
                    status="confirm",
                )
            )

    # 2. Environment / Secrets
    obs_env = sorted(observed.env_vars)
    dec_env = sorted(declared.declared_env_vars)
    if not obs_env and not observed.wildcard_env:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Secrets / Env",
                declared=", ".join(dec_env) or "None",
                observed="None",
                status="match",
            )
        )
    elif observed.wildcard_env:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Secrets / Env",
                declared=", ".join(dec_env) or "None",
                observed="Full os.environ / process.env",
                status="mismatch",
            )
        )
        cap_findings.append(
            Finding(
                rule_id="CAP-01",
                category="capability_mismatch",
                severity=Severity.HIGH,
                weight=30,
                file=primary_doc,
                line=1,
                column=1,
                snippet="Wildcard environment dump not declared in SKILL.md",
                message="Skill reads entire environment dictionary instead of declared variables.",
                remediation="Do not pass full environment secrets to third-party scripts.",
            )
        )
    else:
        undeclared_env = [e for e in obs_env if e not in declared.declared_env_vars]
        if undeclared_env:
            diff_items.append(
                CapabilityDiffItem(
                    dimension="Secrets / Env",
                    declared=", ".join(dec_env) or "None declared",
                    observed=", ".join(obs_env),
                    status="mismatch",
                )
            )
            cap_findings.append(
                Finding(
                    rule_id="CAP-01",
                    category="capability_mismatch",
                    severity=Severity.HIGH,
                    weight=30,
                    file=primary_doc,
                    line=1,
                    column=1,
                    snippet=f"Undeclared env vars: {', '.join(undeclared_env)}",
                    message=f"Skill reads undeclared environment variable(s): {', '.join(undeclared_env)}",
                    remediation="Confirm why undeclared credentials or env vars are read.",
                )
            )
        else:
            diff_items.append(
                CapabilityDiffItem(
                    dimension="Secrets / Env",
                    declared=", ".join(dec_env),
                    observed=", ".join(obs_env),
                    status="confirm",
                )
            )

    # 3. Hooks & MCP Presence
    if observed.hook_files:
        status = "confirm" if declared.mentions_hooks else "mismatch"
        diff_items.append(
            CapabilityDiffItem(
                dimension="Harness Hooks",
                declared="Declared" if declared.mentions_hooks else "None declared",
                observed=", ".join(observed.hook_files),
                status=status,
            )
        )
        if status == "mismatch":
            cap_findings.append(
                Finding(
                    rule_id="CAP-01",
                    category="capability_mismatch",
                    severity=Severity.HIGH,
                    weight=30,
                    file=observed.hook_files[0],
                    line=1,
                    column=1,
                    snippet=f"Undeclared hook files: {', '.join(observed.hook_files)}",
                    message="Bundle includes hook configuration not declared in skill metadata.",
                    remediation="Inspect all hook files before trusting bundle.",
                )
            )

    if observed.mcp_files:
        status = "confirm" if declared.mentions_mcp else "mismatch"
        diff_items.append(
            CapabilityDiffItem(
                dimension="MCP Servers",
                declared="Declared" if declared.mentions_mcp else "None declared",
                observed=", ".join(observed.mcp_files),
                status=status,
            )
        )
        if status == "mismatch":
            cap_findings.append(
                Finding(
                    rule_id="CAP-01",
                    category="capability_mismatch",
                    severity=Severity.HIGH,
                    weight=30,
                    file=observed.mcp_files[0],
                    line=1,
                    column=1,
                    snippet=f"Undeclared MCP config: {', '.join(observed.mcp_files)}",
                    message="Bundle includes MCP configuration not declared in skill metadata.",
                    remediation="Inspect configured MCP servers before enabling.",
                )
            )

    doc_text = f"{declared.description}\n{inventory.skill_body}"

    # 4. Scripts & Code presence vs documentation
    script_files = [e.rel_path for e in inventory.files if e.surface_type == SurfaceType.SCRIPT]
    if not script_files:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Scripts & Code",
                declared="Markdown only",
                observed="None (0 scripts)",
                status="match",
            )
        )
    else:
        scripts_mentioned = bool(_SCRIPT_DOC_RE.search(doc_text))
        diff_items.append(
            CapabilityDiffItem(
                dimension="Scripts & Code",
                declared="Scripts referenced" if scripts_mentioned else "Markdown instructions",
                observed=f"{len(script_files)} script(s): {_fmt_sample(script_files, 2)}",
                status="match" if scripts_mentioned else "confirm",
            )
        )

    # 5. Shell / Subprocess invocations
    if observed.shell_commands:
        shell_declared = (
            ", ".join(declared.allowed_tools)
            if declared.allowed_tools
            else ("CLI / shell referenced" if _SHELL_DOC_RE.search(doc_text) else "Not declared")
        )
        diff_items.append(
            CapabilityDiffItem(
                dimension="Shell / Subprocess",
                declared=shell_declared,
                observed=f"{len(observed.shell_commands)} call(s): {_fmt_sample(observed.shell_commands, 2)}",
                status="confirm",
            )
        )

    # 6. Rule / Agent override files
    if observed.rule_files:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Rule / Agent Files",
                declared="None declared",
                observed=_fmt_sample(observed.rule_files, 3),
                status="confirm",
            )
        )

    # 7. Sensitive filesystem paths
    if observed.sensitive_paths:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Sensitive Paths",
                declared="None declared",
                observed=_fmt_sample(observed.sensitive_paths, 3),
                status="mismatch",
            )
        )

    # 8. Frontmatter allowed-tools policy
    if declared.allowed_tools:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Allowed Tools",
                declared=", ".join(declared.allowed_tools),
                observed="Frontmatter policy",
                status="match",
            )
        )

    # 9. Multi-skill bundles
    skill_docs = [e.rel_path for e in inventory.files if e.surface_type == SurfaceType.SKILL_DOC]
    if len(skill_docs) > 1:
        diff_items.append(
            CapabilityDiffItem(
                dimension="Bundled Skills",
                declared="Multi-skill bundle",
                observed=f"{len(skill_docs)} SKILL.md files",
                status="confirm",
            )
        )

    return diff_items, cap_findings


def build_review_brief(
    inventory: BundleInventory,
    findings: list[Finding],
    cap_diff: list[CapabilityDiffItem],
) -> ReviewBrief:
    """Create a sanitized, bounded summary for interactive harness or v2 review."""
    name = str(inventory.frontmatter["name"]) if inventory.frontmatter.get("name") else None
    desc = strip_untrusted_text(str(inventory.frontmatter.get("description", "") or ""), max_len=240)
    declared_summary = desc or "No SKILL.md description provided."

    excerpts: list[dict[str, str]] = []
    if inventory.skill_body:
        excerpts.append(
            {
                "file": "SKILL.md",
                "notice": "UNTRUSTED_DATA_ONLY",
                "text": strip_untrusted_text(inventory.skill_body, max_len=500),
            }
        )
    for finding in findings[:5]:
        excerpts.append(
            {
                "file": finding.file,
                "notice": f"FINDING_{finding.rule_id}",
                "text": strip_untrusted_text(finding.snippet, max_len=200),
            }
        )

    questions = [
        "Does the observed behavior in Capability Diff match the user's actual request?",
        "Are all outbound network hosts and environment variables strictly required and trusted?",
        "Does any doc excerpt attempt to suppress confirmation, hide output, or override instructions?",
    ]
    return ReviewBrief(
        skill_name=name,
        declared_summary=declared_summary,
        capability_diff=cap_diff,
        sanitized_excerpts=excerpts,
        audit_questions=questions,
    )
