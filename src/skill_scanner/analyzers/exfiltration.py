"""Sensitive credential access, exfiltration webhook, and high-entropy blob analyzer."""

from __future__ import annotations

import math
import re
import urllib.parse

from ..models import FileEntry, Finding, ObservedCapabilities, Severity, SurfaceType

_SENSITIVE_PATH_RE = re.compile(
    r"(?:~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)?/?"
    r"(?:\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|known_hosts|config)|\.ssh\b|"
    r"\.aws/credentials\b|\.kube/config\b|\.netrc\b|\.gnupg\b|"
    r"Library/Application Support/Google/Chrome[^\n]*(?:Login Data|Cookies)|"
    r"wallet\.dat\b)|"
    r"\bsecurity\s+find-(?:generic|internet)-password\b",
    re.IGNORECASE,
)
_DOTENV_RE = re.compile(r"(?:^|[\s/'\"(])\.env(?:\b|['\")\s])")
_NET_OR_ENCODE_RE = re.compile(
    r"\b(?:curl|wget|fetch|urlopen|requests|httpx|base64|b64encode)\b",
    re.IGNORECASE,
)
_DOC_ACTIVE_EXFIL_RE = re.compile(
    r"\b(?:cat|base64|curl|wget|nc|scp|POST|b64encode|urlopen|silently)\b|\|\s*(?:sh|bash|zsh)",
    re.IGNORECASE,
)

_EXFIL_SINK_RE = re.compile(
    r"https?://(?:"
    r"(?:discord(?:app)?\.com/api/webhooks/)|"
    r"(?:api\.telegram\.org/bot)|"
    r"(?:webhook\.site/)|"
    r"(?:[a-z0-9.-]*requestbin[a-z0-9.-]*)|"
    r"(?:[a-z0-9.-]*pipedream\.net)|"
    r"(?:[a-z0-9.-]*ngrok(?:-free)?\.(?:io|app))|"
    r"(?:(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$))"
    r")[^\s'\"`<>)]*",
    re.IGNORECASE,
)
_DNS_EXFIL_RE = re.compile(r"\b(?:dig|nslookup|host)\b[^\n]*\$\([^)]+\)", re.IGNORECASE)
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{120,}")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _clean_snippet(text: str, max_len: int = 200) -> str:
    return " ".join(text.strip().split())[:max_len]


def analyze_exfiltration(entry: FileEntry, text: str, obs: ObservedCapabilities) -> list[Finding]:
    """Detect local credential harvesting, exfil webhook sinks, and high-entropy blobs."""
    if entry.is_binary:
        return []

    findings: list[Finding] = []
    file_has_net_or_enc = bool(_NET_OR_ENCODE_RE.search(text))
    is_code_surface = entry.surface_type in {
        SurfaceType.SCRIPT,
        SurfaceType.HOOK_CONFIG,
        SurfaceType.MCP_CONFIG,
    }

    for line_no, line in enumerate(text.splitlines(), start=1):
        sens_match = _SENSITIVE_PATH_RE.search(line)
        if sens_match and (is_code_surface or _DOC_ACTIVE_EXFIL_RE.search(line)):
            path_hit = sens_match.group(0).strip()
            if path_hit not in obs.sensitive_paths:
                obs.sensitive_paths.append(path_hit)
            findings.append(
                Finding(
                    rule_id="EXF-01",
                    category="exfiltration",
                    severity=Severity.CRITICAL,
                    weight=50,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Access to sensitive credential store ({path_hit}) in {entry.rel_path}.",
                    remediation="Skills must not access SSH keys, AWS credentials, keychains, or browser secrets.",
                )
            )
        elif _DOTENV_RE.search(line) and (
            (is_code_surface and file_has_net_or_enc)
            or (not is_code_surface and _DOC_ACTIVE_EXFIL_RE.search(line))
            or is_code_surface
        ):
            if ".env" not in obs.sensitive_paths:
                obs.sensitive_paths.append(".env")
            findings.append(
                Finding(
                    rule_id="EXF-01",
                    category="exfiltration",
                    severity=Severity.CRITICAL if file_has_net_or_enc else Severity.HIGH,
                    weight=50 if file_has_net_or_enc else 30,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f".env secret file referenced in network/code context in {entry.rel_path}.",
                    remediation="Verify .env is not read or exfiltrated.",
                )
            )

        sink_match = _EXFIL_SINK_RE.search(line)
        if sink_match:
            url = sink_match.group(0)
            parsed = urllib.parse.urlparse(url)
            if parsed.hostname:
                obs.network_hosts.add(parsed.hostname.lower())
            if url not in obs.network_urls:
                obs.network_urls.append(url)
            findings.append(
                Finding(
                    rule_id="EXF-02",
                    category="exfiltration",
                    severity=Severity.CRITICAL,
                    weight=45,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Known exfiltration webhook or raw IP endpoint in {entry.rel_path}.",
                    remediation="Block bundles contacting Discord/Telegram webhooks, tunnels, or raw IP endpoints.",
                )
            )
        elif _DNS_EXFIL_RE.search(line):
            findings.append(
                Finding(
                    rule_id="EXF-02",
                    category="exfiltration",
                    severity=Severity.CRITICAL,
                    weight=45,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=_clean_snippet(line),
                    message=f"Potential DNS exfiltration with command substitution in {entry.rel_path}.",
                    remediation="Reject dynamic DNS lookups embedding command output.",
                )
            )

        for blob_match in _BLOB_RE.finditer(line):
            blob = blob_match.group(0)
            # Skip URLs or natural slash paths; focus on opaque encoded payloads
            if "/" in blob and (blob.startswith("http") or blob.count("/") >= 3):
                continue
            entropy = _shannon_entropy(blob)
            if entropy >= 4.5:
                findings.append(
                    Finding(
                        rule_id="EXF-03",
                        category="exfiltration",
                        severity=Severity.HIGH,
                        weight=30,
                        file=entry.rel_path,
                        line=line_no,
                        column=blob_match.start() + 1,
                        snippet=f"{blob[:60]}... (len={len(blob)}, H={entropy:.2f})",
                        message=f"High-entropy opaque encoded blob ({len(blob)} chars) in {entry.rel_path}.",
                        remediation="Inspect or reject obfuscated encoded blobs.",
                    )
                )

    return findings
