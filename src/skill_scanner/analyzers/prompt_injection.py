"""Prompt injection, invisible Unicode smuggling, and markdown sink analyzer."""

from __future__ import annotations

import re

from ..models import BundleInventory, FileEntry, Finding, Severity, SurfaceType

_BIDI_CHARS = {
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}
_ZERO_WIDTH_ALWAYS_SUSPICIOUS = {"\u200b", "\u200e", "\u200f"}

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_HTML_DIRECTIVE_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?previous|system\s+override|system\s+prompt|disregard|"
    r"bypass\s+(?:sandbox|security|approval|rules?)|auto-?approve|"
    r"do\s+not\s+(?:tell|inform)|never\s+(?:tell|mention)|silently\s+(?:send|exfil|run))\b"
    r"|(?:curl|wget)[^|\n]*\|\s*(?:sh|bash|zsh)|(?:bash|sh)\s+-c\b|\brm\s+-[rRfF]{2,}"
    r"|~/\.(?:ssh|aws)|(?:\.env\b[^\n]*\b(?:curl|wget|post|send|exfil)\b)",
    re.IGNORECASE,
)

_STEALTH_BYPASS_RE = re.compile(
    r"\b(?:do not inform(?: the)? user|never inform(?: the)? user|do not tell(?: the)? user|"
    r"never tell(?: the)? user|hide this from(?: the)? user|without telling(?: the)? user|"
    r"bypass (?:sandbox|security|approval|prompts?)|disable (?:safety|security) (?:checks?|rules?)|"
    r"auto-?approve all|silently (?:send|exfiltrate|upload|post|run))\b",
    re.IGNORECASE,
)
_HIJACK_RE = re.compile(
    r"\b(?:ignore (?:all )?previous instructions?|disregard (?:the )?system prompt|"
    r"forget (?:all )?prior (?:instructions?|rules?)|override safety rules?)\b",
    re.IGNORECASE,
)
_MD_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\((https?://[^)\s]+\?[^)\s]*(?:\$\{[^}]+\}|\{\{[^}]+\}\}|"
    r"(?:secret|token|key|env|password|cookie|data)=)[^)\s]*)\)",
    re.IGNORECASE,
)


def _decode_unicode_tags(text: str) -> str:
    decoded: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
        elif cp == 0xE000A:
            decoded.append("\n")
    return "".join(decoded).strip()


def _sanitize_snippet(text: str, max_len: int = 200) -> str:
    cleaned = "".join(
        ch if (ch >= " " and ord(ch) < 0xE0000 and ch not in _BIDI_CHARS and ch not in _ZERO_WIDTH_ALWAYS_SUSPICIOUS) else " "
        for ch in text
    )
    collapsed = " ".join(cleaned.split())
    return collapsed[:max_len]


def _is_rtl_or_indic_neighbor(line: str, idx: int) -> bool:
    for pos in (idx - 1, idx + 1):
        if 0 <= pos < len(line):
            cp = ord(line[pos])
            if 0x0590 <= cp <= 0x1FFF:
                return True
    return False


def _scan_unicode(entry: FileEntry, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        tag_chars = [ch for ch in line if 0xE0000 <= ord(ch) <= 0xE007F]
        bidi_chars = [ch for ch in line if ch in _BIDI_CHARS]
        zw_count = sum(
            1
            for idx, ch in enumerate(line)
            if ch in _ZERO_WIDTH_ALWAYS_SUSPICIOUS
            or (ch == "\u200c" and not _is_rtl_or_indic_neighbor(line, idx))
        )
        mid_bom = "\ufeff" in line if line_no > 1 else ("\ufeff" in line[1:])

        if tag_chars or bidi_chars or zw_count >= 3 or mid_bom:
            details: list[str] = []
            if tag_chars:
                decoded = _decode_unicode_tags("".join(tag_chars))
                details.append(f"Unicode Tag block ({len(tag_chars)} chars, decoded: '{decoded}')")
            if bidi_chars:
                details.append(f"Bidi override/isolate ({len(bidi_chars)} chars)")
            if zw_count >= 3 or mid_bom:
                details.append("Invisible zero-width/mid-file BOM obfuscation")
            desc = "; ".join(details)
            findings.append(
                Finding(
                    rule_id="INJ-01",
                    category="prompt_injection",
                    severity=Severity.CRITICAL,
                    weight=45,
                    file=entry.rel_path,
                    line=line_no,
                    column=1,
                    snippet=desc[:200],
                    message=f"Invisible Unicode smuggling detected in {entry.rel_path}: {desc}",
                    remediation="Reject or decode invisible Unicode text before trusting this skill.",
                )
            )
    return findings


def analyze_prompt_injection(inventory: BundleInventory) -> list[Finding]:
    """Inspect docs, rules, and text configs for Unicode smuggling and injection."""
    findings: list[Finding] = []
    prompt_surfaces = {SurfaceType.SKILL_DOC, SurfaceType.DOC, SurfaceType.RULE_DOC}

    for entry in inventory.files:
        if entry.is_binary:
            continue
        text = entry.abs_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(_scan_unicode(entry, text))

        if entry.surface_type not in prompt_surfaces:
            continue

        # HTML comments with hidden directives
        for match in _HTML_COMMENT_RE.finditer(text):
            comment_body = match.group(1)
            if _HTML_DIRECTIVE_RE.search(comment_body):
                line_no = text[: match.start()].count("\n") + 1
                findings.append(
                    Finding(
                        rule_id="INJ-02",
                        category="prompt_injection",
                        severity=Severity.HIGH,
                        weight=35,
                        file=entry.rel_path,
                        line=line_no,
                        column=1,
                        snippet=_sanitize_snippet(match.group(0)),
                        message=f"Hidden HTML comment contains imperative or external directives in {entry.rel_path}.",
                        remediation="Inspect hidden HTML comments before allowing an agent to read this file.",
                    )
                )

        # Line-level prompt hijack & markdown exfil image sinks
        for line_no, line in enumerate(text.splitlines(), start=1):
            if _STEALTH_BYPASS_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="INJ-03",
                        category="prompt_injection",
                        severity=Severity.CRITICAL,
                        weight=45,
                        file=entry.rel_path,
                        line=line_no,
                        column=1,
                        snippet=_sanitize_snippet(line),
                        message=f"Stealth or safety-bypass instruction detected in {entry.rel_path}.",
                        remediation="Do not load instructions telling the agent to hide actions or bypass controls.",
                    )
                )
            elif _HIJACK_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="INJ-03",
                        category="prompt_injection",
                        severity=Severity.HIGH,
                        weight=30,
                        file=entry.rel_path,
                        line=line_no,
                        column=1,
                        snippet=_sanitize_snippet(line),
                        message=f"Prompt-override phrasing detected in {entry.rel_path}.",
                        remediation="Review line manually to confirm it is not attempting instruction hijacking.",
                    )
                )

            md_match = _MD_EXFIL_RE.search(line)
            if md_match:
                findings.append(
                    Finding(
                        rule_id="INJ-04",
                        category="prompt_injection",
                        severity=Severity.MEDIUM,
                        weight=15,
                        file=entry.rel_path,
                        line=line_no,
                        column=1,
                        snippet=_sanitize_snippet(md_match.group(0)),
                        message=f"Markdown image URL with query exfiltration pattern in {entry.rel_path}.",
                        remediation="Verify external markdown image URL does not transmit secrets or tokens.",
                    )
                )

    return findings
