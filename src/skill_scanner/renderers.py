"""Terminal, JSON, Markdown, and SARIF v2.1.0 report renderers."""

from __future__ import annotations

import json
import os
import re

from .models import ScanReport, Severity, redact_source_url


def _md_code_span(text: str) -> str:
    """Wrap text in a Markdown inline code span with a fence longer than any internal backtick run."""
    cleaned = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    max_run = max((len(match.group(0)) for match in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (max_run + 1)
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _md_table_cell(text: str) -> str:
    """Escape table pipe delimiters, HTML angle brackets, and line breaks for Markdown table cells."""
    cleaned = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace("|", "\\|")
    return cleaned.replace("<", "&lt;").replace(">", "&gt;")


def _md_escape_prose(text: str) -> str:
    """Neutralize raw HTML tags, active Markdown link/image syntax, and line breaks in prose."""
    cleaned = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    return cleaned.replace("[", "\\[").replace("]", "\\]")


def _sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def render_text(report: ScanReport, *, color: bool = False) -> str:
    """Render concise human-readable terminal report (honoring NO_COLOR)."""
    use_color = color and not os.environ.get("NO_COLOR")
    verdict_str = str(report.verdict)
    if use_color:
        ansi = {"PASS": "\x1b[32m", "WARN": "\x1b[33m", "BLOCK": "\x1b[31m", "ERROR": "\x1b[31m"}.get(verdict_str, "")
        verdict_disp = f"{ansi}{verdict_str}\x1b[0m"
    else:
        verdict_disp = verdict_str

    lines = [
        f"Skill Scanner {report.scanner_version}",
        f"Source:        {redact_source_url(report.source)}",
        f"Verdict:       {verdict_disp} (score {report.score}/100, exit {report.exit_code})",
        f"Bundle SHA256: {report.bundle_sha256[:16]}... ({report.file_count} files)",
    ]
    if report.truncated_files:
        lines.append(f"Truncated:     {report.truncated_files} files skipped past resource cap")
    if report.receipt_path:
        lines.append(f"Receipt:       {report.receipt_path}")

    if report.capability_diff:
        lines.append("")
        lines.append("Capability Diff:")
        for row in report.capability_diff:
            lines.append(f"  - [{row.status.upper()}] {row.dimension}: claimed={row.declared} | observed={row.observed}")

    lines.append("")
    if not report.findings:
        lines.append("Findings: None")
    else:
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(f"  - [{f.severity}] {f.rule_id} @ {loc}: {f.message}")
            if f.snippet:
                lines.append(f"      snippet: {f.snippet}")

    return "\n".join(lines) + "\n"


def render_json(report: ScanReport) -> str:
    """Render full structured JSON report including sanitized review_brief."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_markdown(report: ScanReport) -> str:
    """Render portable Markdown security summary."""
    lines = [
        (
            f"# Skill Scan Report: {_md_code_span(str(report.verdict))} "
            f"(Score {report.score}/100, Exit {_md_code_span(str(report.exit_code))})"
        ),
        "",
        f"- **Source:** {_md_code_span(redact_source_url(report.source))}",
        f"- **Bundle SHA-256:** {_md_code_span(report.bundle_sha256)}",
        f"- **Files Scanned:** {_md_code_span(str(report.file_count))}"
        + (f" ({_md_code_span(str(report.truncated_files))} truncated)" if report.truncated_files else ""),
        f"- **Declared Purpose:** {_md_escape_prose(report.review_brief.declared_summary)}",
        "",
        "## Capability Diff",
        "",
        "| Dimension | Declared | Observed | Status |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for row in report.capability_diff:
        lines.append(
            f"| {_md_table_cell(row.dimension)} "
            f"| {_md_table_cell(row.declared)} "
            f"| {_md_table_cell(row.observed)} "
            f"| {_md_code_span(_md_table_cell(row.status))} |"
        )

    lines.extend(["", "## Findings", ""])
    if not report.findings:
        lines.append("No security findings reported.")
    else:
        for f in report.findings:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(
                f"- **[{_md_escape_prose(str(f.severity))}] {_md_code_span(f.rule_id)}** "
                f"({_md_code_span(loc)}): {_md_escape_prose(f.message)}"
            )
            if f.snippet:
                lines.append(f"  - Snippet: {_md_code_span(f.snippet)}")

    lines.extend(["", "## Harness Review Questions", ""])
    for q in report.review_brief.audit_questions:
        lines.append(f"- {_md_escape_prose(q)}")

    return "\n".join(lines) + "\n"


def render_sarif(report: ScanReport) -> str:
    """Render SARIF v2.1.0 output suitable for GitHub Code Scanning and CI."""
    seen_rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in report.findings:
        if f.rule_id not in seen_rules:
            seen_rules[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.remediation},
                "properties": {"category": f.category},
            }
        uri = "." if f.file == "." else f.file
        region: dict[str, int] = {"startLine": f.line or 1}
        if f.column:
            region["startColumn"] = f.column
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-scanner",
                        "version": report.scanner_version,
                        "rules": list(seen_rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"
