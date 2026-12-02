"""Stage 5: Deduplicated scoring, monotonic verdict calculation, and layer merging."""

from __future__ import annotations

from dataclasses import replace

from .models import Finding, Severity, Verdict
from .sandbox import SandboxRunResult
from .semantic import SemanticReviewResult


def compute_score(findings: list[Finding]) -> int:
    """Compute deduplicated 0-100 risk score capped per (rule_id, file)."""
    grouped: dict[tuple[str, str], list[int]] = {}
    for finding in findings:
        key = (finding.rule_id, finding.file)
        grouped.setdefault(key, []).append(max(0, finding.weight))

    total = 0.0
    for weights in grouped.values():
        sorted_w = sorted(weights, reverse=True)
        base = sorted_w[0]
        subtotal = float(base)
        for extra in sorted_w[1:]:
            subtotal += extra * 0.25
        total += min(subtotal, 2.0 * base)

    return min(100, round(total))


def determine_verdict(
    findings: list[Finding],
    score: int,
    *,
    strict: bool = False,
) -> tuple[Verdict, int]:
    """Map findings and score to monotonic Verdict and deterministic exit code."""
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    has_high_or_med = any(f.severity in {Severity.HIGH, Severity.MEDIUM} for f in findings)

    if has_critical or score >= 70:
        return Verdict.BLOCK, Verdict.BLOCK.exit_code

    is_warn = has_high_or_med or score >= 20
    if is_warn:
        if strict:
            return Verdict.BLOCK, Verdict.BLOCK.exit_code
        return Verdict.WARN, Verdict.WARN.exit_code

    return Verdict.PASS, Verdict.PASS.exit_code


def merge_monotonic_findings(
    static_findings: list[Finding],
    semantic_result: SemanticReviewResult | None = None,
    sandbox_result: SandboxRunResult | None = None,
) -> list[Finding]:
    """Strictly append additive semantic/sandbox findings without removing static findings."""
    merged = list(static_findings)
    if semantic_result is not None:
        for finding in semantic_result.findings:
            merged.append(replace(finding, source_layer="semantic"))
    if sandbox_result is not None:
        for finding in sandbox_result.findings:
            merged.append(replace(finding, source_layer="sandbox"))
    return merged
