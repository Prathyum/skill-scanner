"""End-to-end 5-stage Skill Scanner orchestration pipeline."""

from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .analyzers import run_all_analyzers
from .capabilities import (
    build_review_brief,
    diff_capabilities,
    extract_declared_capabilities,
)
from .intake import stage_target
from .inventory import build_inventory
from .models import ScanReport, Verdict, redact_source_url
from .receipts import write_receipt
from .sandbox import DynamicSandboxRunner, NullSandboxRunner
from .semantic import NullSemanticReviewer, SemanticReviewer
from .verdict import compute_score, determine_verdict, merge_monotonic_findings


def scan_target_detailed(
    target: str,
    *,
    write_receipt_file: bool = True,
    strict: bool = False,
    keep_quarantine: bool = False,
    cache_dir: Path | None = None,
    semantic_reviewer: SemanticReviewer | None = None,
    sandbox_runner: DynamicSandboxRunner | None = None,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
) -> tuple[ScanReport, list[dict[str, object]], list[dict[str, str]]]:
    """Execute the full 5-stage scan pipeline and return report, files, and skill candidates."""
    from .sanitizer import discover_skill_candidates

    reviewer = semantic_reviewer or NullSemanticReviewer()
    runner = sandbox_runner or NullSandboxRunner()

    with stage_target(
        target,
        keep_quarantine=keep_quarantine,
        resolver=resolver,
        opener=opener,
    ) as staged:
        inventory = build_inventory(staged)
        static_findings, observed = run_all_analyzers(inventory)
        declared = extract_declared_capabilities(inventory)
        cap_diff, cap_findings = diff_capabilities(declared, observed, inventory)
        combined_static = static_findings + cap_findings

        review_brief = build_review_brief(inventory, combined_static, cap_diff)
        sem_result = reviewer.review(inventory, combined_static, review_brief)
        sbx_result = runner.run(staged, inventory)
        all_findings = merge_monotonic_findings(combined_static, sem_result, sbx_result)

        score = compute_score(all_findings)
        verdict, exit_code = determine_verdict(all_findings, score, strict=strict)
        scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        redacted_source = redact_source_url(staged.source)
        raw_resolved_source = getattr(staged, "resolved_source", None)
        resolved_source = (
            redact_source_url(raw_resolved_source)
            if isinstance(raw_resolved_source, str)
            else raw_resolved_source
        )
        resolved_ref = getattr(staged, "resolved_ref", None)

        report = ScanReport(
            source=redacted_source,
            bundle_sha256=inventory.bundle_sha256,
            scanned_at=scanned_at,
            scanner_version=__version__,
            verdict=verdict,
            exit_code=exit_code,
            score=score,
            findings=all_findings,
            declared_capabilities=declared,
            observed_capabilities=observed,
            capability_diff=cap_diff,
            review_brief=review_brief,
            file_count=len(inventory.files),
            truncated_files=inventory.truncated_files,
            intake_complete=inventory.intake_complete,
            skipped_entries=list(inventory.skipped_entries),
            resolved_source=resolved_source,
            resolved_ref=resolved_ref,
        )

        if (
            write_receipt_file
            and inventory.intake_complete
            and inventory.truncated_files == 0
            and not report.error_message
            and report.verdict != Verdict.ERROR
        ):
            rec_path = write_receipt(report, cache_dir=cache_dir, strict=strict)
            report.receipt_path = str(rec_path)

        file_manifest = [entry.to_dict() for entry in inventory.files]
        detected_skills = discover_skill_candidates(staged.root_path, inventory=inventory)
        return report, file_manifest, detected_skills


def scan_target(
    target: str,
    *,
    write_receipt_file: bool = True,
    strict: bool = False,
    keep_quarantine: bool = False,
    cache_dir: Path | None = None,
    semantic_reviewer: SemanticReviewer | None = None,
    sandbox_runner: DynamicSandboxRunner | None = None,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
) -> ScanReport:
    """Execute the full 5-stage quarantined scan pipeline on a target."""
    report, _, _ = scan_target_detailed(
        target,
        write_receipt_file=write_receipt_file,
        strict=strict,
        keep_quarantine=keep_quarantine,
        cache_dir=cache_dir,
        semantic_reviewer=semantic_reviewer,
        sandbox_runner=sandbox_runner,
        resolver=resolver,
        opener=opener,
    )
    return report
