"""Coordinator executing all deterministic static analyzers on a BundleInventory."""

from __future__ import annotations

from ..models import BundleInventory, Finding, ObservedCapabilities
from .code_ast import analyze_code_and_shell
from .exfiltration import analyze_exfiltration
from .harness_config import analyze_harness_configs
from .prompt_injection import analyze_prompt_injection


def run_all_analyzers(inventory: BundleInventory) -> tuple[list[Finding], ObservedCapabilities]:
    """Run intake, prompt-injection, AST/shell, exfiltration, and harness config analyzers."""
    obs = ObservedCapabilities()
    findings: list[Finding] = list(inventory.intake_findings)

    findings.extend(analyze_prompt_injection(inventory))
    for entry in inventory.files:
        if entry.is_binary:
            continue
        text = entry.abs_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(analyze_code_and_shell(entry, text, obs))
        findings.extend(analyze_exfiltration(entry, text, obs))

    findings.extend(analyze_harness_configs(inventory, obs))
    return findings, obs
