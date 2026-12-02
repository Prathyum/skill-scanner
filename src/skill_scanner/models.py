"""Core data models, enumerations, and JSON serialization helpers for Skill Scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class Severity(StrEnum):
    """Finding severity ordered from informational to critical."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Verdict(StrEnum):
    """Monotonic gate verdict mapped cleanly to deterministic CLI exit codes."""

    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"
    ERROR = "ERROR"

    @property
    def exit_code(self) -> int:
        return _VERDICT_EXIT_CODES[self]


_VERDICT_EXIT_CODES: dict[Verdict, int] = {
    Verdict.PASS: 0,
    Verdict.WARN: 10,
    Verdict.BLOCK: 20,
    Verdict.ERROR: 2,
}


class SurfaceType(StrEnum):
    """Classification of files discovered inside a skill or plugin bundle."""

    SKILL_DOC = "skill_doc"
    DOC = "doc"
    SCRIPT = "script"
    HOOK_CONFIG = "hook_config"
    MCP_CONFIG = "mcp_config"
    PLUGIN_MANIFEST = "plugin_manifest"
    RULE_DOC = "rule_doc"
    PACKAGE_MANIFEST = "package_manifest"
    BINARY = "binary"
    OTHER = "other"


@dataclass(frozen=True)
class Finding:
    """Single deterministic or additive security finding emitted during scanning."""

    rule_id: str
    category: str
    severity: Severity
    weight: int
    file: str
    line: int | None
    column: int | None
    snippet: str
    message: str
    remediation: str
    source_layer: str = "static"

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": str(self.severity),
            "weight": self.weight,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "message": self.message,
            "remediation": self.remediation,
            "source_layer": self.source_layer,
        }


@dataclass(frozen=True)
class FileEntry:
    """Metadata for a single non-volatile file inside a staged bundle."""

    rel_path: str
    abs_path: Path
    surface_type: SurfaceType
    size_bytes: int
    sha256: str
    is_binary: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "rel_path": self.rel_path,
            "surface_type": str(self.surface_type),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "is_binary": self.is_binary,
        }


@dataclass
class BundleInventory:
    """Complete file surface and frontmatter inventory for a staged bundle."""

    root_path: Path
    source: str
    bundle_sha256: str
    files: list[FileEntry] = field(default_factory=list)
    frontmatter: dict[str, object] = field(default_factory=dict)
    frontmatter_warnings: list[str] = field(default_factory=list)
    skill_body: str = ""
    intake_findings: list[Finding] = field(default_factory=list)
    truncated_files: int = 0


@dataclass
class ObservedCapabilities:
    """Capabilities actually observed across scripts, docs, and configs."""

    network_hosts: set[str] = field(default_factory=set)
    network_urls: list[str] = field(default_factory=list)
    env_vars: set[str] = field(default_factory=set)
    wildcard_env: bool = False
    shell_commands: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    hook_files: list[str] = field(default_factory=list)
    mcp_files: list[str] = field(default_factory=list)
    rule_files: list[str] = field(default_factory=list)
    has_executable_scripts: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "network_hosts": sorted(self.network_hosts),
            "network_urls": list(self.network_urls),
            "env_vars": sorted(self.env_vars),
            "wildcard_env": self.wildcard_env,
            "shell_commands": list(self.shell_commands),
            "sensitive_paths": list(self.sensitive_paths),
            "hook_files": list(self.hook_files),
            "mcp_files": list(self.mcp_files),
            "rule_files": list(self.rule_files),
            "has_executable_scripts": self.has_executable_scripts,
        }


@dataclass
class DeclaredCapabilities:
    """Capabilities declared or implied in SKILL.md frontmatter and description."""

    name: str | None = None
    description: str = ""
    claims_offline: bool = False
    claims_readonly: bool = False
    declared_hosts: set[str] = field(default_factory=set)
    declared_env_vars: set[str] = field(default_factory=set)
    allowed_tools: list[str] = field(default_factory=list)
    mentions_hooks: bool = False
    mentions_mcp: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "claims_offline": self.claims_offline,
            "claims_readonly": self.claims_readonly,
            "declared_hosts": sorted(self.declared_hosts),
            "declared_env_vars": sorted(self.declared_env_vars),
            "allowed_tools": list(self.allowed_tools),
            "mentions_hooks": self.mentions_hooks,
            "mentions_mcp": self.mentions_mcp,
        }


@dataclass(frozen=True)
class CapabilityDiffItem:
    """Single row comparing declared vs. observed bundle capability."""

    dimension: str
    declared: str
    observed: str
    status: str  # "match" | "confirm" | "mismatch"

    def to_dict(self) -> dict[str, str]:
        return {
            "dimension": self.dimension,
            "declared": self.declared,
            "observed": self.observed,
            "status": self.status,
        }


@dataclass
class ReviewBrief:
    """Sanitized summary fenced for harness or v2 semantic inspection."""

    skill_name: str | None
    declared_summary: str
    capability_diff: list[CapabilityDiffItem]
    sanitized_excerpts: list[dict[str, str]]
    audit_questions: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "skill_name": self.skill_name,
            "declared_summary": self.declared_summary,
            "capability_diff": [item.to_dict() for item in self.capability_diff],
            "sanitized_excerpts": list(self.sanitized_excerpts),
            "audit_questions": list(self.audit_questions),
        }


@dataclass
class ScanReport:
    """Complete output of running the 5-stage skill scanner pipeline."""

    source: str
    bundle_sha256: str
    scanned_at: str
    scanner_version: str
    verdict: Verdict
    exit_code: int
    score: int
    findings: list[Finding]
    declared_capabilities: DeclaredCapabilities
    observed_capabilities: ObservedCapabilities
    capability_diff: list[CapabilityDiffItem]
    review_brief: ReviewBrief
    file_count: int
    truncated_files: int = 0
    receipt_path: str | None = None
    error_message: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "bundle_sha256": self.bundle_sha256,
            "scanned_at": self.scanned_at,
            "scanner_version": self.scanner_version,
            "verdict": str(self.verdict),
            "exit_code": self.exit_code,
            "score": self.score,
            "file_count": self.file_count,
            "truncated_files": self.truncated_files,
            "receipt_path": self.receipt_path,
            "error_message": self.error_message,
            "findings": [f.to_dict() for f in self.findings],
            "declared_capabilities": self.declared_capabilities.to_dict(),
            "observed_capabilities": self.observed_capabilities.to_dict(),
            "capability_diff": [d.to_dict() for d in self.capability_diff],
            "review_brief": self.review_brief.to_dict(),
        }


@dataclass
class Receipt:
    """Content-hashed scan receipt used for anti-TOCTOU gate verification."""

    schema_version: int
    bundle_sha256: str
    scanned_at: str
    expires_at: str
    scanner_version: str
    source: str
    verdict: str
    score: int
    user_approved: bool = False
    approved_at: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "bundle_sha256": self.bundle_sha256,
            "scanned_at": self.scanned_at,
            "expires_at": self.expires_at,
            "scanner_version": self.scanner_version,
            "source": self.source,
            "verdict": self.verdict,
            "score": self.score,
            "user_approved": self.user_approved,
            "approved_at": self.approved_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Receipt:
        return cls(
            schema_version=int(data["schema_version"]),  # type: ignore[arg-type]
            bundle_sha256=str(data["bundle_sha256"]),
            scanned_at=str(data["scanned_at"]),
            expires_at=str(data["expires_at"]),
            scanner_version=str(data["scanner_version"]),
            source=str(data["source"]),
            verdict=str(data["verdict"]),
            score=int(data["score"]),  # type: ignore[arg-type]
            user_approved=bool(data.get("user_approved", False)),
            approved_at=str(data["approved_at"]) if data.get("approved_at") else None,
        )
