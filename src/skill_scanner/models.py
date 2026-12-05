"""Core data models, enumerations, and JSON serialization helpers for Skill Scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
import re
import urllib.parse

POLICY_VERSION = "v1.1"
DEFAULT_APPROVAL_TTL_DAYS = 7
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def redact_source_url(source: str) -> str:
    """Strip userinfo, query parameters, and fragments from http(s) URLs; keep local paths intact."""
    parsed = urllib.parse.urlsplit(source)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return source
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def _validate_iso_utc(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Receipt field '{field_name}' must be a non-empty ISO UTC timestamp.")
    raw = value.strip()
    if "T" not in raw and "t" not in raw and " " not in raw:
        raise ValueError(f"Receipt field '{field_name}' must include time component: {value!r}")
    normalized = f"{raw[:-1]}+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Receipt field '{field_name}' is not a valid ISO timestamp: {value!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ValueError(f"Receipt field '{field_name}' must be a UTC timestamp: {value!r}")
    return raw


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
    intake_complete: bool = True
    skipped_entries: list[str] = field(default_factory=list)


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
    intake_complete: bool = True
    skipped_entries: list[str] = field(default_factory=list)
    receipt_path: str | None = None
    error_message: str | None = None
    resolved_source: str | None = None
    resolved_ref: str | None = None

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
            "intake_complete": self.intake_complete,
            "skipped_entries": list(self.skipped_entries),
            "receipt_path": self.receipt_path,
            "error_message": self.error_message,
            "resolved_source": self.resolved_source,
            "resolved_ref": self.resolved_ref,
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
    approval_expires_at: str | None = None
    policy_version: str = POLICY_VERSION
    complete: bool = True
    strict: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "bundle_sha256": self.bundle_sha256,
            "scanned_at": self.scanned_at,
            "expires_at": self.expires_at,
            "scanner_version": self.scanner_version,
            "policy_version": self.policy_version,
            "complete": self.complete,
            "strict": self.strict,
            "source": self.source,
            "verdict": self.verdict,
            "score": self.score,
            "user_approved": self.user_approved,
            "approved_at": self.approved_at,
            "approval_expires_at": self.approval_expires_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Receipt:
        if not isinstance(data, dict):
            raise ValueError("Receipt payload must be a JSON object.")

        schema_version = data.get("schema_version")
        if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != 1:
            raise ValueError(f"Unsupported or invalid schema_version: {schema_version!r}")

        bundle_sha256 = data.get("bundle_sha256")
        if not isinstance(bundle_sha256, str) or not _SHA256_HEX_RE.match(bundle_sha256):
            raise ValueError(f"Invalid bundle_sha256: {bundle_sha256!r}")

        scanner_version = data.get("scanner_version")
        if not isinstance(scanner_version, str) or not scanner_version.strip():
            raise ValueError("Receipt field 'scanner_version' must be a non-empty string.")

        policy_version = data.get("policy_version")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("Receipt field 'policy_version' must be a non-empty string.")

        complete = data.get("complete")
        if not isinstance(complete, bool):
            raise ValueError("Receipt field 'complete' must be a boolean.")

        strict_val = data.get("strict", False)
        if not isinstance(strict_val, bool):
            raise ValueError("Receipt field 'strict' must be a boolean.")

        user_approved = data.get("user_approved")
        if not isinstance(user_approved, bool):
            raise ValueError("Receipt field 'user_approved' must be a boolean.")

        source = data.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Receipt field 'source' must be a non-empty string.")

        verdict = data.get("verdict")
        if not isinstance(verdict, str) or verdict not in {"PASS", "WARN", "BLOCK"}:
            raise ValueError(f"Invalid receipt verdict: {verdict!r}")

        score = data.get("score")
        if isinstance(score, bool) or not isinstance(score, int) or not (0 <= score <= 100):
            raise ValueError(f"Invalid receipt score: {score!r}")

        scanned_at = _validate_iso_utc(data.get("scanned_at"), "scanned_at")
        expires_at = _validate_iso_utc(data.get("expires_at"), "expires_at")

        raw_approved_at = data.get("approved_at")
        approved_at = _validate_iso_utc(raw_approved_at, "approved_at") if raw_approved_at is not None else None

        raw_approval_exp = data.get("approval_expires_at")
        approval_expires_at = (
            _validate_iso_utc(raw_approval_exp, "approval_expires_at") if raw_approval_exp is not None else None
        )

        return cls(
            schema_version=schema_version,
            bundle_sha256=bundle_sha256,
            scanned_at=scanned_at,
            expires_at=expires_at,
            scanner_version=scanner_version.strip(),
            source=source,
            verdict=verdict,
            score=score,
            user_approved=user_approved,
            approved_at=approved_at,
            approval_expires_at=approval_expires_at,
            policy_version=policy_version.strip(),
            complete=complete,
            strict=strict_val,
        )
