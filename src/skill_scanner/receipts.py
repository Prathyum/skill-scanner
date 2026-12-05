"""Content-hashed SHA-256 scan receipts and Option A human approval boundary."""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from . import __version__
from .intake import IntakeError, stage_target
from .inventory import build_inventory
from .models import DEFAULT_APPROVAL_TTL_DAYS, POLICY_VERSION, Receipt, ScanReport, redact_source_url

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[tuple[str, str], threading.RLock] = {}
_LOCK_DEPTHS: dict[tuple[str, str], int] = {}


class ApprovalDeniedError(Exception):
    """Raised when receipt approval is missing, blocked, or lacks TTY confirmation."""


def default_cache_dir() -> Path:
    override = os.environ.get("SKILL_SCAN_CACHE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".cache" / "skill-scan" / "receipts"


def _parse_iso_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _receipt_path(bundle_sha256: str, cache_dir: Path | None) -> Path:
    base = cache_dir if cache_dir is not None else default_cache_dir()
    return base / f"{bundle_sha256}.json"


def _get_process_lock(key: tuple[str, str]) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[key] = lock
        return lock


@contextmanager
def _receipt_lock(bundle_sha256: str, cache_dir: Path | None) -> Iterator[None]:
    """Serialize in-process and cross-process receipt state transitions per digest."""
    base = cache_dir if cache_dir is not None else default_cache_dir()
    base.mkdir(parents=True, exist_ok=True)
    key = (str(base.resolve()), bundle_sha256)
    proc_lock = _get_process_lock(key)
    with proc_lock:
        depth = _LOCK_DEPTHS.get(key, 0)
        _LOCK_DEPTHS[key] = depth + 1
        lock_fd: int | None = None
        try:
            if depth == 0 and fcntl is not None:
                lock_path = base / f".{bundle_sha256}.lock"
                lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield
        finally:
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(lock_fd)
            remaining = _LOCK_DEPTHS.get(key, 1) - 1
            if remaining <= 0:
                _LOCK_DEPTHS.pop(key, None)
            else:
                _LOCK_DEPTHS[key] = remaining


def _persist_receipt(receipt: Receipt, cache_dir: Path | None) -> Path:
    path = _receipt_path(receipt.bundle_sha256, cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".receipt-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(receipt.to_dict(), fh, indent=2)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def _effective_approval_expiry(receipt: Receipt) -> datetime | None:
    """Return the independent expiry timestamp for a human approval, if active."""
    if not receipt.user_approved:
        return None
    if receipt.approval_expires_at:
        try:
            return _parse_iso_utc(receipt.approval_expires_at)
        except ValueError:
            return None
    candidates: list[datetime] = []
    try:
        candidates.append(_parse_iso_utc(receipt.expires_at))
    except ValueError:
        pass
    if receipt.approved_at:
        try:
            candidates.append(_parse_iso_utc(receipt.approved_at) + timedelta(days=DEFAULT_APPROVAL_TTL_DAYS))
        except ValueError:
            pass
    return min(candidates) if candidates else None


def write_receipt(
    report: ScanReport,
    *,
    cache_dir: Path | None = None,
    ttl_days: int = 7,
    approval_ttl_days: int = DEFAULT_APPROVAL_TTL_DAYS,
    user_approved: bool = False,
    strict: bool = False,
) -> Path:
    """Persist a signed content-hashed receipt for a completed scan report."""
    now = _parse_iso_utc(report.scanned_at)
    with _receipt_lock(report.bundle_sha256, cache_dir):
        existing = load_receipt(report.bundle_sha256, cache_dir=cache_dir)
        existing_unexpired = False
        if (
            existing is not None
            and existing.complete
            and existing.policy_version == POLICY_VERSION
            and existing.scanner_version == report.scanner_version
        ):
            try:
                existing_exp = _parse_iso_utc(existing.expires_at)
            except ValueError:
                existing_exp = None
            existing_unexpired = existing_exp is not None and now <= existing_exp

        if existing_unexpired and existing is not None and existing.strict and not strict:
            # Preserve authority of an unexpired strict decision across ordinary rescans.
            return _receipt_path(report.bundle_sha256, cache_dir)

        effective_user_approved = user_approved
        effective_approved_at = _format_iso_utc(now) if user_approved else None
        effective_approval_expires_at = (
            _format_iso_utc(now + timedelta(days=approval_ttl_days)) if user_approved else None
        )
        if (
            not effective_user_approved
            and existing_unexpired
            and existing is not None
            and existing.user_approved
            and existing.verdict == str(report.verdict)
            and (not strict or existing.strict)
        ):
            existing_approval_exp = _effective_approval_expiry(existing)
            if existing_approval_exp is not None and now <= existing_approval_exp:
                # Preserve existing human approval without extending its independent expiry across rescans.
                effective_user_approved = True
                effective_approved_at = existing.approved_at
                effective_approval_expires_at = _format_iso_utc(existing_approval_exp)

        expires = now + timedelta(days=ttl_days)
        receipt = Receipt(
            schema_version=1,
            bundle_sha256=report.bundle_sha256,
            scanned_at=_format_iso_utc(now),
            expires_at=_format_iso_utc(expires),
            scanner_version=report.scanner_version,
            policy_version=POLICY_VERSION,
            complete=(report.intake_complete and report.truncated_files == 0 and not report.error_message),
            strict=strict,
            source=redact_source_url(report.source),
            verdict=str(report.verdict),
            score=report.score,
            user_approved=effective_user_approved,
            approved_at=effective_approved_at,
            approval_expires_at=effective_approval_expires_at,
        )
        return _persist_receipt(receipt, cache_dir)


def load_receipt(bundle_sha256: str, *, cache_dir: Path | None = None) -> Receipt | None:
    """Load an existing receipt by bundle SHA-256 if present and valid JSON."""
    if not _SHA256_RE.match(bundle_sha256):
        return None
    path = _receipt_path(bundle_sha256, cache_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        return Receipt.from_dict(data)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _inspect_path_bundle(path: Path) -> tuple[str, int, bool]:
    """Recompute bundle SHA-256, truncation count, and completeness without executing code."""
    with stage_target(str(path)) as staged:
        inv = build_inventory(staged)
        truncated = max(staged.truncated_files, inv.truncated_files)
        intake_complete = staged.intake_complete and inv.intake_complete and truncated == 0
        return inv.bundle_sha256, truncated, intake_complete


def compute_path_bundle_sha256(path: Path) -> str:
    """Recompute bundle SHA-256 on a local skill/plugin path without executing code."""
    bundle_sha256, _, _ = _inspect_path_bundle(path)
    return bundle_sha256


def is_receipt_expired(receipt: Receipt, *, now: datetime | None = None) -> bool:
    """Return True if the receipt's 7-day TTL has elapsed."""
    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        expires_at = _parse_iso_utc(receipt.expires_at)
    except ValueError:
        return False
    return current_time > expires_at


def verify_bundle_receipt(
    path: Path,
    *,
    cache_dir: Path | None = None,
    now: datetime | None = None,
) -> tuple[str, int, Receipt | None]:
    """Verify current directory hash against unexpired, complete, policy-bound scan receipt."""
    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    bundle_sha256, truncated_files, intake_complete = _inspect_path_bundle(path)
    if not intake_complete or truncated_files > 0:
        return "unverified", 10, None

    receipt = load_receipt(bundle_sha256, cache_dir=cache_dir)
    if receipt is None:
        return "unverified", 10, None

    if (
        not receipt.complete
        or receipt.policy_version != POLICY_VERSION
        or receipt.scanner_version != __version__
    ):
        return "unverified", 10, None

    try:
        expires_at = _parse_iso_utc(receipt.expires_at)
    except ValueError:
        return "unverified", 10, None

    if current_time > expires_at:
        return "unverified", 10, receipt

    if receipt.verdict == "BLOCK":
        approval_exp = _effective_approval_expiry(receipt)
        if receipt.user_approved and approval_exp is not None and current_time <= approval_exp:
            return "verified", 0, receipt
        return "blocked", 20, receipt

    if receipt.verdict == "PASS":
        return "verified", 0, receipt

    if receipt.verdict == "WARN":
        approval_exp = _effective_approval_expiry(receipt)
        if receipt.user_approved and approval_exp is not None and current_time <= approval_exp:
            return "verified", 0, receipt
        return "unverified", 10, receipt

    return "unverified", 10, receipt


def _save_approved_receipt(
    receipt: Receipt,
    cache_dir: Path | None,
    *,
    current_time: datetime,
    approval_ttl_days: int = DEFAULT_APPROVAL_TTL_DAYS,
) -> Receipt:
    updated = Receipt(
        schema_version=receipt.schema_version,
        bundle_sha256=receipt.bundle_sha256,
        scanned_at=receipt.scanned_at,
        expires_at=receipt.expires_at,
        scanner_version=receipt.scanner_version,
        policy_version=receipt.policy_version,
        complete=receipt.complete,
        strict=receipt.strict,
        source=receipt.source,
        verdict=receipt.verdict,
        score=receipt.score,
        user_approved=True,
        approved_at=_format_iso_utc(current_time),
        approval_expires_at=_format_iso_utc(current_time + timedelta(days=approval_ttl_days)),
    )
    _persist_receipt(updated, cache_dir)
    return updated


def _load_valid_approvable_receipt(
    bundle_sha256: str,
    *,
    cache_dir: Path | None,
    current_time: datetime,
) -> Receipt:
    receipt = load_receipt(bundle_sha256, cache_dir=cache_dir)
    if receipt is None:
        raise ApprovalDeniedError(f"No receipt found for {bundle_sha256}. Run 'skill-scan scan' first.")

    if not receipt.complete:
        raise ApprovalDeniedError("Cannot approve an incomplete receipt; re-scan target first.")
    if receipt.policy_version != POLICY_VERSION or receipt.scanner_version != __version__:
        raise ApprovalDeniedError(
            "Cannot approve receipt with mismatched policy or scanner version; re-scan target first."
        )

    try:
        expires_at = _parse_iso_utc(receipt.expires_at)
    except ValueError as exc:
        raise ApprovalDeniedError("Cannot approve receipt with invalid expiry; rescan target first.") from exc
    if current_time > expires_at:
        raise ApprovalDeniedError(
            "Cannot approve expired receipt; run 'skill-scan scan' to rescan the target first."
        )
    return receipt


def approve_receipt(
    target: str,
    *,
    force_unsafe: bool = False,
    cache_dir: Path | None = None,
    now: datetime | None = None,
    approval_ttl_days: int = DEFAULT_APPROVAL_TTL_DAYS,
    is_tty: Callable[[], bool] | None = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> tuple[Receipt, int]:
    """Approve a WARN receipt (non-TTY allowed) or BLOCK receipt (interactive TTY required)."""
    cleaned = target.strip()
    if _SHA256_RE.match(cleaned.lower()):
        bundle_sha256 = cleaned.lower()
    else:
        path = Path(cleaned).expanduser()
        if not path.exists():
            raise ApprovalDeniedError(f"Target path does not exist: {target}")
        try:
            bundle_sha256, truncated_files, intake_complete = _inspect_path_bundle(path)
        except IntakeError as exc:
            raise ApprovalDeniedError(f"Cannot hash target {target}: {exc}") from exc
        if truncated_files > 0:
            raise ApprovalDeniedError(
                f"Cannot approve incomplete target {target} ({truncated_files} files skipped past resource cap)."
            )
        if not intake_complete:
            raise ApprovalDeniedError(
                f"Cannot approve incomplete target {target} (one or more entries could not be inspected)."
            )

    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    with _receipt_lock(bundle_sha256, cache_dir):
        receipt = _load_valid_approvable_receipt(
            bundle_sha256,
            cache_dir=cache_dir,
            current_time=current_time,
        )

        if receipt.verdict == "PASS":
            return receipt, 0

        if receipt.verdict == "WARN":
            existing_approval_exp = _effective_approval_expiry(receipt)
            if receipt.user_approved and existing_approval_exp is not None and current_time <= existing_approval_exp:
                return receipt, 0
            return _save_approved_receipt(
                receipt,
                cache_dir,
                current_time=current_time,
                approval_ttl_days=approval_ttl_days,
            ), 0

        if receipt.verdict != "BLOCK":
            raise ApprovalDeniedError(f"Cannot approve receipt with verdict '{receipt.verdict}'.")

        if not force_unsafe:
            raise ApprovalDeniedError(
                "Refusing to approve a BLOCK receipt without --force-unsafe."
            )
        tty_fn = is_tty if is_tty is not None else sys.stdin.isatty
        if not tty_fn():
            raise ApprovalDeniedError(
                "Refusing --force-unsafe outside an interactive human terminal (stdin is not a TTY)."
            )
        score_for_prompt = receipt.score

    ask_fn = prompt_fn if prompt_fn is not None else input
    reply = ask_fn(
        f"Bundle {bundle_sha256[:12]} is marked BLOCK (score {score_for_prompt}/100). "
        "Type OVERRIDE BLOCK to approve unsafe execution: "
    ).strip()
    if reply != "OVERRIDE BLOCK":
        raise ApprovalDeniedError("Confirmation did not match 'OVERRIDE BLOCK'; approval denied.")

    with _receipt_lock(bundle_sha256, cache_dir):
        latest = _load_valid_approvable_receipt(
            bundle_sha256,
            cache_dir=cache_dir,
            current_time=current_time,
        )
        if latest.verdict == "PASS":
            return latest, 0
        if latest.verdict not in {"WARN", "BLOCK"}:
            raise ApprovalDeniedError(f"Cannot approve receipt with verdict '{latest.verdict}'.")
        return _save_approved_receipt(
            latest,
            cache_dir,
            current_time=current_time,
            approval_ttl_days=approval_ttl_days,
        ), 0
