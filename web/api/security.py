"""Web API input validation, path hygiene, security headers, and rate limiting."""

from __future__ import annotations

import math
import os
import posixpath
import socket
import threading
import urllib.parse
from collections import OrderedDict, deque
from typing import Callable

from fastapi import Request

from skill_scanner.intake import IntakeError, validate_remote_url

VERCEL_MAX_UPLOAD_BYTES = 4 * 1024 * 1024  # Safely below Vercel's 4.5 MB request cap
LOCAL_MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # Matches CLI intake cap
UPLOAD_MULTIPART_OVERHEAD_BYTES = 256 * 1024
MAX_UPLOAD_FILES = 500
MAX_URL_LENGTH = 2048
MAX_CONCURRENT_SCANS = 8
SCAN_TIMEOUT_SECONDS = 20.0
DEFAULT_RATE_LIMIT_RPM = 30

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class WebValidationError(Exception):
    """Client supplied an invalid URL, filename, or request parameter (HTTP 400)."""


class PayloadTooLargeError(Exception):
    """Uploaded payload exceeded the configured byte ceiling (HTTP 413)."""


class RateLimitError(Exception):
    """Per-IP sliding window quota exceeded (HTTP 429)."""

    def __init__(self, message: str, *, retry_after: int = 1) -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


class ConcurrencyLimitError(Exception):
    """Active scan worker pool is saturated (HTTP 503)."""

    def __init__(self, message: str, *, retry_after: int = 2) -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


def is_vercel_env() -> bool:
    """Return True when executing inside Vercel serverless runtime."""
    return bool(os.environ.get("VERCEL"))


def get_max_upload_bytes() -> int:
    """Return active upload limit (4 MB on Vercel, 15 MB locally, or env override)."""
    override = os.environ.get("SKILL_SCANNER_MAX_UPLOAD_BYTES", "").strip()
    if override:
        try:
            return max(65_536, int(override))
        except ValueError:
            pass
    return VERCEL_MAX_UPLOAD_BYTES if is_vercel_env() else LOCAL_MAX_UPLOAD_BYTES


def get_rate_limit_rpm() -> int:
    """Return configured requests-per-minute limit (0 disables rate limiting)."""
    raw = os.environ.get("SKILL_SCANNER_RATE_LIMIT_RPM", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return DEFAULT_RATE_LIMIT_RPM


def get_max_concurrent_scans() -> int:
    """Return configured concurrent scan/sanitize worker ceiling."""
    raw = os.environ.get("SKILL_SCANNER_MAX_CONCURRENT_SCANS", "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    return MAX_CONCURRENT_SCANS


def get_scan_timeout_seconds(default: float | None = None) -> float:
    """Return configured scan/sanitize execution timeout in seconds."""
    raw = os.environ.get("SKILL_SCANNER_TIMEOUT_SECONDS", "").strip()
    if raw:
        try:
            return max(0.01, float(raw))
        except ValueError:
            pass
    return SCAN_TIMEOUT_SECONDS if default is None else float(default)


def validate_web_url(
    raw_url: str,
    *,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
) -> str:
    """Validate and canonicalize an external HTTPS skill URL (blocks local paths and SSRF)."""
    url = (raw_url or "").strip()
    if not url:
        raise WebValidationError("URL cannot be empty.")
    if len(url) > MAX_URL_LENGTH:
        raise WebValidationError(f"URL exceeds {MAX_URL_LENGTH} character maximum.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise WebValidationError("URL contains forbidden control characters.")

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or "://" not in url:
        raise WebValidationError("Only https:// URLs are accepted by the web scanner.")
    if parsed.username or parsed.password:
        raise WebValidationError("URLs containing embedded credentials are rejected.")
    if not parsed.hostname:
        raise WebValidationError("URL is missing a hostname.")

    canonical = urllib.parse.urlunparse(parsed._replace(scheme="https"))
    try:
        validate_remote_url(canonical, resolver=resolver)
    except IntakeError as exc:
        raise WebValidationError(str(exc)) from exc
    return canonical


def normalize_upload_relpath(raw_path: str) -> str:
    """Validate a browser-supplied relative path and reject traversal or absolute paths."""
    if not isinstance(raw_path, str):
        raise WebValidationError("Invalid upload filename.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise WebValidationError("Uploaded path contains invalid control characters.")

    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        raise WebValidationError("Uploaded filename cannot be empty.")
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise WebValidationError(f"Rejected absolute upload path: {raw_path}")

    parts = [part for part in cleaned.split("/") if part]
    if any(part == ".." for part in parts):
        raise WebValidationError(f"Rejected path traversal in upload: {raw_path}")

    safe_parts = [part for part in parts if part != "."]
    if not safe_parts:
        raise WebValidationError(f"Invalid empty upload path: {raw_path}")

    normalized = posixpath.normpath("/".join(safe_parts))
    if normalized in {"", "."} or normalized.startswith("../") or normalized == "..":
        raise WebValidationError(f"Invalid upload path: {raw_path}")
    if len(normalized) > 512:
        raise WebValidationError("Uploaded relative path exceeds 512 characters.")
    return normalized


def extract_client_ip(request: Request) -> str:
    """Extract client IP, trusting proxy headers only on Vercel."""
    if is_vercel_env():
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window per-IP rate limiter."""

    def __init__(self, *, window_seconds: float = 60.0, max_keys: int = 4096) -> None:
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def reset(self) -> None:
        """Clear all tracked client buckets (used by tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, client_ip: str, max_requests: int | None = None, *, now: float | None = None) -> tuple[bool, int]:
        """Record a hit for client_ip if within budget; return (allowed, retry_after_seconds)."""
        limit = get_rate_limit_rpm() if max_requests is None else max_requests
        if limit <= 0:
            return True, 0

        import time

        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(client_ip)
            if bucket is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[client_ip] = bucket
            else:
                self._buckets.move_to_end(client_ip)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(self.window_seconds - (current - bucket[0])))
                return False, retry_after

            bucket.append(current)
            return True, 0


class ScanConcurrencyLimiter:
    """Thread-safe bounded concurrency gate for active scan/sanitize workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active

    def reset(self) -> None:
        """Reset active worker counter (used by tests)."""
        with self._lock:
            self._active = 0

    def check_capacity(self) -> None:
        """Fail fast with ConcurrencyLimitError if the worker pool is saturated."""
        with self._lock:
            limit = get_max_concurrent_scans()
            if self._active >= limit:
                raise ConcurrencyLimitError(
                    "Scanner is busy handling maximum concurrent requests. Retry shortly.",
                    retry_after=2,
                )

    def try_acquire(self) -> None:
        """Non-blocking slot acquisition; raises ConcurrencyLimitError when full."""
        with self._lock:
            limit = get_max_concurrent_scans()
            if self._active >= limit:
                raise ConcurrencyLimitError(
                    "Scanner is busy handling maximum concurrent requests. Retry shortly.",
                    retry_after=2,
                )
            self._active += 1

    def release(self) -> None:
        """Release an acquired worker slot."""
        with self._lock:
            if self._active > 0:
                self._active -= 1
