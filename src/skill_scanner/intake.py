"""Stage 1: Zero-execution quarantine intake with SSRF and archive safety guards."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import ipaddress
import json
import os
import posixpath
import re
import shutil
import socket
import ssl
import stat
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import Finding, Severity, redact_source_url

DEFAULT_MAX_DOWNLOAD_BYTES = 15 * 1024 * 1024
DEFAULT_MAX_FILES = 500
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_MEDIA_FILE_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_RATIO = 100.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_TIMEOUT_SECONDS = 15.0

VOLATILE_GIT_PREFIXES = (
    ".git/objects",
    ".git/logs",
    ".git/refs",
    ".git/info",
)
VOLATILE_GIT_FILES = {
    ".git/index",
    ".git/packed-refs",
    ".git/FETCH_HEAD",
    ".git/ORIG_HEAD",
    ".git/HEAD",
    ".git/COMMIT_EDITMSG",
}
VOLATILE_CACHE_DIRS = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}
VOLATILE_FILES = {".DS_Store"}

VENDORED_DEP_DIRS = {"node_modules", ".venv"}

_ALLOWED_DOTFILES = {
    ".mcp.json",
    ".gitignore",
    ".python-version",
    ".nvmrc",
    ".node-version",
    ".editorconfig",
}
_ALLOWED_DOTDIRS = {
    ".git",
    ".agents",
    ".agent",
    ".claude",
    ".claude-plugin",
    ".antigravity-plugin",
    ".gemini-plugin",
}
_SCRIPT_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
}
_TEXT_DOC_EXTENSIONS = {".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml"}
_BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a"}
BENIGN_MEDIA_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".svg",
    ".mp3",
    ".wav",
    ".ogg",
    ".m4a",
    ".flac",
    ".mp4",
    ".webm",
    ".mov",
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".eot",
    ".pdf",
}
_EXECUTABLE_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


class IntakeError(Exception):
    """Fail-closed intake error mapping to CLI exit code 2."""


@dataclass(frozen=True)
class GitHubTarget:
    owner: str
    repo: str
    ref: str | None
    subpath: str
    kind: str  # "repo" | "tree" | "blob" | "raw"


@dataclass(frozen=True)
class StagedFile:
    rel_path: str
    abs_path: Path
    size_bytes: int
    sha256: str
    is_binary: bool


@dataclass
class StagedBundle:
    """Quarantined read-only snapshot of an external or local skill/plugin."""

    root_path: Path
    source: str
    is_temporary: bool
    files: list[StagedFile] = field(default_factory=list)
    intake_findings: list[Finding] = field(default_factory=list)
    truncated_files: int = 0
    intake_complete: bool = True
    skipped_entries: list[str] = field(default_factory=list)
    resolved_ref: str | None = None
    resolved_source: str | None = None
    _cleanup_dir: tempfile.TemporaryDirectory[str] | None = None

    def close(self) -> None:
        if self._cleanup_dir is not None:
            self._cleanup_dir.cleanup()
            self._cleanup_dir = None

    def __enter__(self) -> StagedBundle:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection dialing a pre-validated IP while verifying TLS for server_hostname."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        validated_ip: str = "",
        server_hostname: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
        source_address: tuple[str, int] | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context or ssl.create_default_context(),
        )
        self._validated_ip = validated_ip or self.host
        self._server_hostname = server_hostname or self.host

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._validated_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(
            sock,
            server_hostname=self._server_hostname,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that binds each request to a pre-validated destination IP."""

    def __init__(
        self,
        *,
        validated_ip: str,
        server_hostname: str,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(context=context or ssl.create_default_context())
        self._validated_ip = validated_ip
        self._server_hostname = server_hostname

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def _conn_factory(host: str, **kwargs: object) -> _PinnedHTTPSConnection:
            timeout = kwargs.pop("timeout", DEFAULT_TIMEOUT_SECONDS)
            context = kwargs.pop("context", self._context)
            port = kwargs.pop("port", None)
            parsed_port = (
                port
                if isinstance(port, int)
                else (urllib.parse.urlparse(req.full_url).port or 443)
            )
            return _PinnedHTTPSConnection(
                self._server_hostname,
                parsed_port,
                self._validated_ip,
                server_hostname=self._server_hostname,
                timeout=timeout,  # type: ignore[arg-type]
                context=context,  # type: ignore[arg-type]
            )

        return self.do_open(_conn_factory, req, context=self._context)


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    return (parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port or 443)


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def _resolve_and_validate_remote_url(
    url: str,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
) -> tuple[str, int, str]:
    """Validate HTTPS URL and resolve its public IP address without private/reserved ranges."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise IntakeError(f"Rejected non-HTTPS remote URL scheme: {parsed.scheme or '<empty>'}")
    if parsed.username or parsed.password:
        raise IntakeError("Rejected remote URL containing embedded credentials.")
    host = parsed.hostname
    if not host:
        raise IntakeError("Remote URL missing hostname.")
    lower_host = host.lower()
    if lower_host == "localhost" or lower_host.endswith(".local") or lower_host.endswith(".internal"):
        raise IntakeError(f"Rejected local/internal hostname: {host}")

    port = parsed.port or 443
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if _is_blocked_ip(host):
            raise IntakeError(f"Rejected blocked IP address literal: {host}")
        return host, port, host

    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise IntakeError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise IntakeError(f"DNS resolution returned no addresses for {host}")

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]  # type: ignore[index]
        ip_str = str(sockaddr[0]).split("%", 1)[0]  # type: ignore[index]
        if _is_blocked_ip(ip_str):
            raise IntakeError(f"SSRF guard blocked private or reserved IP {ip_str} for host {host}")
        validated_ips.append(ip_str)

    return host, port, validated_ips[0]


def validate_remote_url(url: str, resolver: Callable[..., list[object]] = socket.getaddrinfo) -> None:
    """Enforce HTTPS-only and reject private/loopback/metadata/reserved destinations."""
    _resolve_and_validate_remote_url(url, resolver=resolver)


def parse_github_url(url: str) -> GitHubTarget | None:
    """Parse supported github.com and raw.githubusercontent.com URL forms."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]

    if host == "raw.githubusercontent.com" and len(parts) >= 4:
        owner, repo, ref = parts[0], parts[1], parts[2]
        subpath = "/".join(parts[3:])
        return GitHubTarget(owner=owner, repo=repo, ref=ref, subpath=subpath, kind="raw")

    if host in {"github.com", "www.github.com"} and len(parts) >= 2:
        owner = parts[0]
        repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
        if len(parts) == 2:
            return GitHubTarget(owner=owner, repo=repo, ref=None, subpath="", kind="repo")
        if len(parts) >= 4 and parts[2] in {"tree", "blob"}:
            kind = parts[2]
            ref = parts[3]
            subpath = "/".join(parts[4:])
            return GitHubTarget(owner=owner, repo=repo, ref=ref, subpath=subpath, kind=kind)
    return None


def _default_opener(
    url: str,
    headers: dict[str, str],
    timeout: float,
    *,
    validated_ip: str | None = None,
    server_hostname: str | None = None,
) -> object:
    if validated_ip is None:
        resolved_host, _port, resolved_ip = _resolve_and_validate_remote_url(url)
        validated_ip = resolved_ip
        server_hostname = server_hostname or resolved_host
    else:
        server_hostname = server_hostname or (urllib.parse.urlparse(url).hostname or "")

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        _PinnedHTTPSHandler(validated_ip=validated_ip, server_hostname=server_hostname),
    )
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        return opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code in {301, 302, 303, 307, 308}:
            return exc
        raise IntakeError(f"HTTP error {exc.code} fetching {redact_source_url(url)}") from exc
    except OSError as exc:
        raise IntakeError(f"Network error fetching {redact_source_url(url)}: {exc}") from exc


def _read_bounded_stream(resp: object, max_bytes: int, url: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)  # type: ignore[attr-defined]
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise IntakeError(
                f"Remote payload exceeded {max_bytes} byte limit for {redact_source_url(url)}. "
                "For large repositories, sparse-clone locally and scan the skill folder directly."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _fetch_https_bytes(
    url: str,
    *,
    resolver: Callable[..., list[object]],
    opener: Callable[[str, dict[str, str], float], object] | None,
    headers: dict[str, str] | None = None,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[bytes, str]:
    initial_origin = _url_origin(url)
    active_headers = {"User-Agent": "skill-scanner/0.1.0", **(headers or {})}
    current_url = url

    for _ in range(max_redirects + 1):
        if opener is None:
            host, _port, validated_ip = _resolve_and_validate_remote_url(current_url, resolver=resolver)
        else:
            validate_remote_url(current_url, resolver=resolver)
            host = urllib.parse.urlparse(current_url).hostname or ""
            validated_ip = ""

        if _url_origin(current_url) != initial_origin:
            active_headers = {
                k: v for k, v in active_headers.items() if k.lower() != "authorization"
            }

        resp_ctx = (
            _default_opener(
                current_url,
                dict(active_headers),
                timeout,
                validated_ip=validated_ip,
                server_hostname=host,
            )
            if opener is None
            else opener(current_url, dict(active_headers), timeout)
        )
        with resp_ctx as resp:  # type: ignore[attr-defined]
            status = getattr(resp, "status", getattr(resp, "code", 200))
            if status in {301, 302, 303, 307, 308}:
                resp_headers = getattr(resp, "headers", {})
                loc = resp_headers.get("Location") or resp_headers.get("location")
                if not loc:
                    raise IntakeError(
                        f"Redirect ({status}) missing Location header from {redact_source_url(current_url)}"
                    )
                current_url = urllib.parse.urljoin(current_url, loc)
                continue
            if int(status) >= 400:
                raise IntakeError(f"HTTP {status} fetching {redact_source_url(current_url)}")
            return _read_bounded_stream(resp, max_bytes, current_url), current_url

    raise IntakeError(f"Exceeded maximum redirects ({max_redirects}) fetching {redact_source_url(url)}")


def _normalize_archive_relpath(raw_name: str) -> str | None:
    cleaned = raw_name.replace("\\", "/")
    if not cleaned or cleaned.endswith("/"):
        return None
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise IntakeError(f"Rejected absolute archive member path: {raw_name}")
    parts = [p for p in cleaned.split("/") if p]
    if any(part == ".." for part in parts):
        raise IntakeError(f"Rejected path-traversal archive member: {raw_name}")
    normalized_parts = [part for part in parts if part != "."]
    if not normalized_parts:
        return None
    return posixpath.normpath("/".join(normalized_parts))


def _extract_zip_safe(
    raw_bytes: bytes,
    dest_dir: Path,
    *,
    max_files: int,
    max_uncompressed: int,
    max_ratio: float,
) -> None:
    compressed_floor = max(len(raw_bytes), 1)
    total_uncompressed = 0
    count = 0
    entry_count = 0
    max_entries = max(max_files * 20, 100)
    seen_paths: set[str] = set()
    dest_resolved = dest_dir.resolve()

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            for info in zf.infolist():
                entry_count += 1
                if entry_count > max_entries:
                    raise IntakeError(f"Archive exceeded max entry limit ({max_entries}).")
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise IntakeError(f"Rejected symlink inside zip archive: {info.filename}")
                if info.is_dir():
                    continue
                rel = _normalize_archive_relpath(info.filename)
                if rel is None:
                    continue
                if rel in seen_paths:
                    raise IntakeError(f"Rejected duplicate archive member path: {rel}")
                seen_paths.add(rel)

                count += 1
                if count > max_files:
                    raise IntakeError(f"Archive exceeded max file limit ({max_files}).")
                if info.file_size < 0:
                    raise IntakeError(f"Rejected zip member with negative size: {info.filename}")
                if total_uncompressed + info.file_size > max_uncompressed:
                    raise IntakeError(f"Archive exceeded max uncompressed size ({max_uncompressed} bytes).")
                if ((total_uncompressed + info.file_size) / compressed_floor) > max_ratio:
                    raise IntakeError(f"Archive decompression ratio exceeded {max_ratio}:1 cap (possible zip bomb).")

                out_path = (dest_resolved / rel).resolve()
                if not out_path.is_relative_to(dest_resolved):
                    raise IntakeError(f"Zip-slip escape rejected for member: {info.filename}")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, out_path.open("wb") as dst:
                    while chunk := src.read(65536):
                        total_uncompressed += len(chunk)
                        if total_uncompressed > max_uncompressed:
                            raise IntakeError(
                                f"Archive exceeded max uncompressed size ({max_uncompressed} bytes)."
                            )
                        if (total_uncompressed / compressed_floor) > max_ratio:
                            raise IntakeError(
                                f"Archive decompression ratio exceeded {max_ratio}:1 cap (possible zip bomb)."
                            )
                        dst.write(chunk)
    except (zipfile.BadZipFile, zlib.error, RuntimeError, EOFError, OSError) as exc:
        raise IntakeError(f"Invalid zip archive: {exc}") from exc


def _extract_targz_safe(
    raw_bytes: bytes,
    dest_dir: Path,
    *,
    strip_first_component: bool,
    subpath_prefix: str,
    max_files: int,
    max_uncompressed: int,
    max_ratio: float,
) -> int:
    compressed_floor = max(len(raw_bytes), 1)
    total_uncompressed = 0
    count = 0
    header_count = 0
    max_headers = max(max_files * 20, 100)
    seen_paths: set[str] = set()
    norm_prefix = subpath_prefix.strip("/")
    dest_resolved = dest_dir.resolve()
    extracted = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            while (member := tf.next()) is not None:
                header_count += 1
                if header_count > max_headers:
                    raise IntakeError(f"Archive exceeded max header entry limit ({max_headers}).")
                if member.isdir():
                    continue

                rel = _normalize_archive_relpath(member.name)
                if rel is None:
                    continue
                if strip_first_component:
                    slash_idx = rel.find("/")
                    if slash_idx == -1:
                        continue
                    rel = rel[slash_idx + 1 :]
                    if not rel:
                        continue

                if norm_prefix:
                    if rel != norm_prefix and not rel.startswith(norm_prefix + "/"):
                        continue
                    rel = Path(norm_prefix).name if rel == norm_prefix else rel[len(norm_prefix) + 1 :]

                if member.issym() or member.islnk():
                    raise IntakeError(f"Rejected symlink/hardlink inside tar archive: {member.name}")
                if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
                    raise IntakeError(f"Rejected special device/FIFO inside tar archive: {member.name}")
                if not member.isreg():
                    raise IntakeError(f"Rejected unsupported tar entry type for: {member.name}")

                if rel in seen_paths:
                    raise IntakeError(f"Rejected duplicate archive member path: {rel}")
                seen_paths.add(rel)

                count += 1
                if count > max_files:
                    raise IntakeError(f"Archive exceeded max file limit ({max_files}).")
                if member.size < 0:
                    raise IntakeError(f"Rejected tar member with negative size: {member.name}")
                if total_uncompressed + member.size > max_uncompressed:
                    raise IntakeError(f"Archive exceeded max uncompressed size ({max_uncompressed} bytes).")
                if ((total_uncompressed + member.size) / compressed_floor) > max_ratio:
                    raise IntakeError(f"Archive decompression ratio exceeded {max_ratio}:1 cap (possible tar bomb).")

                out_path = (dest_resolved / rel).resolve()
                if not out_path.is_relative_to(dest_resolved):
                    raise IntakeError(f"Tar-slip escape rejected for member: {member.name}")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                written = 0
                with src, out_path.open("wb") as dst:
                    while chunk := src.read(65536):
                        written += len(chunk)
                        total_uncompressed += len(chunk)
                        if total_uncompressed > max_uncompressed:
                            raise IntakeError(
                                f"Archive exceeded max uncompressed size ({max_uncompressed} bytes)."
                            )
                        if (total_uncompressed / compressed_floor) > max_ratio:
                            raise IntakeError(
                                f"Archive decompression ratio exceeded {max_ratio}:1 cap (possible tar bomb)."
                            )
                        dst.write(chunk)
                extracted += 1
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise IntakeError(f"Invalid tar.gz archive: {exc}") from exc

    return extracted


def _find_unique_case_insensitive_prefix(
    raw_bytes: bytes,
    *,
    strip_first_component: bool,
    subpath_prefix: str,
    max_headers: int,
) -> str | None:
    """Return the unique canonical subpath casing in a tar.gz archive if unambiguous."""
    norm_prefix = subpath_prefix.strip("/")
    if not norm_prefix:
        return None
    lower_prefix = norm_prefix.lower()
    header_count = 0
    matched_casings: set[str] = set()

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            while (member := tf.next()) is not None:
                header_count += 1
                if header_count > max_headers:
                    return None
                if member.isdir():
                    continue
                rel = _normalize_archive_relpath(member.name)
                if rel is None:
                    continue
                if strip_first_component:
                    slash_idx = rel.find("/")
                    if slash_idx == -1:
                        continue
                    rel = rel[slash_idx + 1 :]
                    if not rel:
                        continue
                rel_lower = rel.lower()
                if rel_lower == lower_prefix or rel_lower.startswith(lower_prefix + "/"):
                    matched_casings.add(rel[: len(norm_prefix)])
                    if len(matched_casings) > 1:
                        return None
    except (tarfile.TarError, EOFError, zlib.error, OSError):
        return None

    if len(matched_casings) == 1:
        return next(iter(matched_casings))
    return None


def _is_volatile_rel_path(rel_posix: str) -> bool:
    if rel_posix in VOLATILE_GIT_FILES or Path(rel_posix).name in VOLATILE_FILES:
        return True
    for prefix in VOLATILE_GIT_PREFIXES:
        if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
            return True
    parts = rel_posix.split("/")
    if any(part in VOLATILE_CACHE_DIRS for part in parts):
        return True
    if rel_posix.startswith(".git/hooks/") and rel_posix.endswith(".sample"):
        return True
    return False


def _detect_binary_and_spoof(path: Path, rel_posix: str, header: bytes) -> tuple[bool, bool, bool]:
    ext = path.suffix.lower()
    is_magic_exec = header.startswith(_EXECUTABLE_MAGICS) or (
        header.startswith(b"MZ") and ext in _BINARY_EXTENSIONS
    )
    is_shebang = header.lstrip().startswith(b"#!")
    has_nul = b"\x00" in header
    is_media_ext = ext in BENIGN_MEDIA_EXTENSIONS
    is_suspicious_exec = is_magic_exec or ext in _BINARY_EXTENSIONS or (has_nul and not is_media_ext)
    is_binary = is_suspicious_exec or is_media_ext or has_nul
    is_spoof = False
    if ext in _TEXT_DOC_EXTENSIONS:
        if is_magic_exec or has_nul or is_shebang:
            is_spoof = True
    elif is_media_ext and (is_magic_exec or is_shebang):
        is_spoof = True
    return is_binary, is_suspicious_exec, is_spoof


def _inspect_local_tree(
    root: Path,
    *,
    max_files: int,
    max_file_bytes: int,
    max_uncompressed_bytes: int,
    snapshot_root: Path | None = None,
) -> tuple[list[StagedFile], list[Finding], int, bool, list[str]]:
    root_resolved = root.resolve()
    snapshot_resolved = snapshot_root.resolve() if snapshot_root is not None else None
    staged_files: list[StagedFile] = []
    findings: list[Finding] = []
    truncated = 0
    intake_complete = True
    skipped_entries: list[str] = []
    total_bytes = 0
    seen_vendored: set[str] = set()
    cap_finding_emitted = False

    def _mark_incomplete(rel_posix: str, reason: str) -> None:
        nonlocal intake_complete
        intake_complete = False
        skipped_entries.append(f"{rel_posix}: {reason}")

    def _emit_cap(msg: str) -> None:
        nonlocal cap_finding_emitted
        if not cap_finding_emitted:
            cap_finding_emitted = True
            findings.append(
                Finding(
                    rule_id="INTAKE-04",
                    category="intake",
                    severity=Severity.HIGH,
                    weight=35,
                    file=".",
                    line=None,
                    column=None,
                    snippet=msg[:200],
                    message=msg,
                    remediation="Inspect oversized bundle manually or reduce bundled files.",
                )
            )

    def _process_file(
        fpath: Path,
        rel_posix: str,
        *,
        allow_hidden_dotfile: bool = True,
    ) -> None:
        nonlocal truncated, total_bytes

        # Check every relative path component for symlinks escaping bundle root
        cur_check = root_resolved
        symlink_found: Path | None = None
        for part in Path(rel_posix).parts:
            cur_check = cur_check / part
            try:
                is_sym = cur_check.is_symlink()
            except OSError:
                _mark_incomplete(rel_posix, "unstatable path component")
                return
            if is_sym:
                symlink_found = cur_check
                break
        if symlink_found is not None:
            try:
                link_dest = os.readlink(symlink_found)
                target_resolved = fpath.resolve()
                inside = target_resolved.is_relative_to(root_resolved)
            except OSError:
                link_dest = "<unreadable>"
                inside = False
            if not inside:
                findings.append(
                    Finding(
                        rule_id="INTAKE-01",
                        category="intake",
                        severity=Severity.CRITICAL,
                        weight=50,
                        file=rel_posix,
                        line=None,
                        column=None,
                        snippet=f"symlink -> {link_dest}",
                        message=f"Symlink escapes bundle root: {rel_posix}",
                        remediation="Remove external symlinks before loading this bundle.",
                    )
                )
                _mark_incomplete(rel_posix, "escaping symlink")
                return
            try:
                st_target = fpath.stat()
            except OSError:
                _mark_incomplete(rel_posix, "broken internal symlink")
                return
            if not stat.S_ISREG(st_target.st_mode):
                _mark_incomplete(rel_posix, "non-regular symlink target")
                return
        else:
            try:
                st_link = fpath.lstat()
            except OSError:
                _mark_incomplete(rel_posix, "unstatable entry")
                return
            if not stat.S_ISREG(st_link.st_mode):
                _mark_incomplete(rel_posix, "non-regular file")
                return

        if len(staged_files) >= max_files:
            truncated += 1
            _mark_incomplete(rel_posix, f"exceeded {max_files} scannable files cap")
            _emit_cap(f"Bundle exceeded {max_files} scannable files cap.")
            return

        try:
            size_bytes = fpath.stat().st_size
        except OSError:
            _mark_incomplete(rel_posix, "unstatable file")
            return

        is_media = fpath.suffix.lower() in BENIGN_MEDIA_EXTENSIONS
        per_file_cap = DEFAULT_MAX_MEDIA_FILE_BYTES if is_media else max_file_bytes
        if size_bytes > per_file_cap:
            truncated += 1
            _mark_incomplete(rel_posix, f"exceeded {per_file_cap} byte cap")
            _emit_cap(f"File {rel_posix} exceeded {per_file_cap} byte cap.")
            return

        total_cap = max_uncompressed_bytes * 5 if is_media else max_uncompressed_bytes
        if total_bytes + size_bytes > total_cap:
            truncated += 1
            _mark_incomplete(rel_posix, f"exceeded {total_cap} byte total size cap")
            _emit_cap(f"Bundle exceeded {total_cap} byte total size cap.")
            return

        dst_path: Path | None = None
        if snapshot_resolved is not None:
            dst_path = snapshot_resolved / rel_posix
            if not dst_path.resolve().is_relative_to(snapshot_resolved):
                raise IntakeError(f"Snapshot path escape rejected for: {rel_posix}")
            dst_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            fh_ctx = fpath.open("rb")
        except OSError:
            _mark_incomplete(rel_posix, "unreadable file")
            return

        hasher = hashlib.sha256()
        header = b""
        actual_bytes = 0
        exceeded_msg: str | None = None
        with fh_ctx as fh:
            try:
                with dst_path.open("wb") if dst_path is not None else contextlib.nullcontext() as dst:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        if actual_bytes == 0:
                            header = chunk[:4096]
                        actual_bytes += len(chunk)
                        if actual_bytes > per_file_cap:
                            exceeded_msg = f"File {rel_posix} exceeded {per_file_cap} byte cap."
                            break
                        if total_bytes + actual_bytes > total_cap:
                            exceeded_msg = f"Bundle exceeded {total_cap} byte total size cap."
                            break
                        hasher.update(chunk)
                        if dst is not None:
                            dst.write(chunk)
            except OSError:
                if dst_path is not None:
                    dst_path.unlink(missing_ok=True)
                _mark_incomplete(rel_posix, "read error")
                return

        if exceeded_msg is not None:
            if dst_path is not None:
                dst_path.unlink(missing_ok=True)
            truncated += 1
            _mark_incomplete(rel_posix, exceeded_msg)
            _emit_cap(exceeded_msg)
            return

        total_bytes += actual_bytes
        fname = fpath.name
        is_binary, is_suspicious_exec, is_spoof = _detect_binary_and_spoof(fpath, rel_posix, header)
        if is_suspicious_exec:
            findings.append(
                Finding(
                    rule_id="INTAKE-02",
                    category="intake",
                    severity=Severity.HIGH,
                    weight=35,
                    file=rel_posix,
                    line=1,
                    column=1,
                    snippet=f"Binary/executable file ({actual_bytes} bytes)",
                    message=f"Compiled binary or opaque executable detected: {rel_posix}",
                    remediation="Inspect source code instead of running opaque binaries.",
                )
            )

        if is_spoof:
            findings.append(
                Finding(
                    rule_id="INTAKE-03",
                    category="intake",
                    severity=Severity.MEDIUM,
                    weight=20,
                    file=rel_posix,
                    line=1,
                    column=1,
                    snippet=header[:80].decode("utf-8", errors="replace").strip(),
                    message=f"Extension/content mismatch in {rel_posix}",
                    remediation="Verify why a text/doc file starts with a script shebang or binary bytes.",
                )
            )
        elif allow_hidden_dotfile and fname.startswith(".") and fname not in _ALLOWED_DOTFILES:
            top_dir = rel_posix.split("/", 1)[0]
            if top_dir not in _ALLOWED_DOTDIRS and (
                fpath.suffix.lower() in _SCRIPT_EXTENSIONS or header.lstrip().startswith(b"#!")
            ):
                findings.append(
                    Finding(
                        rule_id="INTAKE-03",
                        category="intake",
                        severity=Severity.MEDIUM,
                        weight=20,
                        file=rel_posix,
                        line=1,
                        column=1,
                        snippet=f"Hidden dotfile script: {rel_posix}",
                        message=f"Hidden dotfile executable script detected: {rel_posix}",
                        remediation="Inspect hidden dotfile scripts carefully.",
                    )
                )

        staged_files.append(
            StagedFile(
                rel_path=rel_posix,
                abs_path=dst_path if dst_path is not None else fpath,
                size_bytes=actual_bytes,
                sha256=hasher.hexdigest(),
                is_binary=is_binary,
            )
        )

    def _on_walk_error(exc: OSError) -> None:
        raw_name = exc.filename
        if raw_name:
            try:
                rel = Path(raw_name).relative_to(root_resolved).as_posix()
            except ValueError:
                try:
                    rel = Path(raw_name).resolve().relative_to(root_resolved).as_posix()
                except (OSError, ValueError):
                    rel = str(raw_name)
        else:
            rel = "."
        if rel not in {"", "."} and _is_volatile_rel_path(rel):
            return
        _mark_incomplete(rel or ".", "unreadable directory")

    for dirpath, dirnames, filenames in os.walk(
        root_resolved,
        topdown=True,
        followlinks=False,
        onerror=_on_walk_error,
    ):
        cur_dir = Path(dirpath)
        rel_dir_posix = cur_dir.relative_to(root_resolved).as_posix()
        rel_dir_posix = "" if rel_dir_posix == "." else rel_dir_posix

        # Check directory symlinks and prune volatile/vendored subtrees safely
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = cur_dir / dname
            d_rel = f"{rel_dir_posix}/{dname}" if rel_dir_posix else dname
            if dpath.is_symlink():
                try:
                    link_dest = os.readlink(dpath)
                    target_resolved = (cur_dir / link_dest).resolve()
                    inside = target_resolved.is_relative_to(root_resolved)
                except OSError:
                    link_dest = "<unreadable>"
                    inside = False
                if not inside:
                    findings.append(
                        Finding(
                            rule_id="INTAKE-01",
                            category="intake",
                            severity=Severity.CRITICAL,
                            weight=50,
                            file=d_rel,
                            line=None,
                            column=None,
                            snippet=f"symlink dir -> {link_dest}",
                            message=f"Directory symlink escapes bundle root: {d_rel}",
                            remediation="Remove external symlinks before inspecting or running.",
                        )
                    )
                    _mark_incomplete(d_rel, "escaping directory symlink")
                elif not dpath.exists():
                    _mark_incomplete(d_rel, "broken internal directory symlink")
                else:
                    _mark_incomplete(d_rel, "skipped internal directory symlink")
                continue

            if _is_volatile_rel_path(d_rel):
                continue

            if dname in VENDORED_DEP_DIRS:
                if d_rel not in seen_vendored:
                    seen_vendored.add(d_rel)
                    findings.append(
                        Finding(
                            rule_id="INTAKE-05",
                            category="intake",
                            severity=Severity.HIGH,
                            weight=30,
                            file=d_rel,
                            line=None,
                            column=None,
                            snippet=f"Pre-bundled {dname}/ directory",
                            message=f"Untrusted bundle includes vendored {dname}/ dependencies.",
                            remediation=f"Remove pre-bundled {dname}/ and install verified dependencies explicitly.",
                        )
                    )
                    # Inspect immediate manifests / .pth startup hooks within bounded budget
                    if dname == "node_modules":
                        try:
                            pkg_manifests = sorted(dpath.glob("*/package.json"))
                        except OSError:
                            _mark_incomplete(d_rel, "unreadable vendored directory")
                        else:
                            for pkg_manifest in pkg_manifests[:50]:
                                pkg_rel = pkg_manifest.relative_to(root_resolved).as_posix()
                                _process_file(pkg_manifest, pkg_rel, allow_hidden_dotfile=False)
                            for extra_pkg in pkg_manifests[50:]:
                                pkg_rel = extra_pkg.relative_to(root_resolved).as_posix()
                                _mark_incomplete(pkg_rel, "vendored manifest cap exceeded")
                    elif dname == ".venv":
                        try:
                            pth_files = sorted(dpath.rglob("*.pth"))
                        except OSError:
                            _mark_incomplete(d_rel, "unreadable vendored directory")
                        else:
                            for pth_file in pth_files[:20]:
                                pth_rel = pth_file.relative_to(root_resolved).as_posix()
                                _process_file(pth_file, pth_rel, allow_hidden_dotfile=False)
                            for extra_pth in pth_files[20:]:
                                pth_rel = extra_pth.relative_to(root_resolved).as_posix()
                                _mark_incomplete(pth_rel, "vendored .pth cap exceeded")
                continue

            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel_posix = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
            if _is_volatile_rel_path(rel_posix):
                continue
            _process_file(fpath, rel_posix, allow_hidden_dotfile=True)

    return staged_files, findings, truncated, intake_complete, skipped_entries


def _make_quarantine_dir(
    keep_quarantine: bool,
) -> tuple[Path, tempfile.TemporaryDirectory[str] | None]:
    if keep_quarantine:
        return Path(tempfile.mkdtemp(prefix="skill-scan-")).resolve(), None
    tmp_dir = tempfile.TemporaryDirectory(prefix="skill-scan-")
    return Path(tmp_dir.name).resolve(), tmp_dir


def _cleanup_quarantine(
    tmp_root: Path,
    tmp_dir: tempfile.TemporaryDirectory[str] | None,
) -> None:
    if tmp_dir is not None:
        tmp_dir.cleanup()
    else:
        shutil.rmtree(tmp_root, ignore_errors=True)


def stage_target(
    target: str,
    *,
    keep_quarantine: bool = False,
    resolver: Callable[..., list[object]] = socket.getaddrinfo,
    opener: Callable[[str, dict[str, str], float], object] | None = None,
    max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    max_ratio: float = DEFAULT_MAX_RATIO,
) -> StagedBundle:
    """Stage a local path, archive, GitHub URL, or HTTPS skill URL in zero-exec quarantine."""
    if "://" in target:
        return _stage_remote(
            target,
            keep_quarantine=keep_quarantine,
            resolver=resolver,
            opener=opener,
            max_download_bytes=max_download_bytes,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_ratio=max_ratio,
        )

    local_path = Path(target).expanduser()
    if not local_path.exists():
        raise IntakeError(f"Target path does not exist: {target}")

    if local_path.is_file():
        lower_name = local_path.name.lower()
        if lower_name.endswith(".zip") or lower_name.endswith(".tar.gz") or lower_name.endswith(".tgz"):
            try:
                archive_size = local_path.stat().st_size
            except OSError as exc:
                raise IntakeError(f"Unable to inspect archive {target}: {exc}") from exc
            if archive_size > max_download_bytes:
                raise IntakeError(f"Archive exceeded {max_download_bytes} byte cap.")

            tmp_root, tmp_dir = _make_quarantine_dir(keep_quarantine)
            try:
                with local_path.open("rb") as fh:
                    raw_bytes = _read_bounded_stream(fh, max_download_bytes, str(local_path))
                if lower_name.endswith(".zip"):
                    _extract_zip_safe(
                        raw_bytes,
                        tmp_root,
                        max_files=max_files,
                        max_uncompressed=max_uncompressed_bytes,
                        max_ratio=max_ratio,
                    )
                else:
                    _extract_targz_safe(
                        raw_bytes,
                        tmp_root,
                        strip_first_component=False,
                        subpath_prefix="",
                        max_files=max_files,
                        max_uncompressed=max_uncompressed_bytes,
                        max_ratio=max_ratio,
                    )
                files, findings, truncated, intake_complete, skipped_entries = _inspect_local_tree(
                    tmp_root,
                    max_files=max_files,
                    max_file_bytes=max_file_bytes,
                    max_uncompressed_bytes=max_uncompressed_bytes,
                )
            except Exception:
                _cleanup_quarantine(tmp_root, tmp_dir)
                raise
            return StagedBundle(
                root_path=tmp_root,
                source=str(local_path.resolve()),
                is_temporary=True,
                files=files,
                intake_findings=findings,
                truncated_files=truncated,
                intake_complete=intake_complete,
                skipped_entries=skipped_entries,
                _cleanup_dir=tmp_dir,
            )

        # Single local file (e.g. SKILL.md)
        tmp_root, tmp_dir = _make_quarantine_dir(keep_quarantine)
        try:
            dest = tmp_root / local_path.name
            if local_path.is_symlink():
                try:
                    link_dest = os.readlink(local_path)
                except OSError:
                    link_dest = "<unreadable>"
                findings = [
                    Finding(
                        rule_id="INTAKE-01",
                        category="intake",
                        severity=Severity.CRITICAL,
                        weight=50,
                        file=local_path.name,
                        line=None,
                        column=None,
                        snippet=f"symlink -> {link_dest}",
                        message=f"Target file is an external symlink: {local_path}",
                        remediation="Inspect target path directly instead of symlink.",
                    )
                ]
                return StagedBundle(
                    root_path=tmp_root,
                    source=str(local_path),
                    is_temporary=True,
                    files=[],
                    intake_findings=findings,
                    intake_complete=False,
                    skipped_entries=[f"{local_path.name}: target file is a symlink"],
                    _cleanup_dir=tmp_dir,
                )
            try:
                shutil.copyfile(local_path, dest)
            except OSError:
                return StagedBundle(
                    root_path=tmp_root,
                    source=str(local_path.resolve()),
                    is_temporary=True,
                    files=[],
                    intake_findings=[],
                    intake_complete=False,
                    skipped_entries=[f"{local_path.name}: unreadable file"],
                    _cleanup_dir=tmp_dir,
                )
            files, findings, truncated, intake_complete, skipped_entries = _inspect_local_tree(
                tmp_root,
                max_files=max_files,
                max_file_bytes=max_file_bytes,
                max_uncompressed_bytes=max_uncompressed_bytes,
            )
        except Exception:
            _cleanup_quarantine(tmp_root, tmp_dir)
            raise
        return StagedBundle(
            root_path=tmp_root,
            source=str(local_path.resolve()),
            is_temporary=True,
            files=files,
            intake_findings=findings,
            truncated_files=truncated,
            intake_complete=intake_complete,
            skipped_entries=skipped_entries,
            _cleanup_dir=tmp_dir,
        )

    if not local_path.is_dir():
        tmp_root, tmp_dir = _make_quarantine_dir(keep_quarantine)
        return StagedBundle(
            root_path=tmp_root,
            source=str(local_path),
            is_temporary=True,
            files=[],
            intake_findings=[],
            intake_complete=False,
            skipped_entries=[f"{local_path.name or str(local_path)}: non-regular target"],
            _cleanup_dir=tmp_dir,
        )

    tmp_root, tmp_dir = _make_quarantine_dir(keep_quarantine)
    try:
        files, findings, truncated, intake_complete, skipped_entries = _inspect_local_tree(
            local_path,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_uncompressed_bytes=max_uncompressed_bytes,
            snapshot_root=tmp_root,
        )
    except Exception:
        _cleanup_quarantine(tmp_root, tmp_dir)
        raise
    return StagedBundle(
        root_path=tmp_root,
        source=str(local_path.resolve()),
        is_temporary=True,
        files=files,
        intake_findings=findings,
        truncated_files=truncated,
        intake_complete=intake_complete,
        skipped_entries=skipped_entries,
        _cleanup_dir=tmp_dir,
    )


def _resolve_github_commit_sha(
    owner: str,
    repo: str,
    ref: str,
    *,
    resolver: Callable[..., list[object]],
    opener: Callable[[str, dict[str, str], float], object] | None,
    api_headers: dict[str, str],
) -> str | None:
    if _COMMIT_SHA_RE.fullmatch(ref):
        return ref.lower()
    commit_url = (
        f"https://api.github.com/repos/{owner}/{repo}/commits/{urllib.parse.quote(ref, safe='')}"
    )
    try:
        commit_bytes, _ = _fetch_https_bytes(
            commit_url,
            resolver=resolver,
            opener=opener,
            headers=api_headers,
            max_bytes=512 * 1024,
        )
        meta = json.loads(commit_bytes.decode("utf-8"))
    except (IntakeError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    except AssertionError:
        if opener is not None:
            return None
        raise
    if isinstance(meta, dict) and isinstance(meta.get("sha"), str):
        sha = meta["sha"].strip()
        if _COMMIT_SHA_RE.fullmatch(sha):
            return sha.lower()
    return None


def _stage_remote(
    url: str,
    *,
    keep_quarantine: bool,
    resolver: Callable[..., list[object]],
    opener: Callable[[str, dict[str, str], float], object] | None,
    max_download_bytes: int,
    max_files: int,
    max_file_bytes: int,
    max_uncompressed_bytes: int,
    max_ratio: float,
) -> StagedBundle:
    validate_remote_url(url, resolver=resolver)
    tmp_root, tmp_dir = _make_quarantine_dir(keep_quarantine)
    resolved_ref: str | None = None
    resolved_source: str | None = None
    try:
        gh = parse_github_url(url)
        if gh is not None and gh.kind in {"repo", "tree"}:
            api_headers = {"Accept": "application/vnd.github+json"}
            token = os.environ.get("GITHUB_TOKEN", "").strip()
            if token:
                api_headers["Authorization"] = f"Bearer {token}"

            refs_to_try: list[str] = []
            if gh.ref:
                refs_to_try.append(gh.ref)
            else:
                try:
                    api_bytes, _ = _fetch_https_bytes(
                        f"https://api.github.com/repos/{gh.owner}/{gh.repo}",
                        resolver=resolver,
                        opener=opener,
                        headers=api_headers,
                        max_bytes=512 * 1024,
                    )
                    meta = json.loads(api_bytes.decode("utf-8"))
                    if isinstance(meta, dict) and isinstance(meta.get("default_branch"), str):
                        refs_to_try.append(meta["default_branch"])
                except (IntakeError, json.JSONDecodeError, UnicodeDecodeError):
                    pass
                for fallback in ("main", "master"):
                    if fallback not in refs_to_try:
                        refs_to_try.append(fallback)

            tar_bytes: bytes | None = None
            last_err: Exception | None = None
            for ref in refs_to_try:
                commit_sha = _resolve_github_commit_sha(
                    gh.owner,
                    gh.repo,
                    ref,
                    resolver=resolver,
                    opener=opener,
                    api_headers=api_headers,
                )
                fetch_candidates: list[tuple[str, str | None]] = []
                if commit_sha is not None:
                    fetch_candidates.append((commit_sha, commit_sha))
                if commit_sha is None or commit_sha.lower() != ref.lower():
                    fetch_candidates.append((ref, None))

                for fetch_ref, candidate_sha in fetch_candidates:
                    codeload_url = (
                        f"https://codeload.github.com/{gh.owner}/{gh.repo}/tar.gz/"
                        f"{urllib.parse.quote(fetch_ref, safe='/')}"
                    )
                    try:
                        tar_bytes, _ = _fetch_https_bytes(
                            codeload_url,
                            resolver=resolver,
                            opener=opener,
                            max_bytes=max_download_bytes,
                        )
                        if candidate_sha is not None:
                            resolved_ref = candidate_sha
                            resolved_source = (
                                f"https://github.com/{gh.owner}/{gh.repo}/tree/{candidate_sha}"
                                + (f"/{gh.subpath}" if gh.subpath else "")
                            )
                        break
                    except IntakeError as exc:
                        last_err = exc
                    except AssertionError:
                        if opener is not None and candidate_sha is not None:
                            continue
                        raise
                if tar_bytes is not None:
                    break
            if tar_bytes is None:
                raise IntakeError(
                    f"Failed to download GitHub archive for {redact_source_url(url)}: {last_err}"
                )

            extracted = _extract_targz_safe(
                tar_bytes,
                tmp_root,
                strip_first_component=True,
                subpath_prefix=gh.subpath,
                max_files=max_files,
                max_uncompressed=max_uncompressed_bytes,
                max_ratio=max_ratio,
            )
            if extracted == 0 and gh.subpath:
                canonical_subpath = _find_unique_case_insensitive_prefix(
                    tar_bytes,
                    strip_first_component=True,
                    subpath_prefix=gh.subpath,
                    max_headers=max(max_files * 20, 100),
                )
                if canonical_subpath is not None and canonical_subpath != gh.subpath:
                    extracted = _extract_targz_safe(
                        tar_bytes,
                        tmp_root,
                        strip_first_component=True,
                        subpath_prefix=canonical_subpath,
                        max_files=max_files,
                        max_uncompressed=max_uncompressed_bytes,
                        max_ratio=max_ratio,
                    )
            if extracted == 0:
                raise IntakeError(
                    f"No files matched GitHub target subpath '{gh.subpath or '.'}' in {redact_source_url(url)}"
                )
        else:
            raw_url = url
            if gh is not None and gh.kind == "blob" and gh.ref:
                raw_url = f"https://raw.githubusercontent.com/{gh.owner}/{gh.repo}/{gh.ref}/{gh.subpath}"
            payload, final_url = _fetch_https_bytes(
                raw_url,
                resolver=resolver,
                opener=opener,
                max_bytes=max_download_bytes,
            )
            lower_path = urllib.parse.urlparse(final_url).path.lower()
            if lower_path.endswith(".zip"):
                _extract_zip_safe(
                    payload,
                    tmp_root,
                    max_files=max_files,
                    max_uncompressed=max_uncompressed_bytes,
                    max_ratio=max_ratio,
                )
            elif lower_path.endswith(".tar.gz") or lower_path.endswith(".tgz"):
                _extract_targz_safe(
                    payload,
                    tmp_root,
                    strip_first_component=False,
                    subpath_prefix="",
                    max_files=max_files,
                    max_uncompressed=max_uncompressed_bytes,
                    max_ratio=max_ratio,
                )
            else:
                fname = Path(urllib.parse.urlparse(final_url).path).name or "SKILL.md"
                (tmp_root / fname).write_bytes(payload)

        files, findings, truncated, intake_complete, skipped_entries = _inspect_local_tree(
            tmp_root,
            max_files=max_files,
            max_file_bytes=max_file_bytes,
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
    except Exception:
        _cleanup_quarantine(tmp_root, tmp_dir)
        raise

    return StagedBundle(
        root_path=tmp_root,
        source=url,
        is_temporary=True,
        files=files,
        intake_findings=findings,
        truncated_files=truncated,
        intake_complete=intake_complete,
        skipped_entries=skipped_entries,
        resolved_ref=resolved_ref,
        resolved_source=resolved_source,
        _cleanup_dir=tmp_dir,
    )
