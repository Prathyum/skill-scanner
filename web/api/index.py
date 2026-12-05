"""FastAPI entrypoint and static SPA mount for Skill Scanner (local and Vercel)."""

from __future__ import annotations

import asyncio
import inspect
import re
import socket
import tempfile
import threading
import time
from pathlib import Path

from fastapi import APIRouter, FastAPI, File, Form, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException

from skill_scanner import __version__
from skill_scanner.intake import IntakeError
from skill_scanner.models import redact_source_url
from skill_scanner.sanitizer import MultipleSkillsFoundError, SanitizeError, UnsafeSkillError

from .demos import stage_demo_fixture
from .scanner_service import (
    ContentChangedError,
    PreviewMismatchError,
    check_deadline,
    render_export_payload,
    run_scan_sync,
    run_sanitize_sync,
    safe_download_stem,
    stage_uploads,
)
from .security import (
    MAX_UPLOAD_FILES,
    SCAN_TIMEOUT_SECONDS,
    SECURITY_HEADERS,
    UPLOAD_MULTIPART_OVERHEAD_BYTES,
    ConcurrencyLimitError,
    PayloadTooLargeError,
    RateLimitError,
    ScanConcurrencyLimiter,
    SlidingWindowRateLimiter,
    WebValidationError,
    extract_client_ip,
    get_max_upload_bytes,
    get_scan_timeout_seconds,
    is_vercel_env,
    validate_web_url,
)

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"
_UPLOAD_PATHS = frozenset(
    {
        "/api/scan/upload",
        "/api/sanitize/upload",
        "/skill-scanner/api/scan/upload",
        "/skill-scanner/api/sanitize/upload",
    }
)

app = FastAPI(
    title="Skill Scanner Web API",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

api_router = APIRouter()
rate_limiter = SlidingWindowRateLimiter()
scan_limiter = ScanConcurrencyLimiter()
app.state.url_resolver = socket.getaddrinfo
app.state.url_opener = None


class ScanUrlRequest(BaseModel):
    url: str
    strict: bool = False
    include_exports: bool = False


class SanitizeUrlRequest(BaseModel):
    url: str
    skill_name: str | None = None
    skill_names: list[str] | None = None
    allow_warn: bool = False
    dry_run: bool = False
    expected_bundle_sha256: str | None = None
    expected_resolved_source: str | None = None
    expected_preview_digest: str | None = None


class SanitizeDemoRequest(BaseModel):
    skill_name: str | None = None
    skill_names: list[str] | None = None
    allow_warn: bool = False
    dry_run: bool = False
    expected_bundle_sha256: str | None = None
    expected_preview_digest: str | None = None


class ExportRequest(BaseModel):
    report: object
    format: str = ""


def _is_api_path(path: str) -> bool:
    return path.startswith("/api/") or path.startswith("/skill-scanner/api/")


def _apply_response_headers(response: Response, path: str) -> Response:
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    if _is_api_path(path):
        response.headers["Cache-Control"] = "no-store"
    return response


class _StreamPayloadTooLarge(StarletteHTTPException):
    """Internal HTTP 413 raised when streamed ASGI request body exceeds ceiling."""

    def __init__(self, total_bytes: int, max_bytes: int) -> None:
        super().__init__(
            status_code=413,
            detail=f"Request payload ({total_bytes} bytes) exceeds {max_bytes} byte limit.",
        )
        self.total_bytes = total_bytes
        self.max_bytes = max_bytes


class SecurityHeadersMiddleware:
    """Pure-ASGI middleware enforcing security headers and API no-store caching."""

    def __init__(self, app_asgi) -> None:
        self.app = app_asgi

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""

        async def send_with_headers(message) -> None:
            if message.get("type") == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in SECURITY_HEADERS.items():
                    headers.setdefault(key, value)
                if _is_api_path(path):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RequestBodyLimitMiddleware:
    """Pure-ASGI middleware enforcing Content-Length and streamed byte limits pre-parsing."""

    def __init__(self, app_asgi) -> None:
        self.app = app_asgi

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "").upper()
        path = scope.get("path") or ""
        if method != "POST" or (path not in _UPLOAD_PATHS and not _is_api_path(path)):
            await self.app(scope, receive, send)
            return

        max_body_bytes = get_max_upload_bytes() + UPLOAD_MULTIPART_OVERHEAD_BYTES
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"content-length":
                try:
                    content_length = int(raw_val.decode("latin-1").strip())
                except (UnicodeDecodeError, ValueError):
                    resp = _apply_response_headers(
                        _error_response(400, error="Invalid Content-Length header.", code="validation_error"),
                        path,
                    )
                    await resp(scope, receive, send)
                    return
                if content_length < 0:
                    resp = _apply_response_headers(
                        _error_response(400, error="Invalid Content-Length header.", code="validation_error"),
                        path,
                    )
                    await resp(scope, receive, send)
                    return
                if content_length > max_body_bytes:
                    resp = _apply_response_headers(
                        _error_response(
                            413,
                            error=f"Request payload ({content_length} bytes) exceeds {max_body_bytes} byte limit.",
                            code="payload_too_large",
                        ),
                        path,
                    )
                    await resp(scope, receive, send)
                    return

        upload_admission_reserved = False
        request_deadline: float | None = None
        if method == "POST" and path in _UPLOAD_PATHS:
            try:
                scan_limiter.try_acquire()
                upload_admission_reserved = True
            except ConcurrencyLimitError as exc:
                resp = _apply_response_headers(
                    _error_response(
                        503,
                        error=str(exc),
                        code="service_unavailable",
                        headers={"Retry-After": str(exc.retry_after)},
                    ),
                    path,
                )
                await resp(scope, receive, send)
                return
            timeout_secs = get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
            request_deadline = time.monotonic() + timeout_secs
            state_bag = scope.setdefault("state", {})
            state_bag["admission_reserved"] = True
            state_bag["admission_handed_off"] = False
            state_bag["request_deadline"] = request_deadline

        total_bytes = 0
        response_started = False

        async def limited_receive():
            nonlocal total_bytes
            if request_deadline is not None:
                remaining = request_deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("Upload exceeded request deadline.")
                message = await asyncio.wait_for(receive(), timeout=remaining)
            else:
                message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                total_bytes += len(chunk)
                if total_bytes > max_body_bytes:
                    raise _StreamPayloadTooLarge(total_bytes, max_body_bytes)
            return message

        async def tracked_send(message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _StreamPayloadTooLarge as exc:
            if response_started:
                raise
            resp = _apply_response_headers(
                _error_response(413, error=str(exc.detail), code="payload_too_large"),
                path,
            )
            await resp(scope, receive, send)
        except asyncio.TimeoutError:
            if response_started:
                raise
            timeout_secs = get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
            resp = _apply_response_headers(
                _error_response(
                    504,
                    error=f"Scan exceeded {timeout_secs:g}s execution limit.",
                    code="scan_timeout",
                ),
                path,
            )
            await resp(scope, receive, send)
        finally:
            if upload_admission_reserved and not scope.get("state", {}).get("admission_handed_off"):
                scan_limiter.release()


def _error_response(
    status_code: int,
    *,
    error: str,
    code: str,
    extra: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload: dict[str, object] = {"error": error, "code": code}
    if extra:
        payload.update(extra)
    return JSONResponse(status_code=status_code, content=payload, headers=headers)


_TEXT_URL_RE = re.compile(r"https?://[^\s'\"<>()]+")


def _redact_urls_in_text(text: str) -> str:
    return _TEXT_URL_RE.sub(lambda m: redact_source_url(m.group(0)), text)


@app.exception_handler(WebValidationError)
async def handle_validation_error(_request: Request, exc: WebValidationError) -> JSONResponse:
    return _error_response(400, error=_redact_urls_in_text(str(exc)), code="validation_error")


@app.exception_handler(PayloadTooLargeError)
async def handle_payload_too_large(_request: Request, exc: PayloadTooLargeError) -> JSONResponse:
    return _error_response(413, error=str(exc), code="payload_too_large")


@app.exception_handler(_StreamPayloadTooLarge)
async def handle_stream_payload_too_large(_request: Request, exc: _StreamPayloadTooLarge) -> JSONResponse:
    return _error_response(413, error=str(exc.detail), code="payload_too_large")


@app.exception_handler(RateLimitError)
async def handle_rate_limit(_request: Request, exc: RateLimitError) -> JSONResponse:
    return _error_response(
        429,
        error=str(exc),
        code="rate_limit_exceeded",
        headers={"Retry-After": str(exc.retry_after)},
    )


@app.exception_handler(ConcurrencyLimitError)
async def handle_concurrency_limit(_request: Request, exc: ConcurrencyLimitError) -> JSONResponse:
    return _error_response(
        503,
        error=str(exc),
        code="service_unavailable",
        headers={"Retry-After": str(exc.retry_after)},
    )


@app.exception_handler(ContentChangedError)
async def handle_content_changed(_request: Request, exc: ContentChangedError) -> JSONResponse:
    return _error_response(
        409,
        error=str(exc),
        code="content_changed",
        extra={
            "expected_bundle_sha256": exc.expected_bundle_sha256,
            "actual_bundle_sha256": exc.actual_bundle_sha256,
        },
    )


@app.exception_handler(PreviewMismatchError)
async def handle_preview_mismatch(_request: Request, exc: PreviewMismatchError) -> JSONResponse:
    return _error_response(
        409,
        error=str(exc),
        code="preview_mismatch",
        extra={
            "expected_preview_digest": exc.expected_preview_digest,
            "actual_preview_digest": exc.actual_preview_digest,
        },
    )


@app.exception_handler(MultipleSkillsFoundError)
async def handle_multiple_skills(_request: Request, exc: MultipleSkillsFoundError) -> JSONResponse:
    return _error_response(
        409,
        error=str(exc),
        code="multiple_skills",
        extra={"available_skills": exc.candidates},
    )


@app.exception_handler(UnsafeSkillError)
async def handle_unsafe_skill(_request: Request, exc: UnsafeSkillError) -> JSONResponse:
    return _error_response(422, error=str(exc), code="unsafe_skill")


@app.exception_handler(SanitizeError)
async def handle_sanitize_error(_request: Request, exc: SanitizeError) -> JSONResponse:
    return _error_response(422, error=str(exc), code="sanitize_error")


@app.exception_handler(IntakeError)
async def handle_intake_error(_request: Request, exc: IntakeError) -> JSONResponse:
    msg = _redact_urls_in_text(str(exc))
    is_client_url_issue = any(
        token in msg.lower()
        for token in ("ssrf guard", "non-https", "localhost", "blocked ip", "embedded credentials", "missing hostname")
    )
    status = 400 if is_client_url_issue else 422
    return _error_response(status, error=msg, code="intake_error")


@app.exception_handler(asyncio.TimeoutError)
async def handle_timeout(_request: Request, _exc: asyncio.TimeoutError) -> JSONResponse:
    timeout_secs = get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
    return _error_response(
        504,
        error=f"Scan exceeded {timeout_secs:g}s execution limit.",
        code="scan_timeout",
    )


def _enforce_rate_limit(request: Request) -> None:
    client_ip = extract_client_ip(request)
    allowed, retry_after = rate_limiter.check(client_ip)
    if not allowed:
        raise RateLimitError(
            f"Rate limit exceeded. Retry in {retry_after}s.",
            retry_after=retry_after,
        )


def _accepts_deadline(func) -> bool:
    try:
        params = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.name == "deadline" or p.kind == inspect.Parameter.VAR_KEYWORD for p in params)


async def _run_bounded(
    func,
    *args,
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None,
    reserved: bool = False,
    deadline: float | None = None,
    **kwargs,
):
    if not reserved:
        try:
            scan_limiter.try_acquire()
        except Exception:
            if tmp_dir is not None:
                tmp_dir.cleanup()
            raise

    timeout_secs = get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
    effective_deadline = deadline if deadline is not None else (time.monotonic() + timeout_secs)
    remaining = effective_deadline - time.monotonic()

    state_lock = threading.Lock()
    state = {"entered": False, "abandoned": False, "timed_out": False, "released": False}

    def _release_once() -> None:
        should_release = False
        with state_lock:
            if not state["released"]:
                state["released"] = True
                should_release = True
        if should_release:
            scan_limiter.release()

    if remaining <= 0:
        if tmp_dir is not None:
            tmp_dir.cleanup()
        _release_once()
        raise asyncio.TimeoutError("Scan exceeded execution deadline before worker start.")

    call_kwargs = dict(kwargs)
    if "deadline" not in call_kwargs and _accepts_deadline(func):
        call_kwargs["deadline"] = effective_deadline

    loop = asyncio.get_running_loop()
    result_future: asyncio.Future[object] = loop.create_future()

    def _worker() -> None:
        outcome = None
        err: BaseException | None = None
        with state_lock:
            if state["abandoned"] or state["timed_out"]:
                return
            state["entered"] = True
        try:
            outcome = func(*args, **call_kwargs)
        except BaseException as exc:
            err = exc
        finally:
            try:
                if tmp_dir is not None:
                    tmp_dir.cleanup()
            finally:
                _release_once()

        with state_lock:
            timed_out = state["timed_out"]
        if not timed_out and not loop.is_closed():
            if err is not None:
                loop.call_soon_threadsafe(lambda e=err: result_future.done() or result_future.set_exception(e))
            else:
                loop.call_soon_threadsafe(lambda r=outcome: result_future.done() or result_future.set_result(r))

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()

    try:
        return await asyncio.wait_for(result_future, timeout=remaining)
    except asyncio.TimeoutError:
        cleanup_here = False
        with state_lock:
            state["timed_out"] = True
            if not state["entered"]:
                state["abandoned"] = True
                cleanup_here = True
        if cleanup_here:
            try:
                if tmp_dir is not None:
                    tmp_dir.cleanup()
            finally:
                _release_once()
        raise
    except BaseException:
        cleanup_here = False
        with state_lock:
            if not state["entered"]:
                state["abandoned"] = True
                cleanup_here = True
        if cleanup_here:
            try:
                if tmp_dir is not None:
                    tmp_dir.cleanup()
            finally:
                _release_once()
        raise


def _scan_url_worker(
    raw_url: str,
    *,
    strict: bool,
    include_exports: bool,
    resolver,
    opener,
    deadline: float | None = None,
) -> dict[str, object]:
    check_deadline(deadline, "url validation")
    clean_url = validate_web_url(raw_url, resolver=resolver)
    check_deadline(deadline, "pre-scan")
    return run_scan_sync(
        clean_url,
        display_source=redact_source_url(clean_url),
        strict=strict,
        include_exports=include_exports,
        resolver=resolver,
        opener=opener,
        deadline=deadline,
    )


def _sanitize_url_worker(
    raw_url: str,
    *,
    skill_name: str | None,
    skill_names: list[str] | None,
    allow_warn: bool,
    dry_run: bool,
    expected_bundle_sha256: str | None,
    expected_resolved_source: str | None,
    expected_preview_digest: str | None,
    resolver,
    opener,
    deadline: float | None = None,
) -> tuple[dict[str, object], bytes | None]:
    check_deadline(deadline, "url validation")
    clean_url = validate_web_url(raw_url, resolver=resolver)
    check_deadline(deadline, "pre-sanitize")
    return run_sanitize_sync(
        clean_url,
        display_source=redact_source_url(clean_url),
        skill_name=skill_name,
        skill_names=skill_names,
        allow_warn=allow_warn,
        dry_run=dry_run,
        expected_bundle_sha256=expected_bundle_sha256,
        expected_resolved_source=expected_resolved_source,
        expected_preview_digest=expected_preview_digest,
        resolver=resolver,
        opener=opener,
        deadline=deadline,
    )


def _zip_or_manifest_response(manifest: dict[str, object], zip_bytes: bytes | None) -> Response:
    if zip_bytes is None:
        return JSONResponse(status_code=200, content=manifest)

    slug = safe_download_stem(str(manifest.get("skill_name") or "skill"))
    headers = {
        "Content-Disposition": f'attachment; filename="{slug}-sanitized.zip"',
        "X-Skill-Scanner-Skill": slug,
        "X-Skill-Scanner-Verdict": str(manifest.get("post_scan_verdict") or "PASS"),
        "X-Skill-Scanner-Score": str(manifest.get("post_scan_score", 0)),
        "X-Skill-Scanner-Bundle-Sha256": str(manifest.get("bundle_sha256") or ""),
        "X-Skill-Scanner-Preview-Digest": str(manifest.get("preview_digest") or ""),
        "X-Skill-Scanner-Kept-Count": str(len(manifest.get("kept_files") or [])),
        "X-Skill-Scanner-Stripped-Count": str(manifest.get("stripped_count", 0)),
        "Cache-Control": "no-store",
    }
    return Response(content=zip_bytes, media_type="application/zip", headers=headers)


@api_router.get("/health")
async def health() -> dict[str, object]:
    return {
        "status": "ok",
        "scanner_version": __version__,
        "max_upload_bytes": get_max_upload_bytes(),
        "max_upload_files": MAX_UPLOAD_FILES,
        "vercel": is_vercel_env(),
    }


@api_router.post("/scan/url")
async def scan_url(
    request: Request,
    payload: ScanUrlRequest,
    include_exports: bool = Query(default=False),
) -> JSONResponse:
    _enforce_rate_limit(request)
    resolver = getattr(app.state, "url_resolver", socket.getaddrinfo)
    opener = getattr(app.state, "url_opener", None)
    result = await _run_bounded(
        _scan_url_worker,
        payload.url,
        strict=payload.strict,
        include_exports=payload.include_exports or include_exports,
        resolver=resolver,
        opener=opener,
    )
    return JSONResponse(status_code=200, content=result)


@api_router.post("/scan/upload")
async def scan_upload(
    request: Request,
    files: list[UploadFile] = File(...),
    paths: list[str] | None = Form(default=None),
    strict: bool = Form(default=False),
    include_exports: bool = Query(default=False),
) -> JSONResponse:
    _enforce_rate_limit(request)
    scope_state = request.scope.setdefault("state", {})
    reserved_in_mw = bool(scope_state.get("admission_reserved"))
    deadline = scope_state.get("request_deadline")
    if deadline is None:
        deadline = time.monotonic() + get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
    if not reserved_in_mw:
        scan_limiter.try_acquire()
        scope_state["admission_reserved"] = True
    handed_off = False
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("Upload exceeded request deadline before staging.")
        tmp_dir, target_path, display_source = await asyncio.wait_for(
            stage_uploads(
                files,
                paths,
                max_bytes=get_max_upload_bytes(),
                max_files=MAX_UPLOAD_FILES,
                deadline=deadline,
            ),
            timeout=remaining,
        )
        scope_state["admission_handed_off"] = True
        handed_off = True
        result = await _run_bounded(
            run_scan_sync,
            str(target_path),
            display_source=display_source,
            strict=strict,
            include_exports=include_exports,
            tmp_dir=tmp_dir,
            reserved=True,
            deadline=deadline,
        )
    except BaseException:
        if not handed_off and not reserved_in_mw:
            scan_limiter.release()
        raise
    return JSONResponse(status_code=200, content=result)


@api_router.post("/scan/demo/{demo_id}")
async def scan_demo(
    request: Request,
    demo_id: str,
    strict: bool = False,
    include_exports: bool = Query(default=False),
) -> JSONResponse:
    _enforce_rate_limit(request)
    scan_limiter.try_acquire()
    handed_off = False
    try:
        tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
        handed_off = True
        result = await _run_bounded(
            run_scan_sync,
            str(target_path),
            display_source=display_source,
            strict=strict,
            include_exports=include_exports,
            tmp_dir=tmp_dir,
            reserved=True,
        )
    except BaseException:
        if not handed_off:
            scan_limiter.release()
        raise
    return JSONResponse(status_code=200, content=result)


def _clean_opt_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


@api_router.post("/sanitize/url")
async def sanitize_url(request: Request, payload: SanitizeUrlRequest) -> Response:
    _enforce_rate_limit(request)
    resolver = getattr(app.state, "url_resolver", socket.getaddrinfo)
    opener = getattr(app.state, "url_opener", None)
    manifest, zip_bytes = await _run_bounded(
        _sanitize_url_worker,
        payload.url,
        skill_name=_clean_opt_str(payload.skill_name),
        skill_names=payload.skill_names,
        allow_warn=payload.allow_warn,
        dry_run=payload.dry_run,
        expected_bundle_sha256=_clean_opt_str(payload.expected_bundle_sha256),
        expected_resolved_source=_clean_opt_str(payload.expected_resolved_source),
        expected_preview_digest=_clean_opt_str(payload.expected_preview_digest),
        resolver=resolver,
        opener=opener,
    )
    return _zip_or_manifest_response(manifest, zip_bytes)


@api_router.post("/sanitize/upload")
async def sanitize_upload(
    request: Request,
    files: list[UploadFile] = File(...),
    paths: list[str] | None = Form(default=None),
    skill_name: str | None = Form(default=None),
    skill_names: list[str] | None = Form(default=None),
    allow_warn: bool = Form(default=False),
    dry_run: bool = Form(default=False),
    expected_bundle_sha256: str | None = Form(default=None),
    expected_resolved_source: str | None = Form(default=None),
    expected_preview_digest: str | None = Form(default=None),
) -> Response:
    _enforce_rate_limit(request)
    scope_state = request.scope.setdefault("state", {})
    reserved_in_mw = bool(scope_state.get("admission_reserved"))
    deadline = scope_state.get("request_deadline")
    if deadline is None:
        deadline = time.monotonic() + get_scan_timeout_seconds(SCAN_TIMEOUT_SECONDS)
    if not reserved_in_mw:
        scan_limiter.try_acquire()
        scope_state["admission_reserved"] = True
    handed_off = False
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("Upload exceeded request deadline before staging.")
        tmp_dir, target_path, display_source = await asyncio.wait_for(
            stage_uploads(
                files,
                paths,
                max_bytes=get_max_upload_bytes(),
                max_files=MAX_UPLOAD_FILES,
                deadline=deadline,
            ),
            timeout=remaining,
        )
        scope_state["admission_handed_off"] = True
        handed_off = True
        manifest, zip_bytes = await _run_bounded(
            run_sanitize_sync,
            str(target_path),
            display_source=display_source,
            skill_name=_clean_opt_str(skill_name),
            skill_names=skill_names,
            allow_warn=allow_warn,
            dry_run=dry_run,
            expected_bundle_sha256=_clean_opt_str(expected_bundle_sha256),
            expected_resolved_source=_clean_opt_str(expected_resolved_source),
            expected_preview_digest=_clean_opt_str(expected_preview_digest),
            tmp_dir=tmp_dir,
            reserved=True,
            deadline=deadline,
        )
    except BaseException:
        if not handed_off and not reserved_in_mw:
            scan_limiter.release()
        raise
    return _zip_or_manifest_response(manifest, zip_bytes)


@api_router.post("/sanitize/demo/{demo_id}")
async def sanitize_demo(
    request: Request,
    demo_id: str,
    payload: SanitizeDemoRequest | None = None,
) -> Response:
    _enforce_rate_limit(request)
    scan_limiter.try_acquire()
    handed_off = False
    try:
        opts = payload or SanitizeDemoRequest()
        tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
        handed_off = True
        manifest, zip_bytes = await _run_bounded(
            run_sanitize_sync,
            str(target_path),
            display_source=display_source,
            skill_name=_clean_opt_str(opts.skill_name),
            skill_names=opts.skill_names,
            allow_warn=opts.allow_warn,
            dry_run=opts.dry_run,
            expected_bundle_sha256=_clean_opt_str(opts.expected_bundle_sha256),
            expected_preview_digest=_clean_opt_str(opts.expected_preview_digest),
            tmp_dir=tmp_dir,
            reserved=True,
        )
    except BaseException:
        if not handed_off:
            scan_limiter.release()
        raise
    return _zip_or_manifest_response(manifest, zip_bytes)


@api_router.post("/export")
async def export_report(request: Request, payload: ExportRequest) -> JSONResponse:
    _enforce_rate_limit(request)
    result = render_export_payload(payload.report, payload.format)
    return JSONResponse(status_code=200, content=result)


app.include_router(api_router, prefix="/api")
app.include_router(api_router, prefix="/skill-scanner/api")
app.add_middleware(RequestBodyLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


if PUBLIC_DIR.is_dir():
    app.mount("/skill-scanner", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public-subpath")
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public")
