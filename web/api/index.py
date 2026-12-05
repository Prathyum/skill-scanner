"""FastAPI entrypoint and static SPA mount for Skill Scanner (local and Vercel)."""

from __future__ import annotations

import asyncio
import socket
import tempfile
import threading
from pathlib import Path

from fastapi import APIRouter, FastAPI, File, Form, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from skill_scanner import __version__
from skill_scanner.intake import IntakeError
from skill_scanner.sanitizer import MultipleSkillsFoundError, SanitizeError, UnsafeSkillError

from .demos import stage_demo_fixture
from .scanner_service import (
    ContentChangedError,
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


class SanitizeDemoRequest(BaseModel):
    skill_name: str | None = None
    skill_names: list[str] | None = None
    allow_warn: bool = False
    dry_run: bool = False
    expected_bundle_sha256: str | None = None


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


@app.middleware("http")
async def apply_security_headers(request: Request, call_next) -> Response:
    path = request.url.path
    if request.method == "POST" and (path in _UPLOAD_PATHS or _is_api_path(path)):
        raw_cl = request.headers.get("content-length")
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.strip())
            except ValueError:
                return _apply_response_headers(
                    _error_response(400, error="Invalid Content-Length header.", code="validation_error"),
                    path,
                )
            max_body_bytes = get_max_upload_bytes() + UPLOAD_MULTIPART_OVERHEAD_BYTES
            if content_length > max_body_bytes:
                return _apply_response_headers(
                    _error_response(
                        413,
                        error=f"Request payload ({content_length} bytes) exceeds {max_body_bytes} byte limit.",
                        code="payload_too_large",
                    ),
                    path,
                )

    response = await call_next(request)
    return _apply_response_headers(response, path)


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


@app.exception_handler(WebValidationError)
async def handle_validation_error(_request: Request, exc: WebValidationError) -> JSONResponse:
    return _error_response(400, error=str(exc), code="validation_error")


@app.exception_handler(PayloadTooLargeError)
async def handle_payload_too_large(_request: Request, exc: PayloadTooLargeError) -> JSONResponse:
    return _error_response(413, error=str(exc), code="payload_too_large")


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
    msg = str(exc)
    is_client_url_issue = any(
        token in msg.lower()
        for token in ("ssrf guard", "non-https", "localhost", "blocked ip", "embedded credentials", "missing hostname")
    )
    status = 400 if is_client_url_issue else 422
    return _error_response(status, error=msg, code="intake_error")


@app.exception_handler(asyncio.TimeoutError)
async def handle_timeout(_request: Request, _exc: asyncio.TimeoutError) -> JSONResponse:
    return _error_response(
        504,
        error=f"Scan exceeded {int(SCAN_TIMEOUT_SECONDS)}s execution limit.",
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


async def _run_bounded(
    func,
    *args,
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None,
    **kwargs,
):
    try:
        scan_limiter.try_acquire()
    except Exception:
        if tmp_dir is not None:
            tmp_dir.cleanup()
        raise

    handoff_lock = threading.Lock()
    handoff = {"entered": False, "abandoned": False}

    def _worker():
        with handoff_lock:
            if handoff["abandoned"]:
                return None
            handoff["entered"] = True
        try:
            return func(*args, **kwargs)
        finally:
            try:
                if tmp_dir is not None:
                    tmp_dir.cleanup()
            finally:
                scan_limiter.release()

    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_worker),
            timeout=SCAN_TIMEOUT_SECONDS,
        )
    except BaseException:
        cleanup_here = False
        with handoff_lock:
            if not handoff["entered"]:
                handoff["abandoned"] = True
                cleanup_here = True
        if cleanup_here:
            try:
                if tmp_dir is not None:
                    tmp_dir.cleanup()
            finally:
                scan_limiter.release()
        raise


def _scan_url_worker(
    raw_url: str,
    *,
    strict: bool,
    include_exports: bool,
    resolver,
    opener,
) -> dict[str, object]:
    clean_url = validate_web_url(raw_url, resolver=resolver)
    return run_scan_sync(
        clean_url,
        display_source=clean_url,
        strict=strict,
        include_exports=include_exports,
        resolver=resolver,
        opener=opener,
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
    resolver,
    opener,
) -> tuple[dict[str, object], bytes | None]:
    clean_url = validate_web_url(raw_url, resolver=resolver)
    return run_sanitize_sync(
        clean_url,
        display_source=clean_url,
        skill_name=skill_name,
        skill_names=skill_names,
        allow_warn=allow_warn,
        dry_run=dry_run,
        expected_bundle_sha256=expected_bundle_sha256,
        expected_resolved_source=expected_resolved_source,
        resolver=resolver,
        opener=opener,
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
    scan_limiter.check_capacity()
    tmp_dir, target_path, display_source = await stage_uploads(
        files,
        paths,
        max_bytes=get_max_upload_bytes(),
        max_files=MAX_UPLOAD_FILES,
    )
    result = await _run_bounded(
        run_scan_sync,
        str(target_path),
        display_source=display_source,
        strict=strict,
        include_exports=include_exports,
        tmp_dir=tmp_dir,
    )
    return JSONResponse(status_code=200, content=result)


@api_router.post("/scan/demo/{demo_id}")
async def scan_demo(
    request: Request,
    demo_id: str,
    strict: bool = False,
    include_exports: bool = Query(default=False),
) -> JSONResponse:
    _enforce_rate_limit(request)
    scan_limiter.check_capacity()
    tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
    result = await _run_bounded(
        run_scan_sync,
        str(target_path),
        display_source=display_source,
        strict=strict,
        include_exports=include_exports,
        tmp_dir=tmp_dir,
    )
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
) -> Response:
    _enforce_rate_limit(request)
    scan_limiter.check_capacity()
    tmp_dir, target_path, display_source = await stage_uploads(
        files,
        paths,
        max_bytes=get_max_upload_bytes(),
        max_files=MAX_UPLOAD_FILES,
    )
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
        tmp_dir=tmp_dir,
    )
    return _zip_or_manifest_response(manifest, zip_bytes)


@api_router.post("/sanitize/demo/{demo_id}")
async def sanitize_demo(
    request: Request,
    demo_id: str,
    payload: SanitizeDemoRequest | None = None,
) -> Response:
    _enforce_rate_limit(request)
    scan_limiter.check_capacity()
    opts = payload or SanitizeDemoRequest()
    tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
    manifest, zip_bytes = await _run_bounded(
        run_sanitize_sync,
        str(target_path),
        display_source=display_source,
        skill_name=_clean_opt_str(opts.skill_name),
        skill_names=opts.skill_names,
        allow_warn=opts.allow_warn,
        dry_run=opts.dry_run,
        expected_bundle_sha256=_clean_opt_str(opts.expected_bundle_sha256),
        tmp_dir=tmp_dir,
    )
    return _zip_or_manifest_response(manifest, zip_bytes)


@api_router.post("/export")
async def export_report(request: Request, payload: ExportRequest) -> JSONResponse:
    _enforce_rate_limit(request)
    result = render_export_payload(payload.report, payload.format)
    return JSONResponse(status_code=200, content=result)


app.include_router(api_router, prefix="/api")
app.include_router(api_router, prefix="/skill-scanner/api")


if PUBLIC_DIR.is_dir():
    app.mount("/skill-scanner", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public-subpath")
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public")
