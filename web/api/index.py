"""FastAPI entrypoint and static SPA mount for Skill Scanner (local and Vercel)."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from skill_scanner import __version__
from skill_scanner.intake import IntakeError
from skill_scanner.sanitizer import SanitizeError, UnsafeSkillError

from .demos import stage_demo_fixture
from .scanner_service import (
    MultipleSkillsError,
    run_scan_sync,
    run_sanitize_sync,
    safe_download_stem,
    stage_uploads,
)
from .security import (
    MAX_UPLOAD_FILES,
    SCAN_TIMEOUT_SECONDS,
    SECURITY_HEADERS,
    PayloadTooLargeError,
    RateLimitError,
    SlidingWindowRateLimiter,
    WebValidationError,
    extract_client_ip,
    get_max_upload_bytes,
    is_vercel_env,
    validate_web_url,
)

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"

app = FastAPI(
    title="Skill Scanner Web API",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

rate_limiter = SlidingWindowRateLimiter()
app.state.url_resolver = socket.getaddrinfo
app.state.url_opener = None


class ScanUrlRequest(BaseModel):
    url: str
    strict: bool = False


class SanitizeUrlRequest(BaseModel):
    url: str
    skill_name: str | None = None
    skill_names: list[str] | None = None
    allow_warn: bool = False
    dry_run: bool = False


class SanitizeDemoRequest(BaseModel):
    skill_name: str | None = None
    skill_names: list[str] | None = None
    allow_warn: bool = False
    dry_run: bool = False


@app.middleware("http")
async def apply_security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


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


@app.exception_handler(MultipleSkillsError)
async def handle_multiple_skills(_request: Request, exc: MultipleSkillsError) -> JSONResponse:
    return _error_response(
        409,
        error=str(exc),
        code="multiple_skills",
        extra={"available_skills": exc.available_skills},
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


async def _run_bounded(func, *args, **kwargs):
    return await asyncio.wait_for(
        asyncio.to_thread(func, *args, **kwargs),
        timeout=SCAN_TIMEOUT_SECONDS,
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
        "X-Skill-Scanner-Kept-Count": str(len(manifest.get("kept_files") or [])),
        "X-Skill-Scanner-Stripped-Count": str(manifest.get("stripped_count", 0)),
        "Cache-Control": "no-store",
    }
    return Response(content=zip_bytes, media_type="application/zip", headers=headers)


@app.get("/api/health")
async def health() -> dict[str, object]:
    return {
        "status": "ok",
        "scanner_version": __version__,
        "max_upload_bytes": get_max_upload_bytes(),
        "max_upload_files": MAX_UPLOAD_FILES,
        "vercel": is_vercel_env(),
    }


@app.post("/api/scan/url")
async def scan_url(request: Request, payload: ScanUrlRequest) -> JSONResponse:
    _enforce_rate_limit(request)
    resolver = getattr(app.state, "url_resolver", socket.getaddrinfo)
    opener = getattr(app.state, "url_opener", None)
    clean_url = validate_web_url(payload.url, resolver=resolver)
    result = await _run_bounded(
        run_scan_sync,
        clean_url,
        display_source=clean_url,
        strict=payload.strict,
        resolver=resolver,
        opener=opener,
    )
    return JSONResponse(status_code=200, content=result)


@app.post("/api/scan/upload")
async def scan_upload(
    request: Request,
    files: list[UploadFile] = File(...),
    paths: list[str] | None = Form(default=None),
    strict: bool = Form(default=False),
) -> JSONResponse:
    _enforce_rate_limit(request)
    tmp_dir, target_path, display_source = await stage_uploads(
        files,
        paths,
        max_bytes=get_max_upload_bytes(),
        max_files=MAX_UPLOAD_FILES,
    )
    try:
        result = await _run_bounded(
            run_scan_sync,
            str(target_path),
            display_source=display_source,
            strict=strict,
        )
        return JSONResponse(status_code=200, content=result)
    finally:
        tmp_dir.cleanup()


@app.post("/api/scan/demo/{demo_id}")
async def scan_demo(request: Request, demo_id: str, strict: bool = False) -> JSONResponse:
    _enforce_rate_limit(request)
    tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
    try:
        result = await _run_bounded(
            run_scan_sync,
            str(target_path),
            display_source=display_source,
            strict=strict,
        )
        return JSONResponse(status_code=200, content=result)
    finally:
        tmp_dir.cleanup()


@app.post("/api/sanitize/url")
async def sanitize_url(request: Request, payload: SanitizeUrlRequest) -> Response:
    _enforce_rate_limit(request)
    resolver = getattr(app.state, "url_resolver", socket.getaddrinfo)
    opener = getattr(app.state, "url_opener", None)
    clean_url = validate_web_url(payload.url, resolver=resolver)
    manifest, zip_bytes = await _run_bounded(
        run_sanitize_sync,
        clean_url,
        display_source=clean_url,
        skill_name=payload.skill_name,
        skill_names=payload.skill_names,
        allow_warn=payload.allow_warn,
        dry_run=payload.dry_run,
        resolver=resolver,
        opener=opener,
    )
    return _zip_or_manifest_response(manifest, zip_bytes)


@app.post("/api/sanitize/upload")
async def sanitize_upload(
    request: Request,
    files: list[UploadFile] = File(...),
    paths: list[str] | None = Form(default=None),
    skill_name: str | None = Form(default=None),
    skill_names: list[str] | None = Form(default=None),
    allow_warn: bool = Form(default=False),
    dry_run: bool = Form(default=False),
) -> Response:
    _enforce_rate_limit(request)
    tmp_dir, target_path, display_source = await stage_uploads(
        files,
        paths,
        max_bytes=get_max_upload_bytes(),
        max_files=MAX_UPLOAD_FILES,
    )
    try:
        manifest, zip_bytes = await _run_bounded(
            run_sanitize_sync,
            str(target_path),
            display_source=display_source,
            skill_name=skill_name,
            skill_names=skill_names,
            allow_warn=allow_warn,
            dry_run=dry_run,
        )
        return _zip_or_manifest_response(manifest, zip_bytes)
    finally:
        tmp_dir.cleanup()


@app.post("/api/sanitize/demo/{demo_id}")
async def sanitize_demo(
    request: Request,
    demo_id: str,
    payload: SanitizeDemoRequest | None = None,
) -> Response:
    _enforce_rate_limit(request)
    opts = payload or SanitizeDemoRequest()
    tmp_dir, target_path, display_source = stage_demo_fixture(demo_id)
    try:
        manifest, zip_bytes = await _run_bounded(
            run_sanitize_sync,
            str(target_path),
            display_source=display_source,
            skill_name=opts.skill_name,
            skill_names=opts.skill_names,
            allow_warn=opts.allow_warn,
            dry_run=opts.dry_run,
        )
        return _zip_or_manifest_response(manifest, zip_bytes)
    finally:
        tmp_dir.cleanup()


if PUBLIC_DIR.is_dir():
    app.mount("/skill-scanner", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public-subpath")
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public")
