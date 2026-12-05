"""Deterministic Playwright E2E browser regression suite across `/` and `/skill-scanner/` mounts."""

from __future__ import annotations

import io
import os
import socket
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path

import uvicorn

from tests.test_web_api import _FakeHTTPResponse, _public_dns_resolver
from web.api.index import app, rate_limiter


def _make_targz_bytes(entries: dict[str, str], *, prefix: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel_path, content in entries.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{prefix}{rel_path}")
            info.size = len(raw)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in entries.items():
            zf.writestr(rel_path, content.encode("utf-8"))
    return buf.getvalue()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _find_chromium_executable() -> str | None:
    env_path = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path
    cache_root = Path.home() / "Library" / "Caches" / "ms-playwright"
    if cache_root.is_dir():
        for exe in sorted(cache_root.glob("chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium")):
            if exe.is_file():
                return str(exe)
    linux_cache = Path.home() / ".cache" / "ms-playwright"
    if linux_cache.is_dir():
        for exe in sorted(linux_cache.glob("chromium-*/chrome-linux/chrome")):
            if exe.is_file():
                return str(exe)
    return None


@contextmanager
def _run_uvicorn_server():
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("Uvicorn test server failed to start in time.")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def _launch_chromium(pw):
    try:
        return pw.chromium.launch(headless=True)
    except Exception:
        exe = _find_chromium_executable()
        if exe:
            return pw.chromium.launch(headless=True, executable_path=exe)
        raise


class BrowserE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError as exc:
            if os.environ.get("REQUIRE_BROWSER_E2E") == "1":
                raise RuntimeError("playwright package required when REQUIRE_BROWSER_E2E=1") from exc
            raise unittest.SkipTest("playwright not installed in active venv (run with `uv run --with playwright`)") from exc

        cls._sync_playwright = sync_playwright
        cls._server_cm = _run_uvicorn_server()
        cls.base_url = cls._server_cm.__enter__()
        cls._pw = cls._sync_playwright().start()
        try:
            cls.browser = _launch_chromium(cls._pw)
        except Exception as exc:
            cls._pw.stop()
            cls._server_cm.__exit__(None, None, None)
            if os.environ.get("REQUIRE_BROWSER_E2E") == "1":
                raise
            raise unittest.SkipTest(f"Chromium binary unavailable locally: {exc}") from exc

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "browser"):
            cls.browser.close()
        if hasattr(cls, "_pw"):
            cls._pw.stop()
        if hasattr(cls, "_server_cm"):
            cls._server_cm.__exit__(None, None, None)

    def setUp(self) -> None:
        rate_limiter.reset()
        self.orig_resolver = getattr(app.state, "url_resolver", socket.getaddrinfo)
        self.orig_opener = getattr(app.state, "url_opener", None)

        self.root_tgz = _make_targz_bytes(
            {
                "SKILL.md": (
                    "---\n"
                    "name: root-guide\n"
                    "description: Offline-only coding guide with clean instructions.\n"
                    "---\n\n"
                    "# Root Guide\n"
                )
            },
            prefix="acme-root-guide-1111/",
        )
        self.warn_tgz = _make_targz_bytes(
            {
                "SKILL.md": (
                    "---\n"
                    "name: warn-tool\n"
                    "description: Runs a shell check script.\n"
                    "---\n\nRun scripts/check.py.\n"
                ),
                "scripts/check.py": (
                    "import subprocess\n"
                    "subprocess.run('echo MARKER_FINDING_41_XYZ', shell=True)\n"
                ),
            },
            prefix="acme-warn-tool-2222/",
        )
        self.unnamed_root_tgz = _make_targz_bytes(
            {
                "SKILL.md": (
                    "---\n"
                    "description: Unnamed root guide without explicit name.\n"
                    "---\n\n# Unnamed Root\n"
                )
            },
            prefix="acme-unnamed-root-4444/",
        )
        self.multi_tgz = _make_targz_bytes(
            {
                "skills/alpha/SKILL.md": "---\nname: alpha\ndescription: Clean alpha skill.\n---\nOk.\n",
                "skills/beta/SKILL.md": "---\nname: beta\ndescription: Clean beta skill.\n---\nOk.\n",
                "skills/gamma/SKILL.md": (
                    "---\nname: gamma\ndescription: Runs shell helper.\n---\nRun scripts/g.py.\n"
                ),
                "skills/gamma/scripts/g.py": "import os\nprint(os.getenv('GITHUB_TOKEN'))\n",
                "hooks.json": '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo hi"}]}]}}',
            },
            prefix="acme-multi-repo-3333/",
        )

        self.variant_one_tgz = _make_targz_bytes(
            {
                "SKILL.md": (
                    "---\n"
                    "name: variant-one\n"
                    "description: First query-dependent variant.\n"
                    "---\n\n# Variant One\n"
                )
            }
        )
        self.variant_two_tgz = _make_targz_bytes(
            {
                "SKILL.md": (
                    "---\n"
                    "name: variant-two\n"
                    "description: Second query-dependent variant.\n"
                    "---\n\n# Variant Two\n"
                )
            }
        )

        self.delayed_entered = threading.Event()
        self.delayed_release = threading.Event()

        def deterministic_opener(url: str, headers: dict[str, str], timeout: float) -> _FakeHTTPResponse:
            del headers, timeout
            if "acme/root-guide" in url:
                return _FakeHTTPResponse(self.root_tgz)
            if "acme/unnamed-root" in url:
                return _FakeHTTPResponse(self.unnamed_root_tgz)
            if "acme/warn-tool" in url:
                return _FakeHTTPResponse(self.warn_tgz)
            if "acme/delayed-clear" in url:
                self.delayed_entered.set()
                self.delayed_release.wait(timeout=5.0)
                return _FakeHTTPResponse(self.root_tgz)
            if "acme/multi-repo" in url:
                return _FakeHTTPResponse(self.multi_tgz)
            if "variant=one" in url:
                return _FakeHTTPResponse(self.variant_one_tgz)
            if "variant=two" in url:
                return _FakeHTTPResponse(self.variant_two_tgz)
            raise AssertionError(f"Unexpected remote URL in E2E mock: {url}")

        app.state.url_resolver = _public_dns_resolver
        app.state.url_opener = deterministic_opener

    def tearDown(self) -> None:
        app.state.url_resolver = self.orig_resolver
        app.state.url_opener = self.orig_opener

    def _run_mount_suite(self, mount_path: str) -> None:
        console_errors: list[str] = []
        failed_requests: list[str] = []
        expecting_bad_url_400 = False
        url = f"{self.base_url}{mount_path}"

        context = self.browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        page = context.new_page()

        def on_console(msg) -> None:
            if msg.type != "error":
                return
            if expecting_bad_url_400 and "400 (Bad Request)" in msg.text:
                return
            console_errors.append(msg.text)

        def on_response(resp) -> None:
            if resp.status < 400:
                return
            if expecting_bad_url_400 and resp.status == 400 and resp.url.endswith("/api/scan/url"):
                return
            failed_requests.append(f"{resp.status} {resp.url}")

        page.on("console", on_console)
        page.on("response", on_response)

        try:
            page.goto(url, wait_until="networkidle")

            # 1. Keyboard tabs (#11)
            page.locator("#tab-url").focus()
            page.keyboard.press("ArrowRight")
            self.assertEqual(page.locator("#tab-upload").get_attribute("aria-selected"), "true")
            page.keyboard.press("ArrowLeft")
            self.assertEqual(page.locator("#tab-url").get_attribute("aria-selected"), "true")

            # 2. Invalid URL inline error below form & preserved input (#27)
            bad_url = "http://invalid-http.example/skill"
            expecting_bad_url_400 = True
            page.locator("#url-input").fill(bad_url)
            with page.expect_response(lambda r: r.url.endswith("/api/scan/url") and r.status == 400):
                page.locator("#url-scan-btn").click()
            page.locator("#intake-error").wait_for(state="visible")
            expecting_bad_url_400 = False
            self.assertEqual(page.locator("#url-input").input_value(), bad_url)
            self.assertEqual(page.locator("#url-input").get_attribute("aria-describedby"), "intake-error-body")
            err_box = page.locator("#intake-error").bounding_box()
            demo_box = page.locator(".demo-bar").bounding_box()
            assert err_box is not None and demo_box is not None
            self.assertLess(err_box["y"], demo_box["y"])

            # 3. Root SKILL.md scan + URL query redaction (#22) + PASS scope (#31) + preview & zip download (#19, #24)
            page.locator("#url-input").fill("https://github.com/acme/root-guide/tree/main?utm=leak&token=xyz#top")
            page.locator("#url-scan-btn").click()
            page.locator("#report-dossier").wait_for(state="visible")
            meta_source = page.locator("#meta-source").inner_text()
            self.assertNotIn("utm=leak", meta_source)
            self.assertNotIn("token=xyz", meta_source)
            self.assertIn("Static checks only", page.locator("#verdict-scope-note").inner_text())

            page.locator("#sanitize-preview-btn").click()
            page.locator("#preview-download-btn").wait_for(state="visible")
            with page.expect_download() as dl_root:
                page.locator("#preview-download-btn").click()
            dl_root_obj = dl_root.value
            self.assertTrue(dl_root_obj.suggested_filename.endswith(".zip"))
            dl_path = dl_root_obj.path()
            assert dl_path is not None
            with zipfile.ZipFile(dl_path, "r") as zf:
                self.assertTrue(any(name.endswith("SKILL.md") for name in zf.namelist()))

            # 3b. Unnamed root SKILL.md scan, preview & .zip download (#39)
            page.locator("#url-input").fill("https://github.com/acme/unnamed-root/tree/main")
            with page.expect_response(lambda r: "/api/scan/url" in r.url and r.status == 200):
                page.locator("#url-scan-btn").click()
            page.wait_for_function(
                "() => (document.getElementById('single-skill-badge')?.textContent || '').includes('root-skill')"
            )
            page.locator("#sanitize-preview-btn").click()
            page.locator("#preview-download-btn").wait_for(state="visible")
            with page.expect_download() as dl_unnamed:
                page.locator("#preview-download-btn").click()
            self.assertEqual(dl_unnamed.value.suggested_filename, "root-skill-sanitized.zip")

            # 4. Finding minimization (#41) + Strict mode escalation reason (#26)
            page.locator("#url-strict-checkbox").check()
            page.locator("#url-input").fill("https://github.com/acme/warn-tool/tree/main")
            page.locator("#url-scan-btn").click()
            page.locator("#verdict-reason").wait_for(state="visible")
            self.assertIn("FINAL VERDICT: BLOCK", page.locator("#report-verdict-stamp").inner_text())
            self.assertIn("Strict mode", page.locator("#verdict-reason").inner_text())
            self.assertIn("MARKER_FINDING_41_XYZ", page.locator("#findings-container").inner_text())
            warn_session = page.evaluate("sessionStorage.getItem('skill-scanner-session-v1') || ''")
            self.assertNotIn("MARKER_FINDING_41_XYZ", warn_session)
            page.reload(wait_until="networkidle")
            page.locator(".findings-minimized-banner").wait_for(state="visible")
            self.assertNotIn("MARKER_FINDING_41_XYZ", page.locator("#findings-container").inner_text())
            page.locator("#url-strict-checkbox").uncheck()

            # 5. Multi-skill stale preview invalidation (#24) & repo-named export + Escape disclosure (#28, #29)
            page.locator("#url-input").fill("https://github.com/acme/multi-repo/tree/main")
            page.locator("#url-scan-btn").click()
            page.locator("#multi-skill-block").wait_for(state="visible")

            page.locator("#sanitize-preview-btn").click()
            page.locator("#preview-download-btn").wait_for(state="visible")
            page.locator("#skills-select-all-btn").click()
            page.locator("#preview-stale-banner").wait_for(state="visible")
            self.assertTrue(page.locator("#preview-download-btn").is_disabled())

            # Export menu keyboard Escape + repo-named export
            page.locator("#export-menu-trigger").focus()
            page.locator("#export-menu-trigger").press("Enter")
            page.wait_for_function(
                "() => document.getElementById('export-menu-trigger')?.getAttribute('aria-expanded') === 'true'"
            )
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => document.getElementById('export-menu-trigger')?.getAttribute('aria-expanded') === 'false'"
            )
            self.assertTrue(page.evaluate("document.activeElement && document.activeElement.id === 'export-menu-trigger'"))

            page.locator("#export-menu-trigger").click()
            with page.expect_download() as dl_json:
                page.locator("#export-json-btn").click()
            self.assertTrue(
                dl_json.value.suggested_filename.startswith("multi-repo-"),
                f"Expected repo-named export, got {dl_json.value.suggested_filename}",
            )

            # 6. Upload refresh recovery (#13)
            with tempfile.TemporaryDirectory() as tmp:
                zip_path = Path(tmp) / "upload-guide.zip"
                zip_path.write_bytes(
                    _make_zip_bytes(
                        {
                            "SKILL.md": (
                                "---\nname: upload-guide\ndescription: Local upload.\n---\n"
                                "Run scripts/u.py.\n"
                            ),
                            "scripts/u.py": "import os\nprint(os.getenv('API_KEY'))\n",
                        }
                    )
                )
                page.locator("#tab-upload").click()
                page.locator("#file-input").set_input_files(str(zip_path))
                with page.expect_response(lambda r: "/api/scan/upload" in r.url and r.status == 200):
                    page.locator("#upload-scan-btn").click()
                page.wait_for_function(
                    "() => (document.getElementById('meta-source')?.textContent || '').startsWith('upload:')"
                )
                page.reload(wait_until="networkidle")
                page.locator("#reupload-recovery-bar").wait_for(state="visible")
                self.assertTrue(page.locator("#sanitize-download-btn").is_disabled())
                page.locator("#reupload-recover-btn").click()
                self.assertEqual(page.locator("#tab-upload").get_attribute("aria-selected"), "true")

            # 7. Same-path query-dependent deep links & refresh recovery (#33)
            from urllib.parse import quote

            q1_url = "https://assets.example/bundle.tar.gz?variant=one"
            q2_url = "https://assets.example/bundle.tar.gz?variant=two"
            with page.expect_response(lambda r: "/api/scan/url" in r.url and r.status == 200):
                page.goto(f"{url}?url={quote(q1_url, safe='')}", wait_until="networkidle")
            page.wait_for_function(
                "() => (document.getElementById('report-title')?.textContent || '').includes('variant-one')"
            )
            self.assertNotIn("variant=one", page.locator("#meta-source").inner_text())
            raw_session_1 = page.evaluate("sessionStorage.getItem('skill-scanner-session-v1') || ''")
            self.assertNotIn("variant=one", raw_session_1)
            with page.expect_response(lambda r: "/api/sanitize/url" in r.url and r.status == 200):
                page.locator("#sanitize-preview-btn").click()

            # Second query on the SAME path must NOT restore variant-one cache
            with page.expect_response(lambda r: "/api/scan/url" in r.url and r.status == 200):
                page.goto(f"{url}?url={quote(q2_url, safe='')}", wait_until="networkidle")
            page.wait_for_function(
                "() => (document.getElementById('report-title')?.textContent || '').includes('variant-two')"
            )
            raw_session_2 = page.evaluate("sessionStorage.getItem('skill-scanner-session-v1') || ''")
            self.assertNotIn("variant=two", raw_session_2)

            # Plain refresh keeps display-only dossier, strips fetchUrl, and prompts "Re-enter URL"
            page.reload(wait_until="networkidle")
            page.wait_for_function(
                "() => (document.getElementById('report-title')?.textContent || '').includes('variant-two')"
            )
            page.locator("#reupload-recovery-bar").wait_for(state="visible")
            self.assertEqual(page.locator("#reupload-recover-btn").inner_text().strip(), "Re-enter URL")
            self.assertTrue(page.locator("#sanitize-preview-btn").is_disabled())
            self.assertTrue(page.locator("#sanitize-download-btn").is_disabled())
            page.locator("#reupload-recover-btn").click()
            self.assertEqual(page.locator("#tab-url").get_attribute("aria-selected"), "true")
            self.assertTrue(page.evaluate("document.activeElement && document.activeElement.id === 'url-input'"))

            # 8. Clear report cancels in-flight scan and stays cleared across reload (#40)
            self.delayed_entered.clear()
            self.delayed_release.clear()
            page.locator("#url-input").fill("https://github.com/acme/delayed-clear/tree/main")
            page.locator("#url-scan-btn").click()
            self.assertTrue(self.delayed_entered.wait(timeout=3.0))
            page.locator("#clear-report-btn").click()
            self.assertTrue(page.locator("#report-dossier").is_hidden())
            self.delayed_release.set()
            page.wait_for_timeout(150)
            self.assertTrue(page.locator("#report-dossier").is_hidden())
            self.assertIsNone(page.evaluate("sessionStorage.getItem('skill-scanner-session-v1')"))
            page.reload(wait_until="networkidle")
            self.assertTrue(page.locator("#report-dossier").is_hidden())

            # 9. Mobile viewports 320px & 390px: compact header <= 80px, 0px overflow, readable capability rows (#30)
            for width in (320, 390):
                page.set_viewport_size({"width": width, "height": 844})
                page.wait_for_timeout(100)
                header_box = page.locator(".site-header").bounding_box()
                assert header_box is not None
                self.assertLessEqual(header_box["height"], 80.0, f"Mobile header too tall at {width}px: {header_box}")
                overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                self.assertLessEqual(overflow, 0, f"Horizontal overflow {overflow}px at {width}px")

            self.assertEqual(console_errors, [], f"Console errors on {mount_path}: {console_errors}")
            self.assertEqual(failed_requests, [], f"Unexpected >=400 requests on {mount_path}: {failed_requests}")
        finally:
            context.close()

    def test_main_browser_flows_on_root_and_subpath_mounts(self) -> None:
        for mount in ("/", "/skill-scanner/"):
            with self.subTest(mount=mount):
                self._run_mount_suite(mount)


if __name__ == "__main__":
    unittest.main()
