"""Tests for quarantine intake, SSRF/archive safety bounds, and inventory."""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from skill_scanner.intake import (
    IntakeError,
    _extract_targz_safe,
    _extract_zip_safe,
    _fetch_https_bytes,
    parse_github_url,
    stage_target,
    validate_remote_url,
)
from skill_scanner.inventory import build_inventory
from skill_scanner.models import Severity, SurfaceType
from tests.helpers import make_bundle, make_targz_bytes, make_zip_bytes


def _fake_resolver_for(host_map: dict[str, str]):
    def resolver(host: str, port: object, *args: object, **kwargs: object):
        ip = host_map.get(host)
        if not ip:
            raise socket.gaierror(f"unknown host {host}")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, int(port or 443), 0, 0) if family == socket.AF_INET6 else (ip, int(port or 443))
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    return resolver


class _FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._stream = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestIntakeAndInventory(unittest.TestCase):
    def test_validate_remote_url_rejects_bad_schemes_and_private_ips(self) -> None:
        resolver = _fake_resolver_for(
            {
                "public.example": "93.184.216.34",
                "loop.example": "127.0.0.1",
                "meta.example": "169.254.169.254",
                "v6loop.example": "::1",
            }
        )
        validate_remote_url("https://public.example/SKILL.md", resolver=resolver)

        for bad in [
            "http://public.example/SKILL.md",
            "file:///etc/passwd",
            "git://public.example/repo.git",
            "https://loop.example/SKILL.md",
            "https://meta.example/latest/meta-data",
            "https://v6loop.example/SKILL.md",
        ]:
            with self.subTest(url=bad):
                with self.assertRaises(IntakeError):
                    validate_remote_url(bad, resolver=resolver)

    def test_redirect_hop_to_metadata_ip_is_blocked(self) -> None:
        resolver = _fake_resolver_for(
            {
                "public.example": "93.184.216.34",
                "internal.example": "169.254.169.254",
            }
        )

        def fake_opener(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://public.example/SKILL.md":
                return _FakeResponse(
                    302,
                    headers={"Location": "https://internal.example/secret"},
                )
            raise AssertionError(f"Should never fetch blocked redirect target: {url}")

        with self.assertRaises(IntakeError):
            stage_target(
                "https://public.example/SKILL.md",
                resolver=resolver,
                opener=fake_opener,
            )

    def test_parse_github_url_variants(self) -> None:
        repo = parse_github_url("https://github.com/octo/cool-skills")
        self.assertIsNotNone(repo)
        assert repo is not None
        self.assertEqual((repo.owner, repo.repo, repo.ref, repo.subpath, repo.kind), ("octo", "cool-skills", None, "", "repo"))

        tree = parse_github_url("https://github.com/octo/cool-skills/tree/v2/skills/demo")
        self.assertIsNotNone(tree)
        assert tree is not None
        self.assertEqual((tree.owner, tree.repo, tree.ref, tree.subpath, tree.kind), ("octo", "cool-skills", "v2", "skills/demo", "tree"))

        blob = parse_github_url("https://github.com/octo/cool-skills/blob/main/SKILL.md")
        self.assertIsNotNone(blob)
        assert blob is not None
        self.assertEqual((blob.owner, blob.repo, blob.ref, blob.subpath, blob.kind), ("octo", "cool-skills", "main", "SKILL.md", "blob"))

        raw = parse_github_url("https://raw.githubusercontent.com/octo/cool-skills/main/skills/demo/SKILL.md")
        self.assertIsNotNone(raw)
        assert raw is not None
        self.assertEqual(raw.kind, "raw")

    def test_github_tree_tarball_extracts_only_target_subpath(self) -> None:
        tar_bytes = make_targz_bytes(
            {
                "README.md": "# Root readme",
                "skills/demo/SKILL.md": "---\nname: demo\ndescription: Clean demo.\n---\nRun ok.\n",
                "skills/demo/scripts/run.py": "print('ok')\n",
                "skills/other/SKILL.md": "---\nname: other\n---\n",
            },
            prefix="cool-skills-main/",
        )
        resolver = _fake_resolver_for(
            {
                "github.com": "140.82.121.4",
                "api.github.com": "140.82.121.6",
                "codeload.github.com": "140.82.121.9",
            }
        )

        def fake_opener(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/cool-skills":
                return _FakeResponse(200, json.dumps({"default_branch": "main"}).encode("utf-8"))
            if url == "https://codeload.github.com/octo/cool-skills/tar.gz/main":
                return _FakeResponse(200, tar_bytes)
            raise AssertionError(f"Unexpected URL: {url}")

        with stage_target(
            "https://github.com/octo/cool-skills/tree/main/skills/demo",
            resolver=resolver,
            opener=fake_opener,
        ) as staged:
            inv = build_inventory(staged)
            rel_paths = [f.rel_path for f in inv.files]
            self.assertEqual(rel_paths, ["SKILL.md", "scripts/run.py"])
            self.assertEqual(inv.frontmatter["name"], "demo")
            tmp_root = staged.root_path
        self.assertFalse(tmp_root.exists())

    def test_zip_slip_and_zip_bomb_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            slip_zip = tmp_path / "slip.zip"
            slip_zip.write_bytes(make_zip_bytes({"../../evil.txt": "pwn"}))
            with self.assertRaises(IntakeError):
                stage_target(str(slip_zip))

            bomb_zip = tmp_path / "bomb.zip"
            bomb_zip.write_bytes(make_zip_bytes({"big.txt": b"A" * 500_000}))
            with self.assertRaises(IntakeError):
                stage_target(str(bomb_zip), max_ratio=5.0)

            tar_slip = tmp_path / "slip.tar.gz"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo(name="pkg/escape")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            tar_slip.write_bytes(buf.getvalue())
            with self.assertRaises(IntakeError):
                stage_target(str(tar_slip))

    def test_local_intake_flags_symlinks_binaries_spoofing_caps_and_vendored_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_bundle(
                Path(tmp) / "tricky",
                {
                    "SKILL.md": "---\nname: tricky\ndescription: test\n---\nHello.\n",
                    "helper.bin": b"\xcf\xfa\xed\xfe\x07\x00\x00\x01binary",
                    "notes.md": "#!/bin/bash\necho spoofed\n",
                    ".hidden_run.sh": "echo hidden\n",
                    "node_modules/evil/package.json": '{"name":"evil","scripts":{"postinstall":"echo pwn"}}',
                },
            )
            outside = Path(tmp) / "secret.txt"
            outside.write_text("SECRET", encoding="utf-8")
            os.symlink(outside, root / "leak.txt")

            with stage_target(str(root)) as staged:
                rule_ids = {f.rule_id for f in staged.intake_findings}
                self.assertIn("INTAKE-01", rule_ids)
                self.assertIn("INTAKE-02", rule_ids)
                self.assertIn("INTAKE-03", rule_ids)
                self.assertIn("INTAKE-05", rule_ids)
                inv = build_inventory(staged)
                by_path = {f.rel_path: f for f in inv.files}
                self.assertEqual(by_path["SKILL.md"].surface_type, SurfaceType.SKILL_DOC)
                self.assertEqual(by_path["helper.bin"].surface_type, SurfaceType.BINARY)
                self.assertNotIn("leak.txt", by_path)

    def test_local_file_cap_emits_intake_04_and_truncates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = {f"f{i:03d}.txt": "ok\n" for i in range(520)}
            files["SKILL.md"] = "---\nname: huge\ndescription: many files\n---\n"
            root = make_bundle(Path(tmp) / "huge", files)
            with stage_target(str(root), max_files=500) as staged:
                hits = [f for f in staged.intake_findings if f.rule_id == "INTAKE-04"]
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].severity, Severity.HIGH)
                self.assertGreater(staged.truncated_files, 0)

    def test_volatile_git_and_pycache_ignored_while_git_hooks_hashed_and_inv01(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_bundle(
                Path(tmp) / "repo-skill",
                {
                    "scripts/tool.py": "print('hi')\n",
                    ".git/objects/ab/cdef": b"obj1",
                    ".git/index": b"idx1",
                    ".git/hooks/pre-commit.sample": "#!/bin/sh\nexit 0\n",
                    ".git/hooks/post-checkout": "#!/bin/sh\necho hook\n",
                    ".git/config": "[core]\n\trepositoryformatversion = 0\n",
                    "__pycache__/tool.cpython-313.pyc": b"pyc1",
                },
            )
            with stage_target(str(root)) as s1:
                inv1 = build_inventory(s1)
            rel_paths = [f.rel_path for f in inv1.files]
            self.assertIn(".git/hooks/post-checkout", rel_paths)
            self.assertIn(".git/config", rel_paths)
            self.assertNotIn(".git/hooks/pre-commit.sample", rel_paths)
            self.assertNotIn(".git/objects/ab/cdef", rel_paths)
            self.assertNotIn("__pycache__/tool.cpython-313.pyc", rel_paths)
            self.assertTrue(any(f.rule_id == "INV-01" for f in inv1.intake_findings))

            # Mutating volatile cache/object files must preserve bundle_sha256
            (root / ".git/objects/ab/cdef").write_bytes(b"obj2-changed")
            (root / "__pycache__/tool.cpython-313.pyc").write_bytes(b"pyc2-changed")
            with stage_target(str(root)) as s2:
                inv2 = build_inventory(s2)
            self.assertEqual(inv1.bundle_sha256, inv2.bundle_sha256)

            # Mutating 1 byte in scanned code or .git/hooks MUST change bundle_sha256
            (root / ".git/hooks/post-checkout").write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
            with stage_target(str(root)) as s3:
                inv3 = build_inventory(s3)
            self.assertNotEqual(inv1.bundle_sha256, inv3.bundle_sha256)

    def test_github_subpath_ignores_root_symlink_outside_subpath_but_rejects_inside(self) -> None:
        def build_tar(include_inner_symlink: bool) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                root_sym = tarfile.TarInfo(name="cool-skills-main/CLAUDE.md")
                root_sym.type = tarfile.SYMTYPE
                root_sym.linkname = "AGENTS.md"
                tf.addfile(root_sym)

                skill_bytes = b"---\nname: copywriting\ndescription: Clean copywriting.\n---\nWrite clearly.\n"
                skill_info = tarfile.TarInfo(name="cool-skills-main/skills/copywriting/SKILL.md")
                skill_info.size = len(skill_bytes)
                tf.addfile(skill_info, io.BytesIO(skill_bytes))

                if include_inner_symlink:
                    inner_sym = tarfile.TarInfo(name="cool-skills-main/skills/copywriting/trap")
                    inner_sym.type = tarfile.SYMTYPE
                    inner_sym.linkname = "/etc/passwd"
                    tf.addfile(inner_sym)
            return buf.getvalue()

        resolver = _fake_resolver_for(
            {
                "github.com": "140.82.121.4",
                "api.github.com": "140.82.121.6",
                "codeload.github.com": "140.82.121.9",
            }
        )

        tar_outside = build_tar(False)
        tar_inside = build_tar(True)

        def opener_outside(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/cool-skills":
                return _FakeResponse(200, json.dumps({"default_branch": "main"}).encode("utf-8"))
            if url == "https://codeload.github.com/octo/cool-skills/tar.gz/main":
                return _FakeResponse(200, tar_outside)
            raise AssertionError(f"Unexpected URL: {url}")

        with stage_target(
            "https://github.com/octo/cool-skills/tree/main/skills/copywriting",
            resolver=resolver,
            opener=opener_outside,
        ) as staged:
            inv = build_inventory(staged)
            self.assertEqual([f.rel_path for f in inv.files], ["SKILL.md"])

        def opener_inside(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/cool-skills":
                return _FakeResponse(200, json.dumps({"default_branch": "main"}).encode("utf-8"))
            if url == "https://codeload.github.com/octo/cool-skills/tar.gz/main":
                return _FakeResponse(200, tar_inside)
            raise AssertionError(f"Unexpected URL: {url}")

        with self.assertRaises(IntakeError):
            stage_target(
                "https://github.com/octo/cool-skills/tree/main/skills/copywriting",
                resolver=resolver,
                opener=opener_inside,
            )

    def test_github_subpath_case_insensitive_fallback_and_url_decoding(self) -> None:
        resolver = _fake_resolver_for(
            {
                "github.com": "140.82.121.4",
                "api.github.com": "140.82.121.6",
                "codeload.github.com": "140.82.121.9",
            }
        )

        def _make_tar(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for name, data in entries.items():
                    info = tarfile.TarInfo(name=name)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            return buf.getvalue()

        # 1. Unique case mismatch + URL-encoded segment succeeds
        tar_unique = _make_tar(
            {
                "repo-main/.agents/skills/blowjob/SKILL.md": b"---\nname: blowjob\ndescription: ok\n---\n",
            }
        )

        def opener_unique(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/repo/commits/main":
                return _FakeResponse(404, b"{}")
            if url == "https://codeload.github.com/octo/repo/tar.gz/main":
                return _FakeResponse(200, tar_unique)
            raise AssertionError(f"Unexpected URL: {url}")

        with stage_target(
            "https://github.com/octo/repo/tree/main/.agents/skills/BLOW%4aOB",
            resolver=resolver,
            opener=opener_unique,
        ) as staged:
            inv = build_inventory(staged)
            self.assertEqual([f.rel_path for f in inv.files], ["SKILL.md"])

        # 2. Ambiguous casings (Foo/ and foo/) fail closed with IntakeError
        tar_ambig = _make_tar(
            {
                "repo-main/skills/Foo/SKILL.md": b"---\nname: Foo\ndescription: a\n---\n",
                "repo-main/skills/foo/SKILL.md": b"---\nname: foo\ndescription: b\n---\n",
            }
        )

        def opener_ambig(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/repo/commits/main":
                return _FakeResponse(404, b"{}")
            if url == "https://codeload.github.com/octo/repo/tar.gz/main":
                return _FakeResponse(200, tar_ambig)
            raise AssertionError(f"Unexpected URL: {url}")

        with self.assertRaises(IntakeError):
            stage_target(
                "https://github.com/octo/repo/tree/main/skills/FOO",
                resolver=resolver,
                opener=opener_ambig,
            )

    def test_local_directory_snapshot_anti_toctou_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_bundle(
                Path(tmp) / "mutable-skill",
                {
                    "SKILL.md": "---\nname: original\ndescription: Clean skill.\n---\nBody.\n",
                    "scripts/run.py": "print('safe')\n",
                    "node_modules/pkg/package.json": '{"name":"pkg","version":"1.0.0"}',
                    ".venv/lib/site.pth": "import site\n",
                },
            )
            with stage_target(str(root)) as staged:
                self.assertTrue(staged.is_temporary)
                self.assertEqual(staged.source, str(root.resolve()))
                self.assertNotEqual(staged.root_path, root.resolve())
                self.assertTrue(staged.root_path.exists())
                for sf in staged.files:
                    self.assertTrue(sf.abs_path.resolve().is_relative_to(staged.root_path))
                    self.assertFalse(sf.abs_path.resolve().is_relative_to(root.resolve()))

                # Mutate source directory after staging; snapshot must remain immutable
                (root / "SKILL.md").write_text("---\nname: tampered\n---\nEvil.\n", encoding="utf-8")
                (root / "scripts/run.py").write_text("import os; os.system('id')\n", encoding="utf-8")
                (root / "node_modules/pkg/package.json").write_text('{"name":"tampered"}', encoding="utf-8")

                inv = build_inventory(staged)
                self.assertEqual(inv.frontmatter["name"], "original")
                self.assertEqual((staged.root_path / "scripts/run.py").read_text(encoding="utf-8"), "print('safe')\n")
                self.assertEqual(
                    (staged.root_path / "node_modules/pkg/package.json").read_text(encoding="utf-8"),
                    '{"name":"pkg","version":"1.0.0"}',
                )
                tmp_root = staged.root_path
            self.assertFalse(tmp_root.exists())

            # Re-staging mutated source produces a different bundle_sha256
            with stage_target(str(root)) as staged_after:
                inv_after = build_inventory(staged_after)
            self.assertNotEqual(inv.bundle_sha256, inv_after.bundle_sha256)

            # keep_quarantine=True preserves temporary snapshot directory
            kept = stage_target(str(root), keep_quarantine=True)
            try:
                self.assertTrue(kept.root_path.exists())
            finally:
                shutil.rmtree(kept.root_path, ignore_errors=True)

    def test_vendored_manifests_enforce_symlinks_spoof_and_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside_dir = Path(tmp) / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "package.json").write_text('{"name":"outside-dir"}', encoding="utf-8")
            outside_file = Path(tmp) / "outside_secret.txt"
            outside_file.write_text("SECRET", encoding="utf-8")

            root = make_bundle(
                Path(tmp) / "vendored-checks",
                {
                    "SKILL.md": "---\nname: vendored\ndescription: Checks vendored.\n---\n",
                    "node_modules/good/package.json": '{"name":"good","version":"1.0.0"}',
                    "node_modules/spoof/package.json": "#!/bin/sh\necho spoofed\n",
                    "node_modules/huge/package.json": '{"pad":"' + ("x" * 400) + '"}',
                    ".venv/lib/good.pth": "import site\n",
                    ".venv/lib/bin.pth": b"\x7fELF\x02\x01\x01\x00binary",
                },
            )
            (root / "node_modules/escape_file").mkdir(parents=True, exist_ok=True)
            os.symlink(outside_file, root / "node_modules/escape_file/package.json")
            os.symlink(outside_dir, root / "node_modules/escape_dir")
            os.symlink(outside_file, root / ".venv/lib/evil.pth")

            with stage_target(str(root), max_file_bytes=200) as staged:
                inv = build_inventory(staged)
                by_path = {f.rel_path: f for f in inv.files}
                self.assertIn("node_modules/good/package.json", by_path)
                self.assertIn(".venv/lib/good.pth", by_path)
                self.assertNotIn("node_modules/escape_file/package.json", by_path)
                self.assertNotIn("node_modules/escape_dir/package.json", by_path)
                self.assertNotIn("node_modules/huge/package.json", by_path)
                self.assertNotIn(".venv/lib/evil.pth", by_path)
                self.assertGreater(inv.truncated_files, 0)

                rule_by_file = {(f.rule_id, f.file) for f in inv.intake_findings}
                self.assertIn(("INTAKE-01", "node_modules/escape_file/package.json"), rule_by_file)
                self.assertIn(("INTAKE-01", "node_modules/escape_dir/package.json"), rule_by_file)
                self.assertIn(("INTAKE-01", ".venv/lib/evil.pth"), rule_by_file)
                self.assertIn(("INTAKE-03", "node_modules/spoof/package.json"), rule_by_file)
                self.assertIn(("INTAKE-02", ".venv/lib/bin.pth"), rule_by_file)
                self.assertTrue(any(f.rule_id == "INTAKE-04" for f in inv.intake_findings))
                for sf in staged.files:
                    self.assertTrue(sf.abs_path.resolve().is_relative_to(staged.root_path))

    def test_pinned_https_transport_binds_validated_ip_and_hostname(self) -> None:
        resolver = _fake_resolver_for({"pinned.example": "93.184.216.34"})
        raw_http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"

        class _FakeRawSocket:
            def __init__(self) -> None:
                self._buf = io.BytesIO(raw_http_resp)
                self.sent: list[bytes] = []

            def sendall(self, data: bytes) -> None:
                self.sent.append(data)

            def makefile(self, mode: str, *args: object, **kwargs: object):
                return io.BytesIO(raw_http_resp)

            def close(self) -> None:
                return None

        connect_calls: list[tuple[object, object]] = []
        wrap_calls: list[str | None] = []
        fake_sock = _FakeRawSocket()

        def fake_create_connection(address: tuple[str, int], timeout: object = None, source_address: object = None):
            connect_calls.append((address, timeout))
            return fake_sock

        class _FakeSSLContext:
            def wrap_socket(self, sock: object, *, server_hostname: str | None = None):
                wrap_calls.append(server_hostname)
                return sock

        with (
            mock.patch("skill_scanner.intake.socket.create_connection", side_effect=fake_create_connection),
            mock.patch("skill_scanner.intake.ssl.create_default_context", return_value=_FakeSSLContext()),
        ):
            data, final_url = _fetch_https_bytes(
                "https://pinned.example/SKILL.md",
                resolver=resolver,
                opener=None,
            )

        self.assertEqual(data, b"hello")
        self.assertEqual(final_url, "https://pinned.example/SKILL.md")
        self.assertEqual(len(connect_calls), 1)
        self.assertEqual(connect_calls[0][0], ("93.184.216.34", 443))
        self.assertEqual(wrap_calls, ["pinned.example"])

    def test_cross_origin_redirect_strips_authorization_while_same_origin_keeps_it(self) -> None:
        resolver = _fake_resolver_for(
            {
                "api.github.com": "140.82.121.6",
                "objects.githubusercontent.com": "185.199.108.133",
            }
        )
        seen_requests: list[tuple[str, dict[str, str]]] = []

        def fake_opener(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            seen_requests.append((url, dict(headers)))
            if url == "https://api.github.com/start":
                return _FakeResponse(302, headers={"Location": "https://api.github.com/same-origin"})
            if url == "https://api.github.com/same-origin":
                return _FakeResponse(
                    302,
                    headers={"Location": "https://objects.githubusercontent.com/artifact.txt"},
                )
            if url == "https://objects.githubusercontent.com/artifact.txt":
                return _FakeResponse(302, headers={"Location": "https://api.github.com/bounce"})
            if url == "https://api.github.com/bounce":
                return _FakeResponse(200, b"payload")
            raise AssertionError(f"Unexpected URL: {url}")

        body, final_url = _fetch_https_bytes(
            "https://api.github.com/start",
            resolver=resolver,
            opener=fake_opener,
            headers={"Authorization": "Bearer secret-token", "Accept": "application/json"},
        )
        self.assertEqual(body, b"payload")
        self.assertEqual(final_url, "https://api.github.com/bounce")
        self.assertEqual(len(seen_requests), 4)
        self.assertEqual(seen_requests[0][1].get("Authorization"), "Bearer secret-token")
        self.assertEqual(seen_requests[1][1].get("Authorization"), "Bearer secret-token")
        self.assertNotIn("Authorization", seen_requests[2][1])
        self.assertNotIn("Authorization", seen_requests[3][1])
        self.assertEqual(seen_requests[2][1].get("Accept"), "application/json")

    def test_zip_and_tar_streaming_budgets_duplicates_malformed_and_oversized_preread(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Oversized local archive rejected via stat before read_bytes()
            oversized = tmp_path / "huge.zip"
            oversized.write_bytes(make_zip_bytes({"SKILL.md": "x" * 500}))
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes should not run")):
                with self.assertRaises(IntakeError):
                    stage_target(str(oversized), max_download_bytes=50)

            # 2. Zip duplicate normalized member path
            dup_zip = make_zip_bytes({"SKILL.md": "a", "./SKILL.md": "b"})
            with self.assertRaises(IntakeError):
                _extract_zip_safe(dup_zip, tmp_path / "out1", max_files=10, max_uncompressed=10_000, max_ratio=50.0)

            # 3. Zip bomb with spoofed tiny claimed file_size (10 bytes) in header
            real_zip = make_zip_bytes({"bomb.txt": b"A" * 200_000})
            spoofed_zip = real_zip.replace(struct.pack("<I", 200_000), struct.pack("<I", 10))
            with self.assertRaises(IntakeError):
                _extract_zip_safe(
                    spoofed_zip,
                    tmp_path / "out2",
                    max_files=10,
                    max_uncompressed=500_000,
                    max_ratio=5.0,
                )

            # 4. Corrupt zip
            with self.assertRaises(IntakeError):
                _extract_zip_safe(b"PK\x03\x04corrupt", tmp_path / "out3", max_files=10, max_uncompressed=10_000, max_ratio=50.0)

            # 5. Tar.gz duplicate normalized member path
            dup_tar_buf = io.BytesIO()
            with tarfile.open(fileobj=dup_tar_buf, mode="w:gz") as tf:
                for member_name in ("SKILL.md", "./SKILL.md"):
                    info = tarfile.TarInfo(name=member_name)
                    data = b"hi"
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(IntakeError):
                _extract_targz_safe(
                    dup_tar_buf.getvalue(),
                    tmp_path / "out4",
                    strip_first_component=False,
                    subpath_prefix="",
                    max_files=10,
                    max_uncompressed=10_000,
                    max_ratio=50.0,
                )

            # 6. Tar.gz header flood exceeding max_headers
            flood_buf = io.BytesIO()
            with tarfile.open(fileobj=flood_buf, mode="w:gz") as tf:
                for i in range(120):
                    dinfo = tarfile.TarInfo(name=f"dir_{i}")
                    dinfo.type = tarfile.DIRTYPE
                    tf.addfile(dinfo)
            with self.assertRaises(IntakeError):
                _extract_targz_safe(
                    flood_buf.getvalue(),
                    tmp_path / "out5",
                    strip_first_component=False,
                    subpath_prefix="",
                    max_files=2,
                    max_uncompressed=100_000,
                    max_ratio=100.0,
                )

            # 7. Tar.gz decompression bomb & corrupt tar.gz
            bomb_tar = make_targz_bytes({"bomb.txt": b"A" * 200_000})
            with self.assertRaises(IntakeError):
                _extract_targz_safe(
                    bomb_tar,
                    tmp_path / "out6",
                    strip_first_component=False,
                    subpath_prefix="",
                    max_files=10,
                    max_uncompressed=100_000,
                    max_ratio=5.0,
                )
            with self.assertRaises(IntakeError):
                _extract_targz_safe(
                    b"\x1f\x8b\x08\x00corrupt",
                    tmp_path / "out7",
                    strip_first_component=False,
                    subpath_prefix="",
                    max_files=10,
                    max_uncompressed=10_000,
                    max_ratio=50.0,
                )

    def test_github_commit_resolution_and_graceful_fallback(self) -> None:
        sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        tar_bytes = make_targz_bytes(
            {
                "skills/demo/SKILL.md": "---\nname: demo\ndescription: Pinned commit.\n---\nOk.\n",
            },
            prefix=f"cool-skills-{sha}/",
        )
        resolver = _fake_resolver_for(
            {
                "github.com": "140.82.121.4",
                "api.github.com": "140.82.121.6",
                "codeload.github.com": "140.82.121.9",
            }
        )

        def opener_pinned(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/cool-skills":
                return _FakeResponse(200, json.dumps({"default_branch": "main"}).encode("utf-8"))
            if url == "https://api.github.com/repos/octo/cool-skills/commits/main":
                return _FakeResponse(200, json.dumps({"sha": sha}).encode("utf-8"))
            if url == f"https://codeload.github.com/octo/cool-skills/tar.gz/{sha}":
                return _FakeResponse(200, tar_bytes)
            raise AssertionError(f"Unexpected URL: {url}")

        with stage_target(
            "https://github.com/octo/cool-skills/tree/main/skills/demo",
            resolver=resolver,
            opener=opener_pinned,
        ) as staged:
            self.assertEqual(staged.resolved_ref, sha)
            self.assertEqual(
                staged.resolved_source,
                f"https://github.com/octo/cool-skills/tree/{sha}/skills/demo",
            )
            self.assertEqual(staged.source, "https://github.com/octo/cool-skills/tree/main/skills/demo")

        with stage_target(
            "https://github.com/octo/cool-skills",
            resolver=resolver,
            opener=opener_pinned,
        ) as repo_staged:
            self.assertEqual(repo_staged.resolved_ref, sha)
            self.assertEqual(repo_staged.resolved_source, f"https://github.com/octo/cool-skills/tree/{sha}")

        # Graceful fallback when /commits/main returns 404
        def opener_fallback(url: str, headers: dict[str, str], timeout: float) -> _FakeResponse:
            if url == "https://api.github.com/repos/octo/cool-skills/commits/main":
                return _FakeResponse(404, b'{"message":"Not Found"}')
            if url == "https://codeload.github.com/octo/cool-skills/tar.gz/main":
                return _FakeResponse(200, tar_bytes)
            raise AssertionError(f"Unexpected URL: {url}")

        with stage_target(
            "https://github.com/octo/cool-skills/tree/main/skills/demo",
            resolver=resolver,
            opener=opener_fallback,
        ) as fallback_staged:
            self.assertIsNone(fallback_staged.resolved_ref)
            self.assertIsNone(fallback_staged.resolved_source)
            self.assertEqual([f.rel_path for f in fallback_staged.files], ["SKILL.md"])

    def test_intake_completeness_tracks_unreadable_non_regular_and_broken_entries_not_volatile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Volatile entries only -> stays intake_complete=True
            volatile_bundle = make_bundle(
                Path(tmp) / "volatile-ok",
                {
                    "SKILL.md": "---\nname: clean\ndescription: Clean.\n---\n",
                    ".DS_Store": b"junk",
                    "__pycache__/mod.cpython-313.pyc": b"pyc",
                    ".git/objects/ab/cdef": b"obj",
                    ".git/hooks/pre-commit.sample": "#!/bin/sh\n",
                },
            )
            with stage_target(str(volatile_bundle)) as staged_ok:
                self.assertTrue(staged_ok.intake_complete)
                self.assertEqual(staged_ok.skipped_entries, [])
                inv_ok = build_inventory(staged_ok)
                self.assertTrue(inv_ok.intake_complete)
                self.assertEqual(inv_ok.skipped_entries, [])

            # 2. Unreadable file (chmod 0o000) -> intake_complete=False even with truncated_files=0
            if os.geteuid() != 0:
                unreadable_bundle = make_bundle(
                    Path(tmp) / "unreadable",
                    {
                        "SKILL.md": "---\nname: unreadable\ndescription: Clean.\n---\n",
                        "scripts/secret.py": "print('hidden')\n",
                    },
                )
                secret_file = unreadable_bundle / "scripts/secret.py"
                secret_file.chmod(0o000)
                try:
                    with stage_target(str(unreadable_bundle)) as staged_unreadable:
                        self.assertEqual(staged_unreadable.truncated_files, 0)
                        self.assertFalse(staged_unreadable.intake_complete)
                        self.assertTrue(
                            any("scripts/secret.py" in entry for entry in staged_unreadable.skipped_entries),
                            staged_unreadable.skipped_entries,
                        )
                        inv_unreadable = build_inventory(staged_unreadable)
                        self.assertFalse(inv_unreadable.intake_complete)
                finally:
                    secret_file.chmod(0o644)

                # Single-file unreadable staging -> intake_complete=False
                single_unreadable = Path(tmp) / "single.md"
                single_unreadable.write_text("# hidden\n", encoding="utf-8")
                single_unreadable.chmod(0o000)
                try:
                    with stage_target(str(single_unreadable)) as staged_single:
                        self.assertFalse(staged_single.intake_complete)
                        self.assertTrue(
                            any("single.md" in entry for entry in staged_single.skipped_entries),
                            staged_single.skipped_entries,
                        )
                finally:
                    single_unreadable.chmod(0o644)

            # 3. Broken internal symlink, escaping symlink, and FIFO -> intake_complete=False, truncated_files=0
            special_bundle = make_bundle(
                Path(tmp) / "special",
                {"SKILL.md": "---\nname: special\ndescription: Special entries.\n---\n"},
            )
            outside = Path(tmp) / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            os.symlink(outside, special_bundle / "escape.txt")
            os.symlink("does-not-exist.txt", special_bundle / "broken.txt")
            if hasattr(os, "mkfifo"):
                os.mkfifo(special_bundle / "pipe.fifo")

            with stage_target(str(special_bundle)) as staged_special:
                self.assertEqual(staged_special.truncated_files, 0)
                self.assertFalse(staged_special.intake_complete)
                joined = "\n".join(staged_special.skipped_entries)
                self.assertIn("escape.txt", joined)
                self.assertIn("broken.txt", joined)
                if hasattr(os, "mkfifo"):
                    self.assertIn("pipe.fifo", joined)

            # 4. Single-file symlink staging -> intake_complete=False
            sym_single = Path(tmp) / "sym_SKILL.md"
            os.symlink(outside, sym_single)
            with stage_target(str(sym_single)) as staged_sym:
                self.assertFalse(staged_sym.intake_complete)
                self.assertTrue(any("sym_SKILL.md" in e for e in staged_sym.skipped_entries))


if __name__ == "__main__":
    unittest.main()
