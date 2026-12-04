"""Tests for quarantine intake, SSRF/archive safety bounds, and inventory."""

from __future__ import annotations

import io
import json
import os
import socket
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from skill_scanner.intake import IntakeError, parse_github_url, stage_target, validate_remote_url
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


if __name__ == "__main__":
    unittest.main()
