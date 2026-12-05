"""Explicit generic adapter installer with Option B self-trust."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import tempfile
from pathlib import Path
from typing import Literal

from .hooks import _is_recognized_scanner_command, default_config_dir
from .models import ScanReport, Severity, Verdict
from .pipeline import scan_target
from .receipts import default_cache_dir

AdapterTarget = Literal["skill", "plugin"]


class AdapterInstallError(RuntimeError):
    """Raised when an adapter fails pre-publish verification or safe installation."""


def _resolve_repo_root(repo_root: Path | None) -> Path:
    if repo_root is not None:
        return repo_root.resolve()
    return Path(__file__).resolve().parent.parent.parent


def _resolve_scanner_bin(repo_root: Path) -> str:
    candidate = (repo_root / ".venv" / "bin" / "skill-scan").resolve()
    if candidate.exists():
        return str(candidate)
    return "skill-scan"


def _add_trusted_path(policy_path: Path, trusted_dir: Path) -> None:
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, object] = {"trusted_paths": []}
    if policy_path.is_file():
        try:
            loaded = json.loads(policy_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            pass

    existing = data.get("trusted_paths")
    trusted_list: list[str] = [str(x) for x in existing] if isinstance(existing, list) else []
    target_str = str(trusted_dir.resolve())
    if target_str not in trusted_list:
        trusted_list.append(target_str)
    data["trusted_paths"] = trusted_list
    fd, tmp_name = tempfile.mkstemp(prefix=".policy-", suffix=".json", dir=str(policy_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_name, policy_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _stamp_text(content: str, scanner_bin: str) -> str:
    quoted_cmd = shlex.quote(scanner_bin)
    # Replace quoted placeholder first, then bare command placeholder
    out = content.replace('"<skill-scanner-bin>"', f'"{scanner_bin}"')
    return out.replace("<skill-scanner-bin>", quoted_cmd)


def _is_verified_self_hook_manifest(hooks_path: Path) -> bool:
    """Confirm hooks.json declares only recognized skill-scan PreToolUse gate invocations."""
    try:
        data = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict) or list(data.keys()) != ["skill-scanner-gate"]:
        return False
    gate = data.get("skill-scanner-gate")
    if not isinstance(gate, dict) or list(gate.keys()) != ["PreToolUse"]:
        return False
    entries = gate.get("PreToolUse")
    if not isinstance(entries, list) or not entries:
        return False
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        hooks = entry.get("hooks")
        if not isinstance(hooks, list) or not hooks:
            return False
        for hook in hooks:
            if not isinstance(hook, dict) or hook.get("type") != "command":
                return False
            cmd = hook.get("command")
            if not isinstance(cmd, str) or not _is_recognized_scanner_command(cmd):
                return False
            if "hook-check" not in cmd:
                return False
    return True


def _verify_adapter_stage(stage_root: Path, target: AdapterTarget, report: ScanReport) -> None:
    if report.verdict == Verdict.PASS:
        return
    if (
        target == "plugin"
        and report.verdict == Verdict.WARN
        and len(report.findings) == 1
        and report.findings[0].rule_id == "HOOK-01"
        and report.findings[0].severity == Severity.HIGH
        and report.findings[0].file == "hooks.json"
        and _is_verified_self_hook_manifest(stage_root / "hooks.json")
    ):
        return
    raise AdapterInstallError(
        f"Refused adapter '{target}': verification returned {report.verdict} "
        f"(score {report.score}/100); prior installation and trust policy left untouched."
    )


def _restore_policy(policy_path: Path, had_policy: bool, original_policy_bytes: bytes | None) -> None:
    try:
        if had_policy and original_policy_bytes is not None:
            policy_path.parent.mkdir(parents=True, exist_ok=True)
            policy_path.write_bytes(original_policy_bytes)
        elif not had_policy and policy_path.exists():
            policy_path.unlink()
    except OSError:
        pass


def _resolve_adapter_dest(target: AdapterTarget, dest: Path | None, home: Path) -> Path:
    if dest is None:
        if target == "skill":
            return home / ".agents" / "skills" / "skill-scanner"
        return home / ".agents" / "plugins" / "skill-scanner"

    raw_dest = Path(dest).expanduser()
    resolved = raw_dest.resolve()
    known_roots = {
        (home / ".agents" / "skills").resolve(),
        (home / ".agents" / "plugins").resolve(),
        (home / ".claude" / "skills").resolve(),
        (home / ".claude" / "plugins").resolve(),
        (home / ".gemini" / "config" / "plugins").resolve(),
        (home / ".config" / "opencode" / "skills").resolve(),
    }
    if resolved in known_roots:
        return resolved / "skill-scanner"
    if (
        raw_dest.name != "skill-scanner"
        and resolved.is_dir()
        and not (resolved / "SKILL.md").is_file()
        and not (resolved / "plugin.json").is_file()
    ):
        return resolved / "skill-scanner"
    return resolved


def install_adapter(
    target: AdapterTarget,
    *,
    dest: Path | None = None,
    dry_run: bool = False,
    force: bool = False,
    home_dir: Path | None = None,
    cache_dir: Path | None = None,
    config_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, object]:
    """Verify staged adapter before publishing and granting Option B self-trust."""
    home = (home_dir or Path.home()).resolve()
    root = _resolve_repo_root(repo_root)
    scanner_bin = _resolve_scanner_bin(root)
    cfg_dir = (config_dir if config_dir is not None else default_config_dir()).resolve()
    rec_cache = (cache_dir if cache_dir is not None else default_cache_dir()).resolve()

    if target == "skill":
        src_dir = root / "adapters" / "skill" / "skill-scanner"
    elif target == "plugin":
        src_dir = root / "adapters" / "plugin"
    else:
        raise ValueError(f"Unsupported adapter target: {target}")

    dest_dir = _resolve_adapter_dest(target, dest, home)

    if not src_dir.is_dir():
        raise FileNotFoundError(f"Adapter source directory missing: {src_dir}")

    planned_files = sorted(p.relative_to(src_dir).as_posix() for p in src_dir.rglob("*") if p.is_file())
    policy_path = cfg_dir / "policy.json"

    if (dest_dir.exists() or dest_dir.is_symlink()) and not force and not dry_run:
        raise FileExistsError(
            f"Destination already exists: {dest_dir}. Pass --force to overwrite."
        )

    if dry_run:
        with tempfile.TemporaryDirectory(prefix="skill-adapter-dryrun-") as tmp:
            stage_root = Path(tmp) / dest_dir.name
            stage_root.mkdir(parents=True, exist_ok=True)
            for rel in planned_files:
                src_file = src_dir / rel
                dst_file = stage_root / rel
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                dst_file.write_text(_stamp_text(src_file.read_text(encoding="utf-8"), scanner_bin), encoding="utf-8")
            stage_report = scan_target(str(stage_root), write_receipt_file=False)
            _verify_adapter_stage(stage_root, target, stage_report)
        return {
            "status": "dry_run",
            "dry_run": True,
            "target": target,
            "source": str(src_dir),
            "destination": str(dest_dir),
            "scanner_bin": scanner_bin,
            "files": planned_files,
            "policy_path": str(policy_path),
            "self_scan_verdict": str(stage_report.verdict),
            "hook_example": str(root / "adapters" / "hooks" / "pre-tool-use.example.json"),
        }

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    had_policy = policy_path.is_file()
    original_policy_bytes = policy_path.read_bytes() if had_policy else None

    stage_tmp = tempfile.TemporaryDirectory(prefix=f".{dest_dir.name}-stage-", dir=str(dest_dir.parent))
    backup_dir: Path | None = None
    swapped = False
    try:
        stage_root = Path(stage_tmp.name) / dest_dir.name
        stage_root.mkdir(parents=True, exist_ok=True)
        for rel in planned_files:
            src_file = src_dir / rel
            dst_file = stage_root / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            raw = src_file.read_text(encoding="utf-8")
            dst_file.write_text(_stamp_text(raw, scanner_bin), encoding="utf-8")

        # Verify staged adapter BEFORE mutating destination or trust policy
        stage_report = scan_target(str(stage_root), write_receipt_file=False)
        _verify_adapter_stage(stage_root, target, stage_report)

        if dest_dir.exists() or dest_dir.is_symlink():
            backup_dir = dest_dir.with_name(f".{dest_dir.name}.bak-{os.getpid()}-{id(stage_tmp)}")
            dest_dir.rename(backup_dir)

        stage_root.rename(dest_dir)
        swapped = True

        final_report = scan_target(str(dest_dir), cache_dir=rec_cache)
        _verify_adapter_stage(dest_dir, target, final_report)

        # Grant Option B self-trust ONLY after verified publication
        _add_trusted_path(policy_path, dest_dir)
    except Exception:
        _restore_policy(policy_path, had_policy, original_policy_bytes)
        if swapped:
            try:
                if dest_dir.exists() or dest_dir.is_symlink():
                    if dest_dir.is_symlink() or dest_dir.is_file():
                        dest_dir.unlink()
                    else:
                        shutil.rmtree(dest_dir)
            except OSError:
                pass
        if backup_dir is not None and backup_dir.exists() and not (dest_dir.exists() or dest_dir.is_symlink()):
            try:
                backup_dir.rename(dest_dir)
            except OSError:
                pass
        raise
    else:
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
    finally:
        stage_tmp.cleanup()

    return {
        "status": "installed",
        "dry_run": False,
        "target": target,
        "destination": str(dest_dir),
        "scanner_bin": scanner_bin,
        "files": planned_files,
        "policy_path": str(policy_path),
        "self_scan_verdict": str(final_report.verdict),
        "receipt_path": final_report.receipt_path,
    }
