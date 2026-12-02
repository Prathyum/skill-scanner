"""Explicit cross-harness adapter installer with Option B self-trust."""

from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path
from typing import Literal

from .hooks import default_config_dir
from .pipeline import scan_target
from .receipts import default_cache_dir

AdapterTarget = Literal["antigravity-skill", "antigravity-plugin", "claude-skill"]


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
    policy_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _stamp_text(content: str, scanner_bin: str) -> str:
    quoted_cmd = shlex.quote(scanner_bin)
    # Replace quoted placeholder first, then bare command placeholder
    out = content.replace('"<skill-scanner-bin>"', f'"{scanner_bin}"')
    return out.replace("<skill-scanner-bin>", quoted_cmd)


def install_adapter(
    target: AdapterTarget,
    *,
    dry_run: bool = False,
    force: bool = False,
    home_dir: Path | None = None,
    cache_dir: Path | None = None,
    config_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, object]:
    """Explicitly install an adapter bundle into user config dirs with self-trust only."""
    home = (home_dir or Path.home()).resolve()
    root = _resolve_repo_root(repo_root)
    scanner_bin = _resolve_scanner_bin(root)
    cfg_dir = (config_dir if config_dir is not None else default_config_dir()).resolve()
    rec_cache = (cache_dir if cache_dir is not None else default_cache_dir()).resolve()

    if target == "antigravity-skill":
        src_dir = root / "adapters" / "skill" / "skill-scanner"
        dest_dir = home / ".agents" / "skills" / "skill-scanner"
    elif target == "claude-skill":
        src_dir = root / "adapters" / "skill" / "skill-scanner"
        dest_dir = home / ".claude" / "skills" / "skill-scanner"
    elif target == "antigravity-plugin":
        src_dir = root / "adapters" / "antigravity-plugin"
        dest_dir = home / ".gemini" / "config" / "plugins" / "skill-scanner"
    else:
        raise ValueError(f"Unsupported adapter target: {target}")

    if not src_dir.is_dir():
        raise FileNotFoundError(f"Adapter source directory missing: {src_dir}")

    planned_files = sorted(p.relative_to(src_dir).as_posix() for p in src_dir.rglob("*") if p.is_file())
    policy_path = cfg_dir / "policy.json"

    if dry_run:
        return {
            "status": "dry_run",
            "dry_run": True,
            "target": target,
            "source": str(src_dir),
            "destination": str(dest_dir),
            "scanner_bin": scanner_bin,
            "files": planned_files,
            "policy_path": str(policy_path),
            "claude_hook_example": str(root / "adapters" / "claude-code" / "hooks.example.json"),
        }

    if dest_dir.exists():
        if not force:
            raise FileExistsError(
                f"Destination already exists: {dest_dir}. Pass --force to overwrite."
            )
        shutil.rmtree(dest_dir)

    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel in planned_files:
        src_file = src_dir / rel
        dst_file = dest_dir / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        raw = src_file.read_text(encoding="utf-8")
        dst_file.write_text(_stamp_text(raw, scanner_bin), encoding="utf-8")

    # Option B: self-trust ONLY this installed skill-scanner adapter and write its receipt
    _add_trusted_path(policy_path, dest_dir)
    report = scan_target(str(dest_dir), cache_dir=rec_cache)

    return {
        "status": "installed",
        "dry_run": False,
        "target": target,
        "destination": str(dest_dir),
        "scanner_bin": scanner_bin,
        "files": planned_files,
        "policy_path": str(policy_path),
        "self_scan_verdict": str(report.verdict),
        "receipt_path": report.receipt_path,
    }
