"""Command-line interface for Skill Scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-scan",
        description="Zero-execution pre-flight security scanner for AI agent skills and plugins.",
    )
    parser.add_argument("--version", action="version", version=f"skill-scan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a local skill, archive, GitHub URL, or HTTPS skill URL.")
    scan_p.add_argument("target", help="Local path, .zip/.tar.gz, GitHub URL, or HTTPS URL.")
    scan_p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    scan_p.add_argument("--out", help="Optional output file path.")
    scan_p.add_argument("--no-receipt", action="store_true", help="Do not write a SHA-256 scan receipt.")
    scan_p.add_argument("--strict", action="store_true", help="Treat WARN findings as BLOCK (exit 20).")
    scan_p.add_argument("--keep-quarantine", action="store_true", help="Keep remote/archive temp dir after scan.")

    ver_p = sub.add_parser("verify-receipt", help="Verify a local skill/plugin directory against its SHA-256 receipt.")
    ver_p.add_argument("path", help="Local skill or plugin directory.")

    app_p = sub.add_parser("approve", help="Approve a WARN (or TTY-confirmed --force-unsafe BLOCK) receipt.")
    app_p.add_argument("target", help="Local path or 64-char bundle SHA-256.")
    app_p.add_argument("--force-unsafe", action="store_true", help="Require interactive TTY confirmation to override BLOCK.")

    hook_p = sub.add_parser("hook-check", help="Evaluate a PreToolUse hook payload from stdin.")
    hook_p.add_argument(
        "--format",
        choices=["auto", "tool-call", "hook-output"],
        default="auto",
        help="Hook event JSON schema (default: auto-detect from stdin).",
    )
    hook_p.add_argument("--harness", dest="_legacy_harness", default=None, help=argparse.SUPPRESS)

    inst_p = sub.add_parser("install-adapter", help="Explicitly install portable skill or hook plugin adapters.")
    inst_p.add_argument("--target", choices=["skill", "plugin"], required=True)
    inst_p.add_argument(
        "--dest",
        help="Optional destination directory (defaults to ~/.agents/skills/skill-scanner or ~/.agents/plugins/skill-scanner).",
    )
    inst_p.add_argument("--dry-run", action="store_true", help="Preview installation paths without modifying disk.")
    inst_p.add_argument("--force", action="store_true", help="Overwrite existing destination files.")

    safe_p = sub.add_parser("install-safe", help="Quarantine-scan, strip unsafe files/hooks, re-verify, and install only clean skill files.")
    safe_p.add_argument("target", help="Local path, .zip/.tar.gz, GitHub URL, or HTTPS URL.")
    safe_p.add_argument("--skill", dest="skill_name", help="Specific skill name/folder when repo bundles multiple skills.")
    safe_p.add_argument(
        "--all",
        dest="install_all",
        action="store_true",
        help="Install all discovered skills in a multi-skill bundle into <dest>/<slug>.",
    )
    safe_p.add_argument(
        "--dest",
        help="Destination skills root (installs into <dest>/<slug>) or exact skill folder. Defaults to ~/.agents/skills/<slug>.",
    )
    safe_p.add_argument("--allow-warn", action="store_true", help="Permit WARN verdict after sanitization (default requires PASS).")
    safe_p.add_argument("--dry-run", action="store_true", help="Preview kept/stripped files without installing.")
    safe_p.add_argument("--force", action="store_true", help="Overwrite existing destination directory.")

    return parser


def _run_scan(args: argparse.Namespace) -> int:
    from .intake import IntakeError
    from .pipeline import scan_target
    from .renderers import render_json, render_markdown, render_sarif, render_text

    try:
        report = scan_target(
            args.target,
            write_receipt_file=not args.no_receipt,
            strict=args.strict,
            keep_quarantine=args.keep_quarantine,
        )
    except IntakeError as exc:
        print(f"skill-scan error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    else:
        rendered = render_text(report, color=sys.stdout.isatty())

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return report.exit_code


def _run_verify(args: argparse.Namespace) -> int:
    from .intake import IntakeError
    from .receipts import verify_bundle_receipt

    target_path = Path(args.path).expanduser()
    if not target_path.exists():
        print(f"skill-scan error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    try:
        status, code, receipt = verify_bundle_receipt(target_path)
    except IntakeError as exc:
        print(f"skill-scan error: {exc}", file=sys.stderr)
        return 2

    payload = {
        "status": status,
        "exit_code": code,
        "path": str(target_path.resolve()),
        "receipt": receipt.to_dict() if receipt else None,
    }
    print(json.dumps(payload, indent=2))
    return code


def _run_approve(args: argparse.Namespace) -> int:
    from .receipts import ApprovalDeniedError, approve_receipt

    try:
        receipt, code = approve_receipt(args.target, force_unsafe=args.force_unsafe)
    except ApprovalDeniedError as exc:
        print(f"skill-scan approval denied: {exc}", file=sys.stderr)
        return 2

    print(
        json.dumps(
            {
                "status": "approved",
                "bundle_sha256": receipt.bundle_sha256,
                "verdict": receipt.verdict,
                "user_approved": receipt.user_approved,
                "approved_at": receipt.approved_at,
            },
            indent=2,
        )
    )
    return code


def _run_hook_check(args: argparse.Namespace) -> int:
    from .hooks import HookFormat, evaluate_hook

    hook_format: HookFormat = args.format
    if hook_format == "auto" and args._legacy_harness is not None:
        hook_format = "hook-output" if args._legacy_harness == "claude-code" else "tool-call"
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except json.JSONDecodeError:
        payload = {}

    decision = evaluate_hook(payload, hook_format=hook_format)
    print(json.dumps(decision))
    return 0


def _run_install_adapter(args: argparse.Namespace) -> int:
    from .installer import install_adapter

    try:
        result = install_adapter(
            args.target,
            dest=Path(args.dest) if args.dest else None,
            dry_run=args.dry_run,
            force=args.force,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"skill-scan install error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2))
    return 0


def _run_install_safe(args: argparse.Namespace) -> int:
    from .intake import IntakeError
    from .sanitizer import (
        MultipleSkillsFoundError,
        SanitizeError,
        SkillNotFoundError,
        UnsafeSkillError,
        install_safe,
    )

    try:
        result = install_safe(
            args.target,
            skill_name=args.skill_name,
            install_all=args.install_all,
            dest=Path(args.dest) if args.dest else None,
            allow_warn=args.allow_warn,
            dry_run=args.dry_run,
            force=args.force,
        )
    except UnsafeSkillError as exc:
        print(f"skill-scan install-safe BLOCKED: {exc}", file=sys.stderr)
        return 20
    except MultipleSkillsFoundError as exc:
        print(f"skill-scan install-safe error: {exc}", file=sys.stderr)
        if exc.candidates:
            print("Available skill candidates:", file=sys.stderr)
            for cand in exc.candidates:
                cid = cand.get("id", cand.get("subpath", "."))
                slug = cand.get("slug", "")
                declared = cand.get("declared_name", "")
                extra = f" (name: {declared})" if declared and declared != slug else ""
                print(f"  - {cid} [slug: {slug}]{extra}", file=sys.stderr)
        return 2
    except SkillNotFoundError as exc:
        print(f"skill-scan install-safe error: {exc}", file=sys.stderr)
        if exc.candidates:
            print("Available skill candidates:", file=sys.stderr)
            for cand in exc.candidates:
                cid = cand.get("id", cand.get("subpath", "."))
                slug = cand.get("slug", "")
                print(f"  - {cid} [slug: {slug}]", file=sys.stderr)
        return 2
    except (IntakeError, SanitizeError, OSError, ValueError) as exc:
        print(f"skill-scan install-safe error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2))
    failed = result.get("failed")
    if isinstance(failed, list) and failed:
        if any(isinstance(item, dict) and item.get("error_type") == "unsafe" for item in failed):
            return 20
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.command == "scan":
        return _run_scan(args)
    if args.command == "verify-receipt":
        return _run_verify(args)
    if args.command == "approve":
        return _run_approve(args)
    if args.command == "hook-check":
        return _run_hook_check(args)
    if args.command == "install-adapter":
        return _run_install_adapter(args)
    if args.command == "install-safe":
        return _run_install_safe(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
