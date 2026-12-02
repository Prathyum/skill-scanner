# Skill Scanner v1 Implementation Plan

> **For agentic workers:** Follow strict Red-Green TDD per task (`write test -> verify RED -> implement minimal code -> verify GREEN -> commit`). Never add `Co-Authored-By` trailers to commits.

**Goal:** Build Skill Scanner v1 as a zero-dependency Python 3.13 + `uv` static security scanner CLI, SHA-256 receipt verifier, and cross-harness adapter suite (`Antigravity`, `Claude Code`, `Codex CLI`, `OpenCode`), with clean v2/v3 extension seams.

**Architecture:** Five-stage offline pipeline (`intake -> inventory -> static analyzers -> capability diff & sanitized brief -> deduplicated scoring, verdicts, & SHA-256 receipts`) wrapped in a shared `skill-scan` CLI plus portable `SKILL.md` and precision-scoped `PreToolUse` hooks.

**Tech Stack:** Python 3.13 stdlib only (`ast`, `re`, `json`, `urllib.request`, `ipaddress`, `socket`, `tarfile`, `zipfile`, `hashlib`, `pathlib`, `tempfile`, `argparse`, `shlex`, `unicodedata`, `unittest`), `uv`, `hatchling`.

**Spec:** [2026-12-02-skill-scanner-design.md](../specs/2026-12-02-skill-scanner-design.md)

## Global Constraints
- Python >= 3.13 managed via `uv` inside project `.venv/`; zero third-party runtime dependencies in v1 (`dependencies = []`).
- Zero execution of untrusted scripts, installers, or git hooks during intake/scanning (`git clone` forbidden for untrusted URLs).
- HTTPS-only remote fetch with DNS + redirect-hop SSRF validation, 15s timeout, 15 MB download cap, 500 file cap, 2 MB text file cap, 50 MB uncompressed cap, 100:1 zip-bomb ratio guard.
- Deterministic exit codes: `0` (`PASS`), `10` (`WARN`), `20` (`BLOCK`), `2` (`ERROR` / fail-closed).
- Monotonic escalation: no future layer may remove static findings or downgrade static `BLOCK`.
- Zero silent home-directory mutations in code or tests; zero em-dashes or en-dashes in project docs.

## Review Focus
1. SSRF via HTTP redirect hop (`302 Location: http://169.254.169.254/...` or `https://127.0.0.1/...`) must be caught on redirect and fail closed with exit `2` (Task 3).
2. Benign developer skills mentioning `uv run`, official HTTPS docs, or security vocabulary like `"BLOCK"` in fenced prose must calibrate cleanly to `PASS` (`0`) without false positives (Task 4).
3. Volatile `.git/objects/` and `__pycache__/` changes must NOT break `bundle_sha256` receipts, while `.git/hooks/` scripts and `.git/config` execution directives MUST be hashed and caught (`HOOK-02` `BLOCK`) (Task 3 & 4).
4. Normal workspace source paths like `/repo/src/plugins/auth/index.ts` must NEVER trigger `force_ask` in `hook-check`, while nested `plugins/<p>/skills/<s>/` paths resolve receipts across enclosing plugin and skill roots (Task 7).
5. Non-TTY `skill-scan approve <block> --force-unsafe` MUST fail closed with exit `2` and preserve `user_approved=False`, while non-TTY `approve` on `WARN` succeeds per Option A (Task 6).

---

### Task 1: Package Scaffold, Core Models & v2/v3 Seams
- **Files:** `pyproject.toml`, `.python-version`, `.gitignore`, `src/skill_scanner/__init__.py`, `src/skill_scanner/models.py`, `src/skill_scanner/semantic.py`, `src/skill_scanner/sandbox.py`, `src/skill_scanner/cli.py` (stub), `tests/helpers.py`.
- **Check:** `uv sync --offline --python 3.13` and `uv run skill-scan --version`.

### Task 2: Zero-Dep YAML Frontmatter Parser (`frontmatter.py`)
- **Files:** `tests/test_frontmatter.py`, `src/skill_scanner/frontmatter.py`.
- **Interface:** `parse_frontmatter(text: str) -> tuple[dict[str, object], str, list[str]]`.

### Task 3: Quarantine Intake, SSRF/Archive Guards & Inventory (`intake.py`, `inventory.py`)
- **Files:** `tests/test_intake_inventory.py`, `src/skill_scanner/intake.py`, `src/skill_scanner/inventory.py`.
- **Interfaces:** `validate_remote_url`, `parse_github_url`, `stage_target`, `build_inventory`.

### Task 4: Deterministic Static Analyzers (`analyzers/`)
- **Files:** `tests/test_analyzers.py`, `src/skill_scanner/analyzers/{__init__,prompt_injection,code_ast,exfiltration,harness_config}.py`.
- **Interface:** `run_all_analyzers(inventory: BundleInventory) -> tuple[list[Finding], ObservedCapabilities]`.

### Task 5: Capability Diff, Sanitized Brief & Monotonic Scoring (`capabilities.py`, `verdict.py`)
- **Files:** `tests/test_capabilities_verdict.py`, `src/skill_scanner/capabilities.py`, `src/skill_scanner/verdict.py`.
- **Interfaces:** `extract_declared_capabilities`, `diff_capabilities`, `build_review_brief`, `compute_score`, `determine_verdict`, `merge_monotonic_findings`.

### Task 6: SHA-256 Receipts, Approval Boundary & Full Pipeline (`receipts.py`, `pipeline.py`)
- **Files:** `tests/test_receipts_approve.py`, `src/skill_scanner/receipts.py`, `src/skill_scanner/pipeline.py`.
- **Interfaces:** `write_receipt`, `load_receipt`, `verify_bundle_receipt`, `approve_receipt`, `scan_target`.

### Task 7: Precision Hooks, Output Renderers & CLI (`hooks.py`, `renderers.py`, `cli.py`)
- **Files:** `tests/test_hooks.py`, `tests/test_renderers_cli_e2e.py`, `src/skill_scanner/{hooks,renderers,cli}.py`.
- **Interfaces:** `evaluate_hook`, `load_policy`, `render_{text,json,markdown,sarif}`, `main`.

### Task 8: Cross-Harness Adapters, Installer, README & Full E2E Verification
- **Files:** `adapters/skill/skill-scanner/SKILL.md`, `adapters/antigravity-plugin/{plugin.json,hooks.json,skills/skill-scanner/SKILL.md}`, `adapters/claude-code/hooks.example.json`, `src/skill_scanner/installer.py`, `README.md`, `tests/test_installer_selfscan.py`.
- **Check:** Full `uv run python -m unittest discover -s tests -v`, self-scan `PASS (0)`, hook cold-start latency measurement, dry-run install verification.
