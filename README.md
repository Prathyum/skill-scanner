# Skill Scanner

Zero-execution static security scanner, sanitizing skill installer, and cross-harness pre-execution gate for external AI agent skills and plugins (`SKILL.md`, `scripts/`, `references/`, `hooks.json`, `mcp_config.json`, `plugin.json`, `rules/`).

Built on Python `3.13+` using only the Python standard library (`dependencies = []`) so your security scanner adds zero third-party supply-chain dependencies.

## Features (v1)

- **Zero-Execution Quarantine:** Inspects local folders, single `SKILL.md` files, `.zip`/`.tar.gz` archives, GitHub repo/tree/blob URLs, and raw HTTPS URLs without executing any scripts, installers, or git hooks.
- **SSRF & Archive Hardening:** Enforces HTTPS-only remote intake with DNS and redirect-hop validation, `15 MB` download caps, `500` file caps, `100:1` zip-bomb ratio limits, and zip-slip/symlink-escape blocking.
- **Complete Bundle Surface:** Detects prompt smuggling (`U+E0000` Unicode Tags, bidi overrides, zero-width clusters outside legitimate RTL/Indic text, hidden HTML directives), Python AST hazards (`ast.parse`), shell scripts and fenced shell blocks, JS/TS execution and outbound/interpolated network calls, `package.json` install hooks, credential/webhook exfiltration, `.git/hooks/` & `.git/config`, `hooks.json`, `mcp_config.json`, and harness `rules/`.
- **Sanitizing Installer (`install-safe`):** Extracts the target canonical skill folder (deduplicating harness mirror folders), strips hooks, MCP configs, harness rules, tests, binaries, and risky scripts/smuggling, re-scans requiring `PASS` (unless `--allow-warn`), installs cleanly, and writes a SHA-256 receipt.
- **Declared vs. Actual Capability Diff:** Flags contradictions between `SKILL.md` claims and observed network hosts, environment variables, hooks, or MCP servers (`CAP-01`), and emits a sanitized `review_brief` for harness inspection.
- **Anti-TOCTOU Receipts & Option A/B Enforcement:** Persists 7-day SHA-256 receipts (`PASS` exit `0`, `WARN` exit `10`, `BLOCK` exit `20`, error exit `2`). Agents may approve `WARN` after explicit consent; `BLOCK --force-unsafe` requires an interactive human TTY (`OVERRIDE BLOCK`).
- **Cross-Harness Portability:** One standalone CLI powering Antigravity, Claude Code, Codex CLI, OpenCode, plain terminals, and SARIF CI pipelines.

## Installation

### Prerequisites

- Python `3.13+`
- [`uv`](https://docs.astral.sh/uv/) (recommended)

### Clone & Set Up

```bash
git clone <repo-url>
cd skill-scanner
uv sync --python 3.13
uv run python -m unittest discover -s tests -v
```

Optional: expose `skill-scan` globally on your `PATH` (while keeping `adapters/` linked to the repo):

```bash
uv tool install --editable .
```

## CLI Usage

### 1. Scan Any Local Folder, Archive, or Remote URL

```bash
# Scan a local directory or SKILL.md
uv run skill-scan scan /path/to/external-skill

# Scan a GitHub repository or subfolder with JSON output
uv run skill-scan scan https://github.com/owner/repo/tree/main/skills/my-skill --format json

# Generate SARIF 2.1.0 output for CI
uv run skill-scan scan ./bundle --format sarif --out results.sarif

# Treat WARN findings strictly as BLOCK (exit 20)
uv run skill-scan scan ./bundle --strict
```

### 2. Sanitize & Install Only Clean Skill Files (`install-safe`)

When an upstream repo mixes a useful `SKILL.md` with repo hooks, rules overrides, or test/setup scripts, preview and install only the clean skill files:

```bash
# Preview what will be kept vs. stripped (no disk writes to your harness dirs)
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity --dry-run

# Install sanitized skill files and write a fresh PASS receipt
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity

# Multi-skill repository targeting a specific skill and harness (antigravity | claude | codex)
uv run skill-scan install-safe https://github.com/owner/repo --skill my-skill --harness claude
```

### 3. Verify or Approve SHA-256 Receipts

```bash
# Verify that a directory matches an unexpired PASS or user-approved receipt
uv run skill-scan verify-receipt /path/to/installed-skill

# Approve a WARN receipt after reviewing findings (valid for 7 days)
uv run skill-scan approve /path/to/installed-skill

# Override a BLOCK receipt (strictly requires an interactive human terminal)
uv run skill-scan approve /path/to/installed-skill --force-unsafe
```

## Exit Codes

| Exit Code | Verdict / Status | Meaning |
| --- | --- | --- |
| `0` | `PASS` / `verified` | Clean scan (score `< 20`, no `MEDIUM`/`HIGH`/`CRITICAL`) or valid matching receipt. |
| `10` | `WARN` / `unverified` | Moderate findings (`score >= 20` or `MEDIUM`/`HIGH`), missing/expired receipt, or modified files. |
| `20` | `BLOCK` / `blocked` | `CRITICAL` finding or `score >= 70`. Refused by `install-safe` and denied by `PreToolUse` hooks. |
| `2` | `ERROR` | Invalid target/scheme, SSRF rejection, archive cap failure, invalid args, or denied approval. |

## Enabling Cross-Harness Integration (Opt-In)

Running `skill-scan` never modifies your harness directories automatically. Opt in explicitly with `install-adapter`:

```bash
# Preview target paths first
uv run skill-scan install-adapter --target antigravity-skill --dry-run
uv run skill-scan install-adapter --target antigravity-plugin --dry-run
uv run skill-scan install-adapter --target claude-skill --dry-run
```

- `antigravity-skill` installs the portable `SKILL.md` gate into `~/.agents/skills/skill-scanner` (discovered by Antigravity and Codex CLI).
- `claude-skill` installs `SKILL.md` into `~/.claude/skills/skill-scanner` (discovered by Claude Code and OpenCode).
- `antigravity-plugin` installs the full plugin (`plugin.json`, root `hooks.json`, `skills/skill-scanner/SKILL.md`) into `~/.gemini/config/plugins/skill-scanner`, stamping `<repo>/.venv/bin/skill-scan` for fast `PreToolUse` gating and trusting only Antigravity built-ins and `skill-scanner` itself by default.
- `adapters/claude-code/hooks.example.json` provides a ready-to-paste `PreToolUse` snippet for Claude Code (`hookSpecificOutput` JSON contract). Replace `<skill-scanner-bin>` with the full path to your `skill-scan` binary.

## Trust & Policy Model

When `PreToolUse` hook gating (`skill-scan hook-check`) is active, access follows three levels:

1. **Always Trusted (`~/.config/skill-scan/policy.json` + Built-ins):** Antigravity built-ins (`~/.gemini/antigravity/builtin/`) are trusted automatically, alongside any local directories you explicitly list in `~/.config/skill-scan/policy.json` (zero prompts, persists across file edits).
2. **Receipt-Gated (`PASS` or Approved `WARN`):** Items not in `policy.json` run automatically as long as their SHA-256 fingerprint matches an unexpired 7-day receipt in `~/.cache/skill-scan/receipts/`. Editing any file or letting 7 days elapse invalidates the receipt and prompts a re-scan.
3. **Blocked (`BLOCK`):** Items with a `BLOCK` receipt (`CRITICAL` finding or `score >= 70`) are denied (`deny` / exit `20`) until reviewed, sanitized with `install-safe`, added to `policy.json`, or overridden interactively in a human TTY.

Example `~/.config/skill-scan/policy.json` (list only directories you explicitly trust):

```json
{
  "trusted_paths": [
    "~/.gemini/config/plugins/skill-scanner",
    "~/.gemini/config/plugins/your-trusted-plugin",
    "~/.claude/skills/your-trusted-skill"
  ]
}
```

Optional environment overrides: `SKILL_SCAN_CONFIG_DIR` (changes policy directory) and `SKILL_SCAN_CACHE_DIR` (changes receipt cache directory).

## Development & Tests

```bash
uv run python -m unittest discover -s tests -v
uv run skill-scan scan adapters/skill/skill-scanner --format text --no-receipt
```

## Roadmap

- **v1 (Shipped):** Deterministic offline static scanner + `install-safe` sanitizer + cross-harness adapters + precision `PreToolUse` hook + v2/v3 seams (`SemanticReviewer`, `DynamicSandboxRunner`).
- **v2 (Next):** Hardened, toolless built-in `--llm` semantic judge (Ollama / Gemini API) with nonce-delimited untrusted inputs and monotonic escalation.
- **v3 (Planned):** Ephemeral `--sandbox docker` canary container seeded with fake decoy secrets (`SANDBOX-01`) to catch evasive runtime payloads.
