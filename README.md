<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="skill-scanner: Zero-execution security gate for AI agent skills" src="docs/assets/logo-light.svg" width="540">
  </picture>
  <p><strong>Inspect, sanitize, and gate untrusted AI agent skills and plugins before your coding agent ever reads or executes them.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Python-3.13%2B-172030?style=flat-square" alt="Python 3.13+">
    <img src="https://img.shields.io/badge/Dependencies-0%20Runtime-b83227?style=flat-square" alt="Zero Runtime Dependencies">
    <img src="https://img.shields.io/badge/Output-Text%20%7C%20JSON%20%7C%20SARIF%202.1.0-1f5ea8?style=flat-square" alt="Output Formats">
    <img src="https://img.shields.io/badge/Execution-Offline%20First-4a586e?style=flat-square" alt="Offline First">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-1a6b47?style=flat-square" alt="License: Apache 2.0"></a>
  </p>
</div>

---

AI agent skills (`SKILL.md`, `scripts/`, `hooks.json`, `mcp_config.json`, `rules/`) inherit the full filesystem, shell, and credential access of your coding harness. `skill-scanner` stages external folders, archives, and GitHub repositories inside a read-only quarantine using only the Python `3.13` standard library (`dependencies = []`), checks every surface deterministically, strips dangerous files cleanly with `install-safe`, and enforces 7-day SHA-256 receipts via `PreToolUse` hooks.

## Quick Start (30 Seconds)

**Prerequisites:** Python `3.13+` and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Clone and set up the offline-capable environment
git clone https://github.com/Prathyum/skill-scanner.git
cd skill-scanner
uv sync --python 3.13

# 2. Run a pre-flight scan on any local skill, archive, or GitHub URL
uv run skill-scan scan https://github.com/owner/repo/tree/main/skills/my-skill

# 3. Preview and install only the sanitized skill files into your harness
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity --dry-run
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity
```

Or run the CLI directly without cloning (note: harness adapters in `adapters/` require a clone):

```bash
# One-shot scan from GitHub via uvx
uvx --from git+https://github.com/Prathyum/skill-scanner skill-scan scan https://github.com/owner/repo

# Or expose skill-scan globally from a local clone while keeping adapters linked
uv tool install --editable .
```

Example terminal result on a clean skill:

```text
Skill Scanner 0.1.0
Source:        https://github.com/owner/repo/tree/main/skills/my-skill
Verdict:       PASS (score 0/100, exit 0)
Bundle SHA256: f6c7b888788c63f6... (3 files)

Capability Diff:
  - [MATCH] Network Access: claimed=None | observed=None
  - [MATCH] Secrets / Env: claimed=None | observed=None

Findings: None
```

## How It Works

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
    <img alt="Skill Scanner zero-execution quarantine architecture diagram" src="docs/assets/architecture-light.svg" width="100%">
  </picture>
</div>

1. **Quarantine Intake:** Validates HTTPS-only URLs with DNS and per-hop redirect SSRF protection (blocking loopback, private, and cloud metadata IPs), rejects zip-slips and zip-bombs (`15 MB` / `500` files / `100:1` ratio caps), and flags external symlinks and disguised binaries without running `git clone` or installers.
2. **Surface Inventory & Bundle Hash:** Indexes every file across docs, code, hooks, MCP configs, and `.git/hooks/` into a deterministic `bundle_sha256` (excluding volatile git objects and `__pycache__`).
3. **Static Analyzers:** Runs zero-execution inspection across Markdown prose, Python AST (`ast.parse`), shell scripts, fenced shell blocks, JS/TS scripts, and harness configs.
4. **Capability Diff & Review Brief:** Compares declared `SKILL.md` metadata against observed hosts, env vars, hooks, and MCP servers (`CAP-01`), generating a Unicode-stripped `review_brief` for harness inspection.
5. **Deduplicated Scoring & Receipts:** Computes a `0-100` score, maps `PASS` (`0`), `WARN` (`10`), or `BLOCK` (`20`), and caches a 7-day SHA-256 receipt.

## What It Catches

| Attack Surface | Rules & Detections | Protection / Guard |
| --- | --- | --- |
| **Prompt Smuggling** | `U+E0000` Unicode Tags, bidi overrides, zero-width clusters (preserving legitimate RTL/Indic ZWNJ), hidden HTML overrides | Stripped in `review_brief` and `install-safe` (`INJ-01..04`) |
| **Code & Shell Execution** | Python `eval`/`exec` obfuscation, `shell=True`, <code>curl &#124; bash</code>, <code>base64 &#124; sh</code>, unpinned `npx`/`uvx`, JS `eval`/`execSync` | Static AST & syntax checks (`CODE-01..03`, `SH-01..04`, `JS-01`) |
| **Credential Exfiltration** | Sensitive paths (`~/.ssh`, `.env`, keychain), Discord/Slack webhooks, high-entropy secrets, wholesale env dumps | Active-exfil & env access correlation (`EXF-01..03`, `CODE-04`) |
| **Harness & Git Tampering** | Antigravity/Claude `hooks.json` overrides, raw MCP commands, `.git/hooks/`, `core.sshCommand`, stealth `rules/` directives | Caught before any tool reads or executes (`HOOK-01..02`, `MCP-01`, `RULE-01`) |
| **Supply Chain & Intake** | `package.json` install lifecycle scripts, `.pth` startup hooks, spoofed binaries under media extensions, symlink escapes | Fails closed or blocks (`PKG-01`, `INTAKE-01..05`, `CAP-01`) |

## CLI Reference & Exit Codes

### Core Commands

```bash
# Scan a local folder, SKILL.md, archive, GitHub URL, or HTTPS URL
uv run skill-scan scan <target> [--format text|json|markdown|sarif] [--out FILE] [--no-receipt] [--strict]

# Extract canonical skill folder, strip hooks/rules/risky sidecars, re-verify PASS, and install
uv run skill-scan install-safe <target> [--skill NAME] [--harness antigravity|claude|codex] [--dest DIR] [--allow-warn] [--dry-run] [--force]

# Verify directory contents against its 7-day SHA-256 receipt
uv run skill-scan verify-receipt /path/to/installed-skill

# Approve a WARN receipt (valid 7 days) or override BLOCK (requires interactive human TTY)
uv run skill-scan approve /path/to/installed-skill
uv run skill-scan approve /path/to/installed-skill --force-unsafe
```

### Exit Codes

| Code | Verdict / Status | Behavior |
| --- | --- | --- |
| `0` | `PASS` / `verified` | Clean scan (`score < 20`, no `MEDIUM`/`HIGH`/`CRITICAL`) or valid matching receipt. |
| `10` | `WARN` / `unverified` | Reviewable findings (`score >= 20` or `MEDIUM`/`HIGH`), missing/expired receipt, or modified files. |
| `20` | `BLOCK` / `blocked` | `CRITICAL` finding or `score >= 70`. Refused by `install-safe` and denied by `PreToolUse` hooks. |
| `2` | `ERROR` | SSRF rejection, unsupported URL scheme, archive cap error, invalid args, or denied approval. |

## Cross-Harness Adapters & Trust Policy

Running `skill-scan` never modifies your harness directories silently. Opt in explicitly with `install-adapter`:

```bash
uv run skill-scan install-adapter --target antigravity-skill --dry-run
uv run skill-scan install-adapter --target antigravity-plugin --dry-run
uv run skill-scan install-adapter --target claude-skill --dry-run
```

- **Antigravity Plugin (`antigravity-plugin`):** Installs `plugin.json`, `hooks.json`, and `SKILL.md` into `~/.gemini/config/plugins/skill-scanner`, wiring sub-50ms `PreToolUse` gating and trusting only Antigravity built-ins plus `skill-scanner` itself by default.
- **Portable Skills (`antigravity-skill` / `claude-skill`):** Installs standalone `SKILL.md` into `~/.agents/skills/skill-scanner` (Antigravity / Codex CLI) or `~/.claude/skills/skill-scanner` (Claude Code / OpenCode).
- **Claude Code Hooks:** Copy [`adapters/claude-code/hooks.example.json`](adapters/claude-code/hooks.example.json) into your Claude Code hooks config and replace `<skill-scanner-bin>` with your binary path (`hookSpecificOutput` JSON contract).

### Three-Tier Trust Model (`PreToolUse`)

1. **Always Trusted (`~/.config/skill-scan/policy.json` + Built-ins):** Built-in Antigravity skills (`~/.gemini/antigravity/builtin/`) and directories you explicitly list under `trusted_paths` run without prompts even across updates.
2. **Receipt-Gated (`PASS` or Approved `WARN`):** Unlisted skills run automatically while their files match an unexpired 7-day SHA-256 receipt in `~/.cache/skill-scan/receipts/`. Any file modification or 7-day expiry triggers a fresh re-scan.
3. **Blocked (`BLOCK`):** Any bundle with a `BLOCK` receipt is hard-denied (`deny` / exit `20`) until removed, stripped cleanly via `install-safe`, allowlisted in `policy.json`, or overridden interactively in a human TTY (`approve --force-unsafe`).

Example `~/.config/skill-scan/policy.json`:

```json
{
  "trusted_paths": [
    "~/.gemini/config/plugins/skill-scanner",
    "~/.gemini/config/plugins/your-trusted-plugin",
    "~/.claude/skills/your-trusted-skill"
  ]
}
```

Override storage locations with `SKILL_SCAN_CONFIG_DIR` (policy) and `SKILL_SCAN_CACHE_DIR` (receipts).

## Defense-in-Depth Roadmap

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/defense-layers-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/defense-layers-light.svg">
    <img alt="Skill Scanner compensating security layers across v1, v2, and v3" src="docs/assets/defense-layers-light.svg" width="100%">
  </picture>
</div>

- **v1 (Shipped):** Deterministic offline static scanner, `install-safe` sanitizer, cross-harness adapters, and precision `PreToolUse` gating (`SemanticReviewer` and `DynamicSandboxRunner` seams built in).
- **v2 (Next):** Hardened, toolless built-in `--llm` judge (Ollama / Gemini API) with invisible-character stripping, randomized nonce delimiters, and monotonic escalation.
- **v3 (Planned):** Ephemeral `--sandbox docker` canary container (`--network=none`, `--cap-drop=ALL`, seeded fake decoy secrets) to catch container-aware or runtime-obfuscated payloads.

## Web UI (Local & Vercel)

Run the lightweight FastAPI web UI locally (`dependencies = []` in the core CLI remains untouched via the optional `skill-scanner-web` workspace package):

```bash
# Install web dependencies into the workspace virtualenv
uv sync --package skill-scanner-web

# Start the local web UI and API (open http://127.0.0.1:8000)
uv run --package skill-scanner-web uvicorn api.index:app --app-dir web --reload
```

To deploy publicly on [Vercel](https://vercel.com/) with zero-retention ephemeral scanning:

1. Import this repository into Vercel and set **Root Directory** to `web`.
2. Keep **Include source files outside of the Root Directory** enabled in Project Build Settings so Vercel resolves the local `skill-scanner` package cleanly.
3. Optionally set `GITHUB_TOKEN` in Vercel Environment Variables to raise GitHub branch-lookup limits from `60` to `5,000` requests/hour (public uploads are automatically capped at `4 MB` inside Vercel's `4.5 MB` request body ceiling).

## Verification & Contributing

```bash
uv run python -m unittest discover -s tests -v
uv run skill-scan scan adapters/skill/skill-scanner --format text --no-receipt
```

## License

Licensed under the [Apache License 2.0](LICENSE).
