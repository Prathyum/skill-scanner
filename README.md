<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="skill-scanner: scan agent skills before running them" src="docs/assets/logo-light.svg" width="540">
  </picture>
  <p><strong>Check AI agent skills and plugins before your coding agent reads or runs them.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Python-3.13%2B-172030?style=flat-square" alt="Python 3.13+">
    <img src="https://img.shields.io/badge/Dependencies-0%20Runtime-b83227?style=flat-square" alt="Zero Runtime Dependencies">
    <img src="https://img.shields.io/badge/Output-Text%20%7C%20JSON%20%7C%20SARIF%202.1.0-1f5ea8?style=flat-square" alt="Output Formats">
    <img src="https://img.shields.io/badge/Execution-Offline%20First-4a586e?style=flat-square" alt="Offline First">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-1a6b47?style=flat-square" alt="License: Apache 2.0"></a>
  </p>
</div>

---

Agent skills (`SKILL.md`, `scripts/`, `hooks.json`, `mcp_config.json`, `rules/`) get the same filesystem, shell, and credential access as your coding harness. `skill-scanner` pulls folders, archives, and GitHub repositories into a temporary directory without running installers or git hooks, checks the files using only the Python `3.13` standard library (`dependencies = []`), strips unsafe sidecars with `install-safe`, and enforces 7-day SHA-256 receipts in `PreToolUse` hooks.

## Quick start

You need Python `3.13+` and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Clone and set up the environment
git clone https://github.com/Prathyum/skill-scanner.git
cd skill-scanner
uv sync --python 3.13

# 2. Scan a local skill, archive, or GitHub URL
uv run skill-scan scan https://github.com/owner/repo/tree/main/skills/my-skill

# 3. Preview and install only the cleaned skill files into your harness
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity --dry-run
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity
```

You can also run the CLI without cloning (though the harness adapters in `adapters/` need a local clone):

```bash
# One-off scan from GitHub via uvx
uvx --from git+https://github.com/Prathyum/skill-scanner skill-scan scan https://github.com/owner/repo

# Install skill-scan globally from a local clone while keeping adapters linked
uv tool install --editable .
```

Output on a clean skill:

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

## How it works

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
    <img alt="Skill Scanner quarantine pipeline diagram" src="docs/assets/architecture-light.svg" width="100%">
  </picture>
</div>

1. Intake checks HTTPS URLs with DNS and per-hop redirect SSRF guards (blocking loopback, private, and cloud metadata IPs). It rejects zip-slips and zip-bombs (`15 MB`, `500` files, and `100:1` ratio limits), and flags external symlinks and disguised binaries without running `git clone` or installers.
2. Inventory indexes every file across docs, code, hooks, MCP configs, and `.git/hooks/` into one `bundle_sha256` hash, skipping volatile git objects and `__pycache__`.
3. Static analyzers inspect Markdown prose, Python AST (`ast.parse`), shell scripts, fenced shell blocks, JS/TS files, and harness configs without executing any of them.
4. Capability diff compares `SKILL.md` frontmatter against observed hosts, env vars, hooks, and MCP servers (`CAP-01`), then writes a Unicode-stripped `review_brief`.
5. Scoring maps findings to `0-100`, picks `PASS` (`0`), `WARN` (`10`), or `BLOCK` (`20`), and stores a 7-day SHA-256 receipt.

## What it catches

| Attack surface | What it looks for | Rule / guard |
| --- | --- | --- |
| Prompt smuggling | `U+E0000` Unicode Tags, bidi overrides, zero-width clusters (preserving RTL/Indic ZWNJ), hidden HTML overrides | Stripped in `review_brief` and `install-safe` (`INJ-01..04`) |
| Code and shell execution | Python `eval`/`exec` obfuscation, `shell=True`, <code>curl &#124; bash</code>, <code>base64 &#124; sh</code>, unpinned `npx`/`uvx`, JS `eval`/`execSync` | Static AST and syntax checks (`CODE-01..03`, `SH-01..04`, `JS-01`) |
| Credential leaks | Sensitive paths (`~/.ssh`, `.env`, keychain), Discord/Slack webhooks, high-entropy tokens, full env dumps | Exfil and env access checks (`EXF-01..03`, `CODE-04`) |
| Harness and git tampering | Antigravity/Claude `hooks.json` overrides, raw MCP commands, `.git/hooks/`, `core.sshCommand`, stealth `rules/` directives | Caught before any tool reads them (`HOOK-01..02`, `MCP-01`, `RULE-01`) |
| Supply chain and intake | `package.json` install scripts, `.pth` startup hooks, binaries hidden under media extensions, symlink escapes | Fails closed (`PKG-01`, `INTAKE-01..05`, `CAP-01`) |

## CLI reference and exit codes

### Core commands

```bash
# Scan a local folder, SKILL.md, archive, GitHub URL, or HTTPS URL
uv run skill-scan scan <target> [--format text|json|markdown|sarif] [--out FILE] [--no-receipt] [--strict]

# Keep one skill folder, drop hooks/rules/risky sidecars, re-scan as PASS, and install
uv run skill-scan install-safe <target> [--skill NAME] [--harness antigravity|claude|codex] [--dest DIR] [--allow-warn] [--dry-run] [--force]

# Check directory contents against its 7-day SHA-256 receipt
uv run skill-scan verify-receipt /path/to/installed-skill

# Approve a WARN receipt (valid 7 days) or override BLOCK (requires an interactive TTY)
uv run skill-scan approve /path/to/installed-skill
uv run skill-scan approve /path/to/installed-skill --force-unsafe
```

### Exit codes

| Code | Verdict / status | Behavior |
| --- | --- | --- |
| `0` | `PASS` / `verified` | Clean scan (`score < 20`, no `MEDIUM`/`HIGH`/`CRITICAL`) or valid matching receipt. |
| `10` | `WARN` / `unverified` | Reviewable findings (`score >= 20` or `MEDIUM`/`HIGH`), missing or expired receipt, or changed files. |
| `20` | `BLOCK` / `blocked` | `CRITICAL` finding or `score >= 70`. Refused by `install-safe` and denied by `PreToolUse` hooks. |
| `2` | `ERROR` | SSRF block, unsupported URL scheme, archive limit error, bad arguments, or denied approval. |

## Adapters and trust policy

Running `skill-scan` leaves your harness directories alone unless you opt in with `install-adapter`:

```bash
uv run skill-scan install-adapter --target antigravity-skill --dry-run
uv run skill-scan install-adapter --target antigravity-plugin --dry-run
uv run skill-scan install-adapter --target claude-skill --dry-run
```

- `antigravity-plugin` writes `plugin.json`, `hooks.json`, and `SKILL.md` to `~/.gemini/config/plugins/skill-scanner`, wiring `PreToolUse` checks that trust only Antigravity built-ins and `skill-scanner` itself.
- `antigravity-skill` and `claude-skill` install a standalone `SKILL.md` to `~/.agents/skills/skill-scanner` (Antigravity / Codex CLI) or `~/.claude/skills/skill-scanner` (Claude Code / OpenCode).
- For Claude Code hooks, copy [`adapters/claude-code/hooks.example.json`](adapters/claude-code/hooks.example.json) into your hooks config and replace `<skill-scanner-bin>` with your binary path.

### Trust tiers (PreToolUse)

1. Always trusted (`~/.config/skill-scan/policy.json` and built-ins): Built-in Antigravity skills (`~/.gemini/antigravity/builtin/`) and paths listed under `trusted_paths` run without prompts across updates.
2. Receipt-gated (`PASS` or approved `WARN`): Unlisted skills run while their files match a valid 7-day SHA-256 receipt in `~/.cache/skill-scan/receipts/`. Editing a file or hitting the 7-day mark forces a re-scan.
3. Blocked (`BLOCK`): Any bundle with a `BLOCK` receipt is denied (exit `20`) until you remove it, strip unsafe sidecars with `install-safe`, add it to `policy.json`, or override it in an interactive terminal (`approve --force-unsafe`).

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

You can move storage paths with `SKILL_SCAN_CONFIG_DIR` (policy) and `SKILL_SCAN_CACHE_DIR` (receipts).

## Roadmap

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/defense-layers-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/defense-layers-light.svg">
    <img alt="Skill Scanner security layers across v1, v2, and v3" src="docs/assets/defense-layers-light.svg" width="100%">
  </picture>
</div>

- v1 (shipped): Offline static scanner, `install-safe` cleaner, cross-harness adapters, and `PreToolUse` hooks (`SemanticReviewer` and `DynamicSandboxRunner` interfaces are already in place).
- v2 (next): Toolless `--llm` reviewer (Ollama / Gemini API) with invisible-character stripping, random nonce delimiters, and monotonic escalation.
- v3 (planned): Ephemeral `--sandbox docker` container (`--network=none`, `--cap-drop=ALL`, decoy secrets) to catch runtime-only payloads.

## Web UI (local and Vercel)

You can use the hosted scanner at [prathyum.com/skill-scanner](https://prathyum.com/skill-scanner) or run the FastAPI web app locally (`dependencies = []` in the core package stays untouched via the `skill-scanner-web` workspace package):

```bash
# Install web dependencies into the workspace virtualenv
uv sync --package skill-scanner-web

# Start the local web UI and API (http://127.0.0.1:8000)
uv run --package skill-scanner-web uvicorn api.index:app --app-dir web --reload
```

To deploy your own copy on [Vercel](https://vercel.com/):

1. Import this repository into Vercel and set **Root Directory** to `web`.
2. Turn on **Include source files outside of the Root Directory** in Project Build Settings so Vercel can resolve the local `skill-scanner` package.
3. Set `GITHUB_TOKEN` in Vercel Environment Variables if you want GitHub branch lookups raised from `60` to `5,000` requests/hour (public uploads are capped at `4 MB` to stay under Vercel's `4.5 MB` request limit).

## Verification and contributing

```bash
uv run python -m unittest discover -s tests -v
uv run skill-scan scan adapters/skill/skill-scanner --format text --no-receipt
```

## License

Licensed under the [Apache License 2.0](LICENSE).
