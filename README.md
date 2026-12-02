# Skill Scanner

Zero-execution static security scanner and cross-harness pre-execution gate for external AI agent skills and plugins (`SKILL.md`, `scripts/`, `hooks.json`, `mcp_config.json`, `plugin.json`, `rules/`).

## Features (v1)

- **Zero-Execution Quarantine:** Inspects local folders, single `SKILL.md` files, `.zip`/`.tar.gz` archives, GitHub repo/tree/blob URLs, and raw HTTPS URLs without executing any scripts, installers, or git hooks.
- **SSRF & Archive Hardening:** Enforces HTTPS-only remote intake with DNS and redirect-hop validation, `15 MB` download caps, `500` file caps, `100:1` zip-bomb ratio limits, and zip-slip/symlink-escape blocking.
- **Complete Bundle Surface:** Scans prompt smuggling (`U+E0000` Tag blocks, bidi overrides, zero-width clusters, hidden HTML directives), Python AST (`ast.parse`), shell scripts and fenced shell blocks, JS/TS, `package.json` install hooks, credential/webhook exfiltration, `.git/hooks/` & `.git/config`, `hooks.json`, `mcp_config.json`, and `rules/`.
- **Declared vs. Actual Capability Diff:** Flags contradictions between `SKILL.md` claims and observed network hosts, environment variables, hooks, or MCP servers (`CAP-01`), and emits a sanitized `review_brief` for harness inspection.
- **Anti-TOCTOU Receipts & Option A/B Enforcement:** Persists 7-day SHA-256 receipts (`PASS` exit `0`, `WARN` exit `10`, `BLOCK` exit `20`, error exit `2`). Agents may approve `WARN` after chat/voice consent; `BLOCK --force-unsafe` requires an interactive human TTY.
- **Cross-Harness Portability:** One standalone Python `3.13` (`uv`, zero external runtime dependencies) CLI powering Antigravity, Claude Code, Codex CLI, OpenCode, plain terminal runs, and SARIF CI pipelines.

## Setup

```bash
uv sync --offline --python 3.13
uv run python -m unittest discover -s tests -v
```

## Usage

```bash
# Scan a local folder, archive, GitHub URL, or raw HTTPS SKILL.md
uv run skill-scan scan /path/to/external-skill
uv run skill-scan scan https://github.com/owner/repo/tree/main/skills/my-skill --format json
uv run skill-scan scan ./bundle --format sarif --out results.sarif

# Verify or approve SHA-256 receipts
uv run skill-scan verify-receipt /path/to/external-skill
uv run skill-scan approve /path/to/external-skill

# Extract and install ONLY verified clean skill files (strips hooks/rules/risky scripts)
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity --dry-run
uv run skill-scan install-safe https://github.com/owner/repo --harness antigravity
```

## Installing Cross-Harness Adapters (Opt-In)

```bash
# Preview paths first without modifying home config directories
uv run skill-scan install-adapter --target antigravity-skill --dry-run
uv run skill-scan install-adapter --target antigravity-plugin --dry-run
uv run skill-scan install-adapter --target claude-skill --dry-run
```

- `antigravity-skill` installs `SKILL.md` into `~/.agents/skills/skill-scanner` (discovered by Antigravity and Codex CLI).
- `claude-skill` installs `SKILL.md` into `~/.claude/skills/skill-scanner` (discovered by Claude Code and OpenCode).
- `antigravity-plugin` installs the full plugin (`plugin.json`, root `hooks.json`, `skills/skill-scanner/SKILL.md`) into `~/.gemini/config/plugins/skill-scanner`, stamping `<repo>/.venv/bin/skill-scan` for `< 50ms` `PreToolUse` gating and trusting only Antigravity built-ins and `skill-scanner` itself.
- `adapters/claude-code/hooks.example.json` provides a ready-to-paste `PreToolUse` snippet for Claude Code (`hookSpecificOutput` JSON contract).

## Roadmap

- **v1 (Shipped):** Deterministic offline static scanner + cross-harness adapters + precision `PreToolUse` hook + v2/v3 seams (`SemanticReviewer`, `DynamicSandboxRunner`).
- **v2 (Next):** Hardened, toolless built-in `--llm` semantic judge (Ollama / Gemini API) with nonce-delimited untrusted inputs and monotonic escalation.
- **v3 (Planned):** Ephemeral `--sandbox docker` canary container seeded with fake decoy secrets (`SANDBOX-01`) to catch evasive runtime payloads.
