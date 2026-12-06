<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="skill-scanner: scan agent skills before running them" src="docs/assets/logo-light.svg" width="340">
  </picture>
  <p><strong>Inspect AI agent skills before they touch your workspace.</strong></p>
  <p>
    <a href="https://prathyum.com/skill-scanner"><img src="https://img.shields.io/badge/Try%20Live-prathyum.com%2Fskill--scanner-0e6b47?style=flat-square" alt="Try Live at prathyum.com/skill-scanner"></a>
    <img src="https://img.shields.io/badge/Python-3.13%2B-172030?style=flat-square" alt="Python 3.13+">
    <img src="https://img.shields.io/badge/Dependencies-0%20Runtime-b83227?style=flat-square" alt="Zero Runtime Dependencies">
    <img src="https://img.shields.io/badge/Output-Text%20%7C%20JSON%20%7C%20SARIF%202.1.0-1f5ea8?style=flat-square" alt="Output Formats">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-4a586e?style=flat-square" alt="License: Apache 2.0"></a>
  </p>
  <p><a href="https://prathyum.com/skill-scanner"><strong>Scan a skill online now</strong></a> (zero-execution static checks, exports a clean .zip) or <a href="#quick-start-cli">run the CLI locally</a>.</p>
</div>

---

Agent skills (`SKILL.md`, `scripts/`, `hooks.json`, `.mcp.json`, plugins) inherit your coding agent's filesystem, shell, and credential access across any agent harness or coding application.

**`skill-scanner`** runs a zero-execution static security audit on folders, archives, and GitHub URLs (Python `3.13` stdlib only), strips risky sidecars with `install-safe`, and verifies installed skills against 7-day SHA-256 receipts. Read the [background write-up](https://prathyum.com/gyan/skill-scanner) or run a one-off check right from GitHub:

```bash
uvx --from git+https://github.com/Prathyum/skill-scanner skill-scan scan https://github.com/owner/repo
```

| Capability | Web app (`prathyum.com/skill-scanner`) | CLI (`skill-scan`) |
| --- | --- | --- |
| One-off URL, folder, or archive scan | Yes (up to 4 MB upload) | Yes (up to 15 MB) |
| Selective clean `.zip` export & reports | Yes | Yes |
| Direct `install-safe` (single or `--all`) | No | Yes |
| 7-day SHA-256 receipts & `PreToolUse` auto-scan hook | No | Yes |

## Try it online at prathyum.com/skill-scanner

Paste any public GitHub skill URL or drop a local folder at **[prathyum.com/skill-scanner](https://prathyum.com/skill-scanner)** to inspect it in seconds:

- **Risk dossier:** Score (`0-100`), clickable severity filters, dynamic capability diffs, and `CRITICAL`-first findings.
- **Selective `.zip` cleaning:** Pick clean skills from multi-skill repos, strip hooks/rules/binaries, preview diffs, and download a re-scanned `.zip`.
- **Portable exports:** Print/PDF, HTML, Markdown, SARIF `2.1.0`, or raw JSON.
- **Ephemeral staging & strict CSP:** Uploads stage briefly in isolated temporary storage during inspection and delete automatically once finished, `sessionStorage` strips bulky exports, finding messages/snippets, and URL query strings while retaining recovery metadata, and the UI runs with zero `innerHTML` and strict CSP.

## When to use Skill Scanner

- **Audit an untrusted agent skill before installing:** Inspect `SKILL.md`, hooks, `.mcp.json`, and bundled scripts without running `git clone` or executing repo code.
- **Detect hidden prompt injection and malicious hooks:** Flag invisible Unicode tags, directive HTML comments, `curl | bash` installers, `eval`/`exec` obfuscation, and credential path reads.
- **Verify installed skills with receipts:** Write a 7-day SHA-256 receipt on disk and re-check it on `PreToolUse` so unscanned, modified, or expired skills are automatically re-scanned before the agent runs them.

## Quick start (CLI)

You need Python `3.13+` and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Clone and set up the project environment
git clone https://github.com/Prathyum/skill-scanner.git
cd skill-scanner
uv sync --python 3.13

# 2. Scan a local skill, archive, or GitHub URL
uv run skill-scan scan https://github.com/owner/repo/tree/main/skills/my-skill

# 3. Preview and install only cleaned skill files (defaults to ~/.agents/skills/<slug>)
uv run skill-scan install-safe https://github.com/owner/repo --dry-run
uv run skill-scan install-safe https://github.com/owner/repo

# Or install into a custom skills root (or batch-install a multi-skill repo with --all)
uv run skill-scan install-safe https://github.com/owner/repo --all --dest ~/.agents/skills
```

Prefer running without cloning? Use `uvx` for one-off checks (harness adapters in `adapters/` still require a local clone):

```bash
# Run a one-off scan straight from GitHub
uvx --from git+https://github.com/Prathyum/skill-scanner skill-scan scan https://github.com/owner/repo

# Or install globally from a local clone while keeping adapters linked
uv tool install --editable .
```

Example output on a clean skill:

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

1. **Intake:** Validates HTTPS URLs with DNS and per-hop redirect SSRF guards (blocking loopback, private, and cloud metadata IPs) and enforces zip-slip and zip-bomb caps (`15 MB`, `500` files, `100:1` decompression ratio; for repositories larger than `15 MB`, sparse-clone locally and scan the skill folder directly). For GitHub `/tree/<ref>/<subpath>` tarballs, it filters to the requested folder first (with unique case-insensitive subpath fallback) and rejects any symlink, hardlink, or disguised binary inside the target bundle without running `git clone` or installers.
2. **Inventory:** Indexes every file across docs, code, hooks, MCP configs, and `.git/hooks/` into one deterministic `bundle_sha256`, skipping volatile git objects and `__pycache__`.
3. **Static analyzers:** Inspects Markdown prose, Python AST (`ast.parse`), shell scripts, fenced shell blocks, JavaScript/TypeScript files, `package.json`, and harness configs offline with zero execution.
4. **Capability diff:** Compares `SKILL.md` frontmatter against observed network hosts, env vars, hooks, and MCP servers (`CAP-01`), then generates a Unicode-stripped `review_brief`.
5. **Verdict & receipts:** Scores deduplicated findings (`0-100`), assigns `PASS` (`0`), `WARN` (`10`), or `BLOCK` (`20`), and records a 7-day SHA-256 receipt (human approvals carry an independent 7-day expiry that rescans do not extend).

## What it catches

| Attack surface | What it detects | Rule / guard |
| --- | --- | --- |
| Prompt smuggling | `U+E0000` Unicode Tags, bidi overrides, zero-width smuggling (preserving RTL/Indic ZWNJ), hidden directive HTML comments | Stripped in `review_brief` and `install-safe` (`INJ-01..04`) |
| Code & shell execution | Python `eval`/`exec` obfuscation, `shell=True`, <code>curl &#124; bash</code>, <code>base64 &#124; sh</code>, unpinned `npx`/`uvx`, JS `eval`/`execSync` | Static AST & syntax checks (`CODE-01..03`, `SH-01..04`, `JS-01`) |
| Credential leaks | Sensitive paths (`~/.ssh`, `.env`, keychain), Discord/Slack webhooks, high-entropy tokens, full env dumps | Exfil & env checks (`EXF-01..03`, `CODE-04`) |
| Harness & git tampering | Agent `hooks.json` overrides, raw MCP commands, `.git/hooks/`, `core.sshCommand`, stealth `rules/` directives | Blocked or stripped (`HOOK-01..02`, `MCP-01`, `RULE-01`) |
| Supply chain & intake | `package.json` install scripts, `.pth` startup hooks, binaries disguised under media extensions, symlink escapes | Fails closed (`PKG-01`, `INTAKE-01..05`, `CAP-01`) |

## CLI reference and exit codes

### Core commands

```bash
# Scan a local folder, SKILL.md, archive, GitHub URL, or HTTPS URL
uv run skill-scan scan <target> [--format text|json|markdown|sarif] [--out FILE] [--no-receipt] [--strict]

# Keep one skill (or all skills with --all), strip hooks/rules/risky sidecars, re-scan as PASS, and install
uv run skill-scan install-safe <target> [--skill NAME | --all] [--dest DIR] [--allow-warn] [--dry-run] [--force]

# Verify directory contents against a 7-day SHA-256 receipt
uv run skill-scan verify-receipt /path/to/installed-skill

# Approve a WARN receipt (valid 7 days) or override BLOCK (requires interactive TTY)
uv run skill-scan approve /path/to/installed-skill
uv run skill-scan approve /path/to/installed-skill --force-unsafe
```

### Exit codes

| Code | Verdict / status | Behavior |
| --- | --- | --- |
| `0` | `PASS` / `verified` | Clean scan (`score < 20`, no `MEDIUM`/`HIGH`/`CRITICAL`) or valid matching receipt. |
| `10` | `WARN` / `unverified` | Reviewable findings (`score >= 20` or `MEDIUM`/`HIGH`), missing or expired receipt, or modified files. |
| `20` | `BLOCK` / `blocked` | `CRITICAL` finding or `score >= 70`. Refused by `install-safe` and denied by `PreToolUse` hooks. |
| `2` | `ERROR` | SSRF block, unsupported URL scheme, archive limit violation, bad arguments, or denied approval. |

## Adapters and trust policy

Running `skill-scan` leaves your agent directories untouched until you opt in with `install-adapter`:

```bash
uv run skill-scan install-adapter --target skill --dry-run
uv run skill-scan install-adapter --target plugin --dry-run
```

- `plugin` installs `plugin.json`, `hooks.json`, and `SKILL.md` to `~/.agents/plugins/skill-scanner` (or a custom `--dest`), wiring `PreToolUse` checks that trust only built-in customizations and `skill-scanner` itself.
- `skill` installs a standalone `SKILL.md` to `~/.agents/skills/skill-scanner` (or a custom `--dest`, e.g. your agent's skills root).
- For agents using the `{hooks: {PreToolUse: ...}}` hook schema, copy [`adapters/hooks/pre-tool-use.example.json`](adapters/hooks/pre-tool-use.example.json) into your hooks config and point `<skill-scanner-bin>` at your binary path (`hook-check` auto-detects the payload format by default, or accepts `--format tool-call|hook-output`).

### Trust tiers and receipt model (`PreToolUse`)

`PreToolUse` hook evaluation (`toolCall` and `tool_name` schemas for file reads/edits and shell commands) inspects paths across user and workspace `.agents/`, customization plugin/skill roots, and enclosing `SKILL.md` or plugin directories.

1. **Always trusted (`~/.config/skill-scan/policy.json` and built-ins):** Built-in customization paths and paths listed under `trusted_paths` pass without prompts across updates. Direct, unchained invocations of `skill-scan`, `uv run skill-scan`, or `python -m skill_scanner.cli` are recognized without tripping recursive prompts.
2. **Receipt-gated (`PASS` or approved `WARN`, auto-scan on first use & after 7 days):** Within the 7-day TTL, unlisted skills run silently with zero prompts while files match a **complete** receipt in `~/.cache/skill-scan/receipts/` bound to the exact `bundle_sha256`, `scanner_version`, and `policy_version`. When an existing local skill is unscanned, modified, or past its 7-day TTL, the `PreToolUse` hook automatically runs a zero-execution static scan: `PASS` writes/refreshes the 7-day receipt and allows without prompting, `BLOCK` denies immediately, and `WARN` prompts and suggests `skill-scan approve`.
3. **Blocked (`BLOCK`):** Any bundle with a `BLOCK` receipt denies tool access (exit `20`), and a `BLOCK` finding on any nested child skill overrides a parent plugin's receipt until removed, cleaned via `install-safe`, trusted in `policy.json`, or approved interactively (`approve --force-unsafe`).

Example `~/.config/skill-scan/policy.json`:

```json
{
  "trusted_paths": [
    "~/.agents/plugins/skill-scanner",
    "~/.agents/plugins/your-trusted-plugin",
    "~/.agents/skills/your-trusted-skill"
  ]
}
```

Override storage directories anytime via `SKILL_SCAN_CONFIG_DIR` (policy) and `SKILL_SCAN_CACHE_DIR` (receipts).

## Roadmap

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/defense-layers-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/defense-layers-light.svg">
    <img alt="Skill Scanner security layers across v1, v2, and v3" src="docs/assets/defense-layers-light.svg" width="100%">
  </picture>
</div>

- **L1 + L2 · v1 (shipped):** Static quarantine & AST core, multi-skill `install-safe` sanitizer, FastAPI + web scanner, cross-harness adapters, and `PreToolUse` 7-day SHA-256 receipt gating (`SemanticReviewer` and `DynamicSandboxRunner` interfaces are ready).
- **L3 · v2 (next):** Toolless `--llm` reviewer (Ollama / Gemini API) with invisible-character stripping, random nonce delimiters, and monotonic escalation.
- **L4 · v3 (planned):** Ephemeral `--sandbox docker` container (`--network=none`, `--cap-drop=ALL`, decoy secrets) to catch runtime-only payloads.

## Local web server and Vercel deploy

The `web/` workspace package (`skill-scanner-web`) runs FastAPI on top of the core scanner while keeping zero third-party dependencies in the core package:

```bash
# Install web dependencies into the workspace virtualenv
uv sync --package skill-scanner-web

# Start the local web UI and API (http://127.0.0.1:8000)
uv run --package skill-scanner-web uvicorn api.index:app --app-dir web --reload
```

To deploy your own copy on [Vercel](https://vercel.com/):

1. Import this repository and set **Root Directory** to `web`.
2. Enable **Include source files outside of the Root Directory** so Vercel can resolve the root `skill-scanner` package.
3. Optionally set `GITHUB_TOKEN` in Environment Variables to raise GitHub API limits from `60` to `5,000` requests/hour (public web uploads cap at `4 MB` to stay under Vercel's `4.5 MB` request body limit).

## Verification and contributing

```bash
uv run python -m unittest discover -s tests -v
uv run skill-scan scan adapters/skill/skill-scanner --format text --no-receipt
```

## License

Licensed under the [Apache License 2.0](LICENSE).
