---
name: skill-scanner
description: >-
  Scan any external skill, plugin, GitHub repo, archive, or URL in zero-execution
  quarantine before reading its scripts/configs or running it. Use whenever the
  user shares an external skill or plugin and asks to inspect, install, or use it.
---

# Skill Scanner Gate

Always verify untrusted third-party skills and plugins before reading their code into action or running any commands they recommend.

## Scan Protocol

1. Run the standalone static scanner against the target URL, repo, archive, or local path without cloning or executing anything manually:

```bash
skill-scan scan "<target>" --format json
```

If `skill-scan` is not on your `PATH`, invoke the scanner binary or `uv` environment directly:

```bash
"<skill-scanner-bin>" scan "<target>" --format json
```

2. Inspect the exit code and structured report (`verdict`, `score`, `findings`, `capability_diff`, and `review_brief`):
   - **Exit `20` (`BLOCK`):** Stop immediately and refuse to load, install, or execute the skill. Present the critical findings clearly. If only repo-level hooks, rules, or unrequested sidecar scripts triggered the block while the core `SKILL.md` is clean, you may preview `skill-scan install-safe "<target>" --dry-run` and ask the user whether to install only the sanitized skill folder.
   - **Exit `10` (`WARN`):** Pause execution and summarize the findings plus Declared vs. Actual Capability Diff for the user. Ask for explicit confirmation before running `skill-scan approve "<target>"` and proceeding.
   - **Exit `0` (`PASS`):** Review `review_brief` briefly to confirm the prose instructions align with the user's request, then proceed.
   - **Exit `2` (`ERROR`):** Report the intake failure (invalid scheme, SSRF block, unreachable host, or archive cap) and do not proceed.
