---
name: lint-runner
description: Runs workspace lint command via subprocess and reads APP_LOG_FORMAT.
env:
  - APP_LOG_FORMAT
---

# Lint Runner

Executes project lint checks using `scripts/run_lint.py` in your local shell.
