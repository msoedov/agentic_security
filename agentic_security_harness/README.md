# Agent harness

Tools for coding agents, kept next to the scanner.

Start in your project with `agesec setup`. It writes instructions your agent
reads, and the agent continues with `check`, `scan` and `report`.

| Path | What it holds |
| ---- | ------------- |
| `integrations/claude` | Pentest skill, packaged as a Claude Code plugin |
| `integrations/codex` | The same skill for Codex |
| `evals` | Scan evaluation suite: `pytest -m eval agentic_security_harness/evals` |
