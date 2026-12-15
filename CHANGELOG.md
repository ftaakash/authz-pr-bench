# Changelog

## Unreleased

- `--backend cli`: run the LLM reviewers through headless Claude Code with its existing sign-in, isolated
  (own system prompt, no tools, no CLAUDE.md, skills, hooks or MCP servers, API keys stripped from its env).
- Token budget: `--max-tokens`, `--max-pairs` per batch and `--window-tokens` per rolling 5-hour window,
  kept in a ledger across runs; runs stop between advisory pairs and resume.
- A text-protocol agent for backends without custom tools; tokens per PR in the report.
- `--backend agy`: Gemini models from Antigravity (such as Gemini 4 Neon) through the Antigravity CLI and
  its Google sign-in, prompt sent on stdin as stream-json, documented usage fields mapped to tokens.
- agy lockdown: a generated no-tools custom agent (`excludeDefaultComponents`), strict mode and deny-all rules;
  replies that used any tool are refused.

## 0.1.0 (2026-12-12)

- Dataset builder: 277 advisory pairs (reversed fix vs size-matched clean commit) from the GitHub Advisory Database.
- Reviewers: Semgrep OSS in Docker, one-shot Claude, Claude agent with read-only repository tools.
- Eval runner and report: precision/recall/F1 per CWE with pair bootstrap CIs, cost, p50/p95 latency,
  pre/post training-cutoff split.
- GitHub Action that comments with evidence and a suggested failing test.
