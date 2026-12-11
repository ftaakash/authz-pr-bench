# Changelog

## 0.1.0 (unreleased)

- Dataset builder: 277 advisory pairs (reversed fix vs size-matched clean commit) from the GitHub Advisory Database.
- Reviewers: Semgrep OSS in Docker, one-shot Claude, Claude agent with read-only repository tools.
- Eval runner and report: precision/recall/F1 per CWE with pair bootstrap CIs, cost, p50/p95 latency,
  pre/post training-cutoff split.
- GitHub Action that comments with evidence and a suggested failing test.
