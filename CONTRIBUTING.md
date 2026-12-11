# Contributing

```console
python -m venv .venv && .venv/bin/python -m pip install -e ".[dev]"   # Windows: .venv\Scripts\python
python -m ruff format --check . && python -m ruff check . && python -m mypy && python -m pytest
```

- Tests use fakes (a scripted LLM and a fake GitHub API); they need no network and no key.
- New reviewers implement `review(view) -> Verdict` (`src/authzbench/reviewers.py`) and get a test against the fakes.
- Never clone or run code from the repositories in the dataset on your machine. Fetch text through the API, and
  run any tool that parses third-party code in a container, as `authzbench eval --reviewer semgrep` does.
- Benchmark numbers in the README must come from committed predictions that `authzbench report` reproduces.
