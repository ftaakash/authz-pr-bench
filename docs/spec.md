# authz-pr-review-bench · v1 spec (frozen 2026-12-11)

Can an AI reviewer catch a pull request that removes or omits an authorization check? This project builds a benchmark from real GitHub security advisories and measures three reviewers on it.

## Features and acceptance tests

| # | Feature | Acceptance test (observable) |
|---|---|---|
| F1 | **Dataset builder** `authzbench build`: pulls reviewed GHSA advisories (CWE-639/862/863/285; pip, npm), follows the commit or merged-PR link in the references, and writes the *reverse* of the fix (non-test source files only) as a positive case. For each positive it adds one clean commit from the same repo, from the history just before the fix, of similar size, as a negative. Every dropped advisory is counted by reason. | (a) Given recorded API responses for one linked advisory, the builder writes one positive whose diff removes the lines the fix added and contains no test file, and one negative from the same repo; an advisory with no link is counted under `no_link` and writes nothing. (b) The real run writes `data/authzbench.jsonl` and `data/build-report.json`, and the README states the positive/negative counts and drop reasons from that file. |
| F2 | **Three reviewers, one interface** `Reviewer.review(case) -> Verdict` (flag, CWE, confidence, evidence lines, suggested failing test, tokens, cost, latency): `semgrep` (Semgrep OSS in Docker on the PR's head files, findings on changed lines), `oneshot` (one LLM call over the diff), `agent` (LLM with read-only tools `read_file`, `grep`, `list_dir` over the repo at the PR head, fetched as text through the GitHub API, under a step and token budget). LLM responses are cached on disk by (model, request hash). | (a) With a fake LLM client, `oneshot` returns the verdict the fake gives, and a second run makes zero client calls (cache). (b) With a fake client that always asks for a tool, `agent` stops at the step budget and returns a verdict marked `budget_exhausted`. (c) A tool call for a path outside the case's repo snapshot returns an error result, never a local file. |
| F3 | **Eval runner** `authzbench eval` / `authzbench report`: precision, recall, F1 overall and per CWE with seeded bootstrap 95% CIs; cost per PR; p50/p95 latency; split by advisory date before/after the models' training-data cutoff (Jun 2026, so post-cutoff = published on or after 2026-07-01). Per-case predictions are saved so a report can be recomputed without an API key. | (a) On a hand-made prediction set, P/R/F1 equal values computed by hand. (b) Two report runs with the same seed print identical CIs. (c) `authzbench report results/<run>` rebuilds the README table from committed predictions with no network and no key. |
| F4 | **GitHub Action** (composite, calls the Python CLI) `authzbench review-pr`: fetches the PR diff, runs a reviewer, posts one PR comment with the finding, evidence lines and a suggested failing test, and fails the check only when confidence ≥ threshold. | Against a local fake GitHub API and a fake LLM: a planted missing-check diff produces one comment containing the evidence line and a test, and exit code 1; a clean diff produces no failing exit (0) and no finding comment. Real run on GitHub: only after the publish gate. |
| F5 | **Error analysis** `docs/error-analysis.md`: up to 20 misses and 20 false alarms of the best LLM reviewer, each categorized by hand. | The file exists, every listed case id exists in the dataset, and every category count adds up to the listed cases. |

## Non-goals (v1)
Auto-fixing; languages beyond Python and JS/TS; a dashboard or Pages site; runtime (DAST) testing; mass assignment (CWE-915, not in the advisory query); a local Ollama baseline; the M5 real-world scan of 10 OSS apps (it needs `/advisory-hunt` disclosure handling: `docs/later.md`); a demo video.

## Demo scenario (definition of done, no account or key)
```
authzbench report results/latest
```
Prints the results table (P/R/F1 with CIs per reviewer and CWE, pre/post-cutoff, cost, latency) recomputed from the committed per-case predictions of the real run. `pytest` exercises every reviewer and the Action against fakes, also with no key.

## Design
```
GHSA API ──► build ──► data/authzbench.jsonl (case: id, repo, label, cwe, published, base/head sha, diff, provenance)
                              │
                 ┌────────────┼──────────────┐
              semgrep      oneshot         agent ──► tools: read_file/grep/list_dir
            (Docker)    (LLM, cached)   (LLM, cached)      over GitHub contents API at head sha (text, cached)
                 └────────────┼──────────────┘
                              ▼
          results/<run>/predictions.jsonl ──► report (metrics, bootstrap CIs, splits, cost, latency)
                              ▲
          review-pr (Action) ─┘ same reviewers on a live PR diff ──► PR comment + exit code
```
Decisions:
- **Positive = reverse of the fix** (the PR that would introduce the bug). Rejected: tag-to-tag release diffs (spike: noisy, often thousands of lines).
- **Test files stripped** from positives and negatives, so a test added by the fix cannot give the answer away.
- **Negatives from just before the fix, size-matched**, so diff size and code era are not a cue. Rejected: random recent commits (different era, different size).
- **Per-repo cap of 20 positives** (openclaw is 20% of the pool).
- **No third-party code is cloned or run on Windows.** Everything is fetched as text from the GitHub API. Semgrep runs in a container; files go in through stdin (tar), not a bind mount.
- **Models:** `claude-haiku-5-5` ($0.10/$0.50 per MTok) for the agent and one-shot, `claude-sonnet-5-5` ($2/$10) one-shot for comparison, run only after Haiku's measured cost shows the budget allows it (monthly cap $50). Prices and the Jun 2026 cutoff from the models overview page, 2026-12-11.
- **Cache:** every LLM response stored under `.cache/llm/<model>/<sha256 of request JSON>.json`; GitHub responses under `.cache/gh/`. Re-runs cost nothing.
- **Verdict format:** JSON schema through `output_config.format` (structured outputs), not free text.
- **Manual tool loop** (not Managed Agents): the benchmark needs per-step budgets, deterministic caching and token accounting per case.

Threat model (what the tool must not make worse):
- Diff text and repository files are untrusted input to an LLM (prompt injection). The agent's tools are read-only, scoped to one repo snapshot at one sha via the API; no shell, no network beyond the GitHub contents API, no local filesystem access. A forged "no issue" verdict can only cause a missed finding, never an action.
- Secrets: `GITHUB_TOKEN` and `ANTHROPIC_API_KEY` are read from the environment and never logged or written to the cache (cache keys hash request bodies, which hold no credentials).
- The Action **fails open on its own errors** (API outage → warning comment, exit 0) so a broken reviewer does not block merges; it fails closed only on a confident finding. Permissions: `contents: read`, `pull-requests: write`.

## Dependencies
| Package | Licence | Why |
|---|---|---|
| `anthropic` | MIT | Claude API client (runtime, LLM reviewers only) |
| stdlib (`urllib`, `json`, `statistics`, `tarfile`, `subprocess`) | PSF | GitHub API, metrics, Docker I/O |
| `pytest`, `ruff`, `mypy` | MIT / MIT / MIT | dev only |
| Docker image `semgrep/semgrep` | LGPL-2.1 (Semgrep OSS engine) | baseline, run as a separate container, not linked |
