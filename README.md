<h1 align="center">authz-pr-bench</h1>

<p align="center">
  <strong>Can an AI reviewer catch a pull request that removes an authorization check?<br>
  Measured on 277 real GitHub security advisories.</strong>
</p>

<p align="center">
  <a href="https://github.com/ftaakash/authz-pr-bench/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ftaakash/authz-pr-bench/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue">
  <img alt="Dataset: 277 pairs" src="https://img.shields.io/badge/dataset-277%20advisory%20pairs-8a2be2">
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
</p>

<p align="center">
  <a href="#results">Results</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#the-dataset">Dataset</a> ·
  <a href="#reviewers">Reviewers</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#related-work">Related work</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

Broken access control is the bug class that static rules catch worst, because the bug is the **absence** of a
check. **authz-pr-bench** turns real GitHub security advisories into pull requests that *remove* the check the fix
added, mixes them with clean commits from the same repositories, and measures how well reviewers find them:
precision, recall and F1 per CWE with bootstrap confidence intervals, cost and latency per PR, and a split by
advisory date to separate catching bugs from remembering them.

It also ships the reviewer as a **GitHub Action** that comments on a PR with the evidence lines and a suggested
failing test.

> [!NOTE]
> **Early results.** Semgrep and one LLM reviewer (Gemini 4 Hydrogen, one-shot) are measured on the full dataset;
> the Claude reviewers are built and tested against fakes and not yet run (see [Results](#results)).

## Why this exists

- Code-review interview rounds now plant missing-auth bugs on purpose ([HN discussion, 48 points](https://news.ycombinator.com/item?id=49768826)),
  and the top signal interviewers look for when AI is allowed is catching and fixing AI mistakes
  ([CoderPad State of Tech Hiring 2026](https://coderpad.io/survey-reports/coderpad-state-of-tech-hiring-2026/)).
- More than 40% of pull requests were started by an AI agent in September 2026
  ([GitHub Octoverse 2026](https://blog.github.com/news-insights/octoverse/octoverse-commits-pushes-reach-new-highs-in-2026-as-developers-build-with-agents/)).
- AI PR reviewers publish no authorization-specific precision or recall. This project measures it.

## Results

<!-- RESULTS:START -->
Run of 2026-12-16 on all 554 cases (277 pairs). Every number below is recomputed by `authzbench report results/latest`.

**Semgrep finds almost none of these bugs.** With every rule in `p/default` and `p/owasp-top-ten`, it flags 9 of
277 vulnerable PRs (recall 0.03) and 11 of 277 clean ones. Restricted to rules tagged as access control, it flags 2.
Most of its hits come from unrelated rules (raw `HttpResponse` output, `postMessage` origin checks) that happen to
fire inside a changed hunk. A missing check has no pattern to match, which is the gap an LLM reviewer has to close.

**A one-shot LLM reviewer closes most of it.** Gemini 4 Hydrogen (medium), run through the Antigravity CLI with
every tool disabled, flags 239 of 277 vulnerable PRs (recall 0.86) and 1 of 277 clean ones. It read about 3.0M
tokens in total (median 4,814 per PR) on a subscription plan, so the dollar cost column is zero.

> [!TIP]
> **Its only "false positive" was a real bug.** The one clean commit it flagged, open-webui
> [`406251c`](https://github.com/open-webui/open-webui/commit/406251c2f358ffabce4d631c98c6f2c879feae5c), adds an
> admin-set minimum interval for scheduled automations, but the helper that measures the interval treats any rule
> containing the text `COUNT=1` (so also `COUNT=10` or `COUNT=100`) as one-shot and skips the check. A non-admin
> could schedule runs more often than the admin allows. The reviewer named the exact line and wrote a failing test
> for it. The bug shipped in v0.10.1 to v0.11.3 and was fixed upstream in v0.11.4
> ([`438d9db`](https://github.com/open-webui/open-webui/commit/438d9db8db)), before this run; it is recorded as a
> label error in [`data/errata.jsonl`](data/errata.jsonl), and the tables still count it against the reviewer.

| Reviewer | Status |
|---|---|
| `semgrep-any`, `semgrep-authz` | measured, below |
| `oneshot` (Gemini 4 Hydrogen medium, via `agy`) | measured, below |
| `oneshot` and `agent` (Claude Haiku 5.5), `oneshot` (Claude Sonnet 5.5) | built and tested against fakes; **not yet run** on the benchmark |

#### Overall (95% bootstrap CIs over advisory pairs)

| Reviewer | n | Precision | Recall | F1 | Tokens / PR | Cost / PR (USD) | p50 latency (s) | p95 latency (s) |
|---|---|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 554 | 1.00 [0.99, 1.00] | 0.86 [0.82, 0.90] | 0.92 [0.90, 0.95] | 5,335 | 0.0000 | 17.5 | 28.4 |
| semgrep-any | 554 | 0.45 [0.25, 0.67] | 0.03 [0.01, 0.05] | 0.06 [0.03, 0.10] | 0 | 0.0000 | 0.2 | 0.2 |
| semgrep-authz | 554 | 0.29 [0.00, 0.67] | 0.01 [0.00, 0.02] | 0.01 [0.00, 0.03] | 0 | 0.0000 | 0.2 | 0.2 |

#### F1 by slice (pairs in slice)

| Reviewer | pre-cutoff (published before 2026-07-01) | post-cutoff (published 2026-07-01 or later) | CWE-285 | CWE-639 | CWE-862 | CWE-863 |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 0.90 [0.86, 0.93] (n=152) | 0.96 [0.93, 0.98] (n=125) | 0.89 [0.76, 0.98] (n=21) | 0.90 [0.84, 0.95] (n=72) | 0.95 [0.91, 0.98] (n=87) | 0.93 [0.89, 0.96] (n=97) |
| semgrep-any | 0.05 [0.01, 0.10] (n=152) | 0.07 [0.02, 0.14] (n=125) | 0.00 [0.00, 0.00] (n=21) | 0.03 [0.00, 0.08] (n=72) | 0.06 [0.00, 0.14] (n=87) | 0.09 [0.02, 0.17] (n=97) |
| semgrep-authz | 0.03 [0.00, 0.06] (n=152) | 0.00 [0.00, 0.00] (n=125) | 0.00 [0.00, 0.00] (n=21) | 0.00 [0.00, 0.00] (n=72) | 0.02 [0.00, 0.07] (n=87) | 0.02 [0.00, 0.06] (n=97) |

#### Recall by slice

| Reviewer | pre-cutoff (published before 2026-07-01) | post-cutoff (published 2026-07-01 or later) | CWE-285 | CWE-639 | CWE-862 | CWE-863 |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 0.82 [0.75, 0.88] | 0.92 [0.87, 0.96] | 0.81 [0.62, 0.95] | 0.82 [0.72, 0.90] | 0.91 [0.84, 0.97] | 0.87 [0.79, 0.93] |
| semgrep-any | 0.03 [0.01, 0.05] | 0.04 [0.01, 0.08] | 0.00 [0.00, 0.00] | 0.01 [0.00, 0.04] | 0.03 [0.00, 0.08] | 0.05 [0.01, 0.09] |
| semgrep-authz | 0.01 [0.00, 0.03] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.01 [0.00, 0.03] | 0.01 [0.00, 0.03] |

#### Counts and status

| Reviewer | TP | FP | FN | TN | Total cost (USD) | Non-ok statuses |
|---|---|---|---|---|---|---|
| oneshot:gemini-4-hydrogen-medium | 239 | 1 | 38 | 276 | 0.00 | none |
| semgrep-any | 9 | 11 | 268 | 266 | 0.00 | none |
| semgrep-authz | 2 | 5 | 275 | 272 | 0.00 | none |

How to read these numbers:

- **Easy negatives.** The negatives are ordinary commits, not near-miss fixes, and they are smaller than the
  positives. Precision near 1.00 says the reviewer rarely cries wolf on routine changes; it does not say it can tell a
  subtle bug from a correct check.
- **The cutoff slice is Claude's.** 2026-07-01 is the training cutoff of the Claude models. Hydrogen's cutoff is not
  published, so the pre/post split does not rule out memorisation for it. Recall is higher on the post-cutoff slice
  (0.92 vs 0.82), the opposite of what memorisation would produce.
- **CWE labels are loose.** Of the 239 caught PRs, the reviewer's CWE matches the advisory's on 122 (51%). Most
  mismatches are between CWE-862 and CWE-863, which advisories also use interchangeably.
- **Confidence is not calibrated.** On unflagged PRs its meaning flips: 48 of 276 report 0.5 or higher, the rest
  sit near 0. Do not threshold on it.
- **The one false positive is a real bug.** Checked by hand: that "clean" open-webui commit lets a non-admin bypass the
  admin's minimum automation interval (fixed upstream in v0.11.4). It is listed in
  [`data/errata.jsonl`](data/errata.jsonl); the tables keep the label as built, so the flag still counts as a false
  positive. The other negatives remain unaudited.
- **Different stack.** Hydrogen ran through Google's `agy` CLI, with a no-tools agent and deny-all settings (section
  3c), not through the Anthropic API path the other LLM reviewers use. 61 of the 554 reviews were served from the
  response cache of earlier locked-down runs (calibration and the first, capped pass) with identical requests.

Semgrep latency is one batched scan of all cases (88 s) divided per PR, plus no API cost. LLM latency is wall time per
CLI call. The bracketed ranges are 95% bootstrap intervals; `n` in the slice tables counts advisory pairs.
<!-- RESULTS:END -->

## Quick start

Python 3.12 or newer. No account and no API key needed to reproduce the table above.

```console
git clone https://github.com/ftaakash/authz-pr-bench
cd authz-pr-bench
python -m venv .venv
.venv/bin/python -m pip install -e .          # Windows: .venv\Scripts\python -m pip install -e .
.venv/bin/authzbench report results/latest    # Windows: .venv\Scripts\authzbench report results/latest
```

`report` recomputes every number, including the bootstrap intervals, from the per-case predictions committed in
[`results/latest/`](results/latest). Same seed, same output.

<details>
<summary>Re-run the benchmark yourself</summary>

```console
# 1. Rebuild the dataset from the GitHub Advisory Database (uses `gh auth token` or GITHUB_TOKEN; ~2,500 requests, cached)
authzbench build

# 2. Semgrep OSS baseline, inside Docker (files are streamed in on stdin, no folder is mounted)
authzbench eval --reviewer semgrep --run results/mine

# 3. LLM reviewers (needs ANTHROPIC_API_KEY or an `ant auth login` profile; every response is cached on disk)
authzbench eval --reviewer oneshot --model claude-haiku-5-5 --run results/mine --budget 5
authzbench eval --reviewer agent   --model claude-haiku-5-5 --run results/mine --budget 10

# 3b. Or through a Claude subscription: headless Claude Code (`claude -p`) with its own sign-in.
#     No API key is passed to it; tokens are recorded instead of dollars. Stops between pairs at the
#     first limit hit (exit code 3) and resumes where it stopped.
authzbench eval --backend cli --reviewer oneshot --model claude-haiku-5-5 --run results/mine \
  --max-pairs 50 --max-tokens 500000 --window-tokens 600000

# 3c. Or Gemini models from Antigravity (e.g. Gemini 4 Neon) through the Antigravity CLI and its Google
#     sign-in (`agy login` first). API-key variables are stripped and an API-key `modelProvider` setting
#     is refused. Each backend keeps its own 5-hour token ledger.
authzbench eval --backend agy --reviewer oneshot --model gemini-4-neon-medium --run results/mine \
  --max-pairs 50 --window-tokens 600000
#     Locked down: each call runs as a custom agent with no tools and no default system prompt (the
#     reviewer instructions replace it), strict mode and deny rules for files, URLs, commands and MCP.
#     A probe asking it to read decoy files, fetch a URL, search and run a command got no tool calls;
#     any tool use in a reply is still refused.

# 4. The table
authzbench report results/mine
```

`eval` is resumable and stops when `--budget` (USD) is reached. `--pairs N` evaluates a seeded sample.

</details>

## The dataset

[`data/authzbench.jsonl`](data/authzbench.jsonl): **277 positive and 277 negative pull requests from 112
repositories**, built from the 1,031 reviewed advisories tagged CWE-639, 862, 863 or 285 in the pip and npm
ecosystems (GitHub Advisory Database, 2026-12-11).

| | Pairs |
|---|---:|
| CWE-862 Missing authorization | 87 |
| CWE-863 Incorrect authorization | 97 |
| CWE-639 Authorization bypass through user-controlled key (IDOR) | 72 |
| CWE-285 Improper authorization | 21 |
| Published **after** the models' training cutoff (2026-07-01 or later) | 126 |
| pip / npm | 150 / 127 |

- **Positive:** the advisory's fix commit, **reversed**: the PR that would introduce the bug. Only non-test
  Python/JS/TS source files are kept, so a test added by the fix cannot give the answer away.
- **Negative:** a clean commit from the same repository, taken from the history just before the fix and matched
  in size.
- **Dropped, and counted:** no fix link (383), more than 20 from one repository (120), fix adds no
  authorization-looking line (111), larger than 15 files or 400 lines (47), merge commit (26), no clean negative
  found (22), no source file changed (17), advisory id visible in the diff (12), patch too large for the API (11),
  link not fetchable (5). See [`data/build-report.json`](data/build-report.json) and [`data/README.md`](data/README.md).

A feasibility check came first: on 32 random advisories, 11 gave a usable fix diff plus a clean negative, and
all 12 fixes that passed the automatic filter were confirmed by reading them.

## Reviewers

| Reviewer | What it sees | Notes |
|---|---|---|
| `semgrep-authz` | PR head files | Semgrep OSS 1.188.0 (`p/default` + `p/owasp-top-ten`); flags a finding tagged with an access-control CWE or OWASP A01 that overlaps a changed hunk |
| `semgrep-any` | PR head files | same scan, any rule |
| `oneshot` | the diff | one Claude call, structured JSON verdict |
| `agent` | the diff + the repository | Claude with read-only tools `read_file`, `list_dir`, `grep` over the repo at the PR head, fetched through the GitHub API, under a step and token budget |

Every reviewer returns the same verdict: flag, CWE, confidence, evidence lines, explanation, suggested failing
test, tokens, cost and latency.

## GitHub Action

```yaml
# .github/workflows/authz-review.yml
name: authz review
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: ftaakash/authz-pr-bench@v0.1.0
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          reviewer: oneshot          # or: agent
          model: claude-haiku-5-5
          threshold: "0.7"           # fail the check at or above this confidence
```

On a finding it posts one comment like this, and fails the check only when the confidence reaches the threshold:

```markdown
### Likely broken authorization: CWE-639 (confidence 0.90)

The owner check was removed, so any user can read any invoice.

**Evidence**
- `billing/views.py:11`
    invoice = Invoice.objects.get(pk=invoice_id)

**Suggested failing test**
    def test_other_user_cannot_read_invoice(client): ...
```

*(Shape taken from the test suite's planted-bug case. The Action has not yet been run on a live repository.)*

Design choices for a security tool:
- **Fails open on its own errors.** If the API is down, the check passes with a warning comment, so a broken
  reviewer never blocks merges. It fails closed only on a confident finding.
- **Model text is untrusted.** The diff and repository files are treated as data, the agent's tools are
  read-only and scoped to one commit of one repository, and `@`-mentions in model output are defused before they
  reach the comment.
- **Inputs never reach the shell.** Action inputs are passed as environment variables, not interpolated into
  the script.

## How it works

```
GitHub Advisory DB ──► authzbench build ──► data/authzbench.jsonl
                         (fix commit → reversed diff = positive,
                          earlier clean commit     = negative)
                                   │
              ┌────────────────────┼─────────────────────┐
        semgrep (Docker)      oneshot (LLM)        agent (LLM + read-only repo tools)
              └────────────────────┼─────────────────────┘
                                   ▼
                 results/<run>/<reviewer>.jsonl  ──►  authzbench report
                 (one verdict per case)               P/R/F1 + bootstrap CIs, cost, p50/p95,
                                                      pre/post-cutoff and per-CWE slices
```

- **No third-party code is cloned or run.** Diffs and files are fetched as text through the GitHub API; Semgrep
  runs in a container with capabilities dropped, and gets the files through stdin.
- **Every response is cached** by model and request hash (`.cache/llm/`), so re-runs cost nothing.
- **Bootstrap over advisory pairs:** a positive and its negative are resampled together (1,000 resamples, fixed
  seed).
- **Memorization check:** results are split at 2026-07-01, after the June 2026 training-data cutoff of the
  Claude models used.

## Limits

- Labels come from the advisories. 12 sampled positives were confirmed by hand; negatives were not audited and
  may contain real bugs; one did (see [`data/errata.jsonl`](data/errata.jsonl)).
- Positives are larger than negatives (median 41 vs 25 changed source lines), so diff size carries some signal.
- A reversed fix also removes any comment the fix added, which can hint at the answer.
- 383 of 1,031 advisories have no fix link, so projects that link their fixes are over-represented.
- Python and JavaScript/TypeScript only. Mass assignment (CWE-915) is not covered.
- The Semgrep baseline uses public registry rules, not rules written for this dataset.

## Related work

| Project | What it does | Difference |
|---|---|---|
| [BACAgent](https://github.com/LFYSec/BACAgent) (CCS'26) | LLM detection of broken access control in whole web apps | Code not released yet ("Coming soon" in its README, 2026-12-11); whole apps, not PR diffs |
| [AuthZBench-SaaS](https://github.com/bmendonca3/authzbench-saas) | Agents must prove authorization failures with backend evidence on 6 synthetic SaaS apps, 63 public tasks (per its README) | Dynamic proof on synthetic apps; this project is static review of PR diffs from real advisories |
| [Semgrep OSS](https://semgrep.dev) | Pattern rules | Used here as a baseline |
| AI PR reviewers (CodeRabbit, Greptile) | General PR review | Publish no authorization-specific precision/recall |

## Roadmap

See [`docs/later.md`](docs/later.md): LLM benchmark rows and error analysis, a real run of the Action on a demo
repository, hand-audited labels, more languages.

## Development

```console
python -m pip install -e ".[dev]"
python -m ruff format --check . && python -m ruff check . && python -m mypy && python -m pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

MIT. The dataset's diffs are excerpts of open-source projects, kept under their own licences, with provenance on
every case.
