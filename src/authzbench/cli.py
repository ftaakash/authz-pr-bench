"""Command-line entry point: build, eval, report, review-pr."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import dataset, evaluate
from .gh import GitHub, find_token


def _gh(args: argparse.Namespace) -> GitHub:
    return GitHub(token=find_token(), cache_dir=Path(args.cache) / "gh")


def cmd_build(args: argparse.Namespace) -> int:
    gh = _gh(args)
    pool = dataset.fetch_pool(gh)
    cases, report = dataset.build_cases(pool, gh, dataset.BuildConfig(per_repo_cap=args.per_repo_cap))
    dataset.write_dataset(cases, report, Path(args.out))
    print(json.dumps(asdict(report), indent=2))
    print(f"GitHub requests made (uncached): {gh.requests_made}", file=sys.stderr)
    return 0


def _select(cases: list[dataset.Case], pairs: int | None, seed: int) -> list[dataset.Case]:
    if not pairs:
        return cases
    import random

    ids = sorted({c.pair_id for c in cases})
    keep = set(random.Random(seed).sample(ids, min(pairs, len(ids))))  # noqa: S311
    return [c for c in cases if c.pair_id in keep]


def cmd_eval(args: argparse.Namespace) -> int:
    cases = _select(dataset.load_cases(Path(args.data)), args.pairs, args.seed)
    run = Path(args.run)
    gh = _gh(args)
    if args.reviewer.startswith("semgrep"):
        from . import semgrep

        print(f"fetched {semgrep.prefetch(cases, gh)} head-side files", flush=True)
        tar_bytes, hunks = semgrep.collect(cases, gh)
        results, elapsed, version = semgrep.run_semgrep(tar_bytes)
        for variant in ("semgrep-any", "semgrep-authz"):
            verdicts = semgrep.verdicts_from_results(results, hunks, authz_only=variant == "semgrep-authz")
            preds = []
            for idx, case in enumerate(cases):
                v = verdicts[f"c{idx}"]
                v.latency_s = elapsed / max(1, len(cases))  # one batched scan, amortized per PR
                preds.append(evaluate.prediction(case, variant, v))
            evaluate.save_predictions(preds, run, variant)
        print(f"semgrep {version}: {len(results)} findings over {len(cases)} cases in {elapsed:.0f}s")
        return 0
    from .agy_cli import AgyCLI
    from .budget import Budget, BudgetStop
    from .claude_cli import ClaudeCodeCLI, UsageLimitReached
    from .llm import AnthropicClient, CachedLLM, LLMClient
    from .repo import RepoSnapshot
    from .reviewers import AgentReviewer, OneShotReviewer, Reviewer, TextAgentReviewer

    client: LLMClient | None = None
    if not args.cache_only:
        if args.backend == "cli":
            client = ClaudeCodeCLI([args.claude_bin] if args.claude_bin else None)
        elif args.backend == "agy":
            client = AgyCLI([args.agy_bin] if args.agy_bin else None)
        else:
            client = AnthropicClient()
    llm = CachedLLM(client, Path(args.cache) / "llm", args.cache_only)

    def snap(repo: str, sha: str) -> RepoSnapshot:
        return RepoSnapshot(gh, repo, sha)

    reviewer: Reviewer
    if args.reviewer == "oneshot":
        reviewer = OneShotReviewer(args.model, llm, effort=args.effort)
    elif args.backend in ("cli", "agy"):
        reviewer = TextAgentReviewer(args.model, llm, snap, max_steps=args.max_steps, effort=args.effort)
    else:
        reviewer = AgentReviewer(args.model, llm, snap, max_steps=args.max_steps, effort=args.effort)
    budget = Budget(
        Path(args.cache) / f"token-ledger-{args.backend}.json",
        max_tokens=args.max_tokens,
        max_pairs=args.max_pairs,
        window_tokens=args.window_tokens,
    )
    spent = 0.0

    def progress(i: int, n: int, p: evaluate.Pred) -> None:
        nonlocal spent
        v = p["verdict"]
        spent += float(v["cost_usd"])
        print(
            f"[{i}/{n}] {p['case_id']} label={p['label']} flag={v['flag']} {v['status']} "
            f"tokens(batch)={budget.batch_tokens} ${spent:.3f}",
            flush=True,
        )
        if spent > args.budget:
            raise SystemExit(f"budget ${args.budget} reached; re-run to resume")

    try:
        evaluate.run_reviewer(cases, reviewer, run, progress, budget)
    except (BudgetStop, UsageLimitReached) as e:
        print(f"stopped: {e}", file=sys.stderr)
        print(
            f"this batch: {budget.batch_pairs} pairs, {budget.batch_tokens} tokens; re-run to resume",
            file=sys.stderr,
        )
        return 3
    print(f"done: {budget.batch_pairs} pairs, {budget.batch_tokens} tokens this batch")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    text = evaluate.render_report(Path(args.run), seed=args.seed)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


def cmd_review_pr(args: argparse.Namespace) -> int:
    from .action import main_from_env

    return main_from_env(args.reviewer, args.model, args.threshold, args.max_steps, Path(args.cache))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authzbench", description=__doc__)
    p.add_argument("--cache", default=".cache", help="cache directory (default .cache)")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the dataset from GitHub advisories")
    b.add_argument("--out", default="data")
    b.add_argument("--per-repo-cap", type=int, default=20)
    b.set_defaults(func=cmd_build)
    e = sub.add_parser("eval", help="run one reviewer over the dataset (resumable)")
    e.add_argument("--data", default="data/authzbench.jsonl")
    e.add_argument("--run", required=True, help="results directory")
    e.add_argument("--reviewer", choices=["oneshot", "agent", "semgrep"], required=True)
    e.add_argument("--model", default="claude-haiku-5-5")
    e.add_argument("--effort", default="medium")
    e.add_argument("--max-steps", type=int, default=6)
    e.add_argument("--pairs", type=int, default=None, help="evaluate a seeded sample of N advisory pairs")
    e.add_argument("--seed", type=int, default=0)
    e.add_argument("--budget", type=float, default=10.0, help="stop when this run spends more (USD)")
    e.add_argument("--cache-only", action="store_true", help="never call the model; fail on a cache miss")
    e.add_argument(
        "--backend",
        choices=["api", "cli", "agy"],
        default="api",
        help=(
            "api: Anthropic API (ANTHROPIC_API_KEY). cli: headless Claude Code with its own sign-in. "
            "agy: Antigravity CLI with its Google sign-in (Gemini models such as gemini-4-neon-medium)"
        ),
    )
    e.add_argument(
        "--claude-bin",
        default=None,
        help="path to the claude CLI (default: $AUTHZBENCH_CLAUDE_BIN or claude)",
    )
    e.add_argument(
        "--agy-bin", default=None, help="path to the agy CLI (default: $AUTHZBENCH_AGY_BIN or agy)"
    )
    e.add_argument("--max-tokens", type=int, default=None, help="stop this batch after this many tokens")
    e.add_argument(
        "--max-pairs", type=int, default=None, help="stop this batch after this many advisory pairs"
    )
    e.add_argument(
        "--window-tokens",
        type=int,
        default=None,
        help="cap on tokens in any rolling 5-hour window (all runs)",
    )
    e.set_defaults(func=cmd_eval)
    r = sub.add_parser("report", help="metrics table from saved predictions (no network, no key)")
    r.add_argument("run")
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--out", default=None)
    r.set_defaults(func=cmd_report)
    a = sub.add_parser("review-pr", help="review the PR of a GitHub Actions pull_request event and comment")
    a.add_argument("--reviewer", choices=["oneshot", "agent"], default="oneshot")
    a.add_argument("--model", default="claude-haiku-5-5")
    a.add_argument("--threshold", type=float, default=0.7)
    a.add_argument("--max-steps", type=int, default=6)
    a.set_defaults(func=cmd_review_pr)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rc: int = args.func(args)
    return rc
