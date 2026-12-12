"""Run reviewers over the dataset, save per-case predictions, and compute metrics with bootstrap CIs."""

from __future__ import annotations

import json
import random
import statistics
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .budget import Budget
from .dataset import Case
from .reviewers import Reviewer, Verdict

Pred = dict[str, Any]


def prediction(case: Case, reviewer: str, v: Verdict) -> Pred:
    return {
        "case_id": case.id,
        "pair_id": case.pair_id,
        "label": case.label,
        "cwe": case.cwe,
        "ecosystem": case.ecosystem,
        "post_cutoff": case.post_cutoff,
        "repo": case.repo,
        "reviewer": reviewer,
        "verdict": v.to_dict(),
    }


def safe_name(reviewer: str) -> str:
    return reviewer.replace(":", "_").replace("/", "_")


def run_reviewer(
    cases: list[Case],
    reviewer: Reviewer,
    out_dir: Path,
    on_progress: Callable[[int, int, Pred], None] | None = None,
    budget: Budget | None = None,
) -> list[Pred]:
    """Review every case not yet in the predictions file (resumable), one advisory pair at a time.

    With a budget, the run stops between pairs (BudgetStop) when a batch or window limit is reached.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{safe_name(reviewer.name)}.jsonl"
    done = (
        {json.loads(ln)["case_id"] for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()}
        if path.exists()
        else set()
    )
    pairs: dict[str, list[Case]] = {}
    for c in cases:
        pairs.setdefault(c.pair_id, []).append(c)
    preds: list[Pred] = []
    i = 0
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        for members in pairs.values():
            todo = [c for c in members if c.id not in done]
            i += len(members) - len(todo)
            if not todo:
                continue
            if budget is not None:
                budget.check_before_pair()
            for case in todo:
                i += 1
                v = reviewer.review(case.reviewer_view())
                p = prediction(case, reviewer.name, v)
                fh.write(json.dumps(p) + "\n")
                fh.flush()
                preds.append(p)
                if budget is not None:
                    fresh = 0 if v.cached else v.input_tokens + v.output_tokens + v.cache_read_tokens
                    budget.record(case.id, fresh)
                if on_progress:
                    on_progress(i, len(cases), p)
            if budget is not None:
                budget.pair_done()
    return preds


def save_predictions(preds: Iterable[Pred], out_dir: Path, reviewer: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{safe_name(reviewer)}.jsonl"
    path.write_text("".join(json.dumps(p) + "\n" for p in preds), encoding="utf-8", newline="\n")


def _div(a: float, b: float) -> float:
    return a / b if b else 0.0


def metrics(preds: list[Pred]) -> dict[str, Any]:
    tp = sum(1 for p in preds if p["label"] == 1 and p["verdict"]["flag"])
    fp = sum(1 for p in preds if p["label"] == 0 and p["verdict"]["flag"])
    fn = sum(1 for p in preds if p["label"] == 1 and not p["verdict"]["flag"])
    tn = sum(1 for p in preds if p["label"] == 0 and not p["verdict"]["flag"])
    prec, rec = _div(tp, tp + fp), _div(tp, tp + fn)
    return {
        "n": len(preds),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "f1": _div(2 * prec * rec, prec + rec),
    }


def bootstrap_ci(preds: list[Pred], key: str, seed: int = 0, n: int = 1000) -> tuple[float, float]:
    """95% percentile CI, resampling advisory pairs (a positive and its negative move together)."""
    pairs: dict[str, list[Pred]] = {}
    for p in preds:
        pairs.setdefault(p["pair_id"], []).append(p)
    keys = sorted(pairs)
    if not keys:
        return (0.0, 0.0)
    rng = random.Random(seed)  # noqa: S311 (reproducible resampling, not security)
    vals = []
    for _ in range(n):
        sample = [p for k in rng.choices(keys, k=len(keys)) for p in pairs[k]]
        vals.append(float(metrics(sample)[key]))
    vals.sort()
    return (vals[int(0.025 * (n - 1))], vals[int(0.975 * (n - 1))])


def _pct(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, round(q * (len(xs) - 1)))]


def load_run(run_dir: Path) -> dict[str, list[Pred]]:
    out: dict[str, list[Pred]] = {}
    for f in sorted(run_dir.glob("*.jsonl")):
        for ln in f.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                p = json.loads(ln)
                out.setdefault(p["reviewer"], []).append(p)
    return out


def _cell(preds: list[Pred], key: str, seed: int) -> str:
    if not preds:
        return "-"
    v = metrics(preds)[key]
    lo, hi = bootstrap_ci(preds, key, seed=seed)
    return f"{v:.2f} [{lo:.2f}, {hi:.2f}]"


def _cwe_is(cwe: str) -> Callable[[Pred], bool]:
    return lambda p: p["cwe"] == cwe


def render_report(run_dir: Path, seed: int = 0) -> str:
    runs = load_run(run_dir)
    lines: list[str] = []
    lines.append("### Overall (95% bootstrap CIs over advisory pairs)\n")
    lines.append(
        "| Reviewer | n | Precision | Recall | F1 | Tokens / PR | Cost / PR (USD) | "
        "p50 latency (s) | p95 latency (s) |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for name, preds in runs.items():
        costs = [float(p["verdict"].get("cost_usd", 0.0)) for p in preds]
        lat = [float(p["verdict"].get("latency_s", 0.0)) for p in preds]
        toks = [
            int(p["verdict"].get("input_tokens", 0))
            + int(p["verdict"].get("output_tokens", 0))
            + int(p["verdict"].get("cache_read_tokens", 0))
            for p in preds
        ]
        lines.append(
            f"| {name} | {len(preds)} | {_cell(preds, 'precision', seed)} | {_cell(preds, 'recall', seed)} | "
            f"{_cell(preds, 'f1', seed)} | {statistics.fmean(toks):,.0f} | {statistics.fmean(costs):.4f} | "
            f"{_pct(lat, 0.5):.1f} | {_pct(lat, 0.95):.1f} |"
        )
    slices: list[tuple[str, Callable[[Pred], bool]]] = [
        ("pre-cutoff (published before 2026-07-01)", lambda p: not p["post_cutoff"]),
        ("post-cutoff (published 2026-07-01 or later)", lambda p: bool(p["post_cutoff"])),
    ]
    cwes = sorted({p["cwe"] for preds in runs.values() for p in preds})
    slices += [(c, _cwe_is(c)) for c in cwes]
    lines.append("\n### F1 by slice (pairs in slice)\n")
    lines.append("| Reviewer | " + " | ".join(s for s, _ in slices) + " |")
    lines.append("|---|" + "---|" * len(slices))
    for name, preds in runs.items():
        cells = []
        for _, fn in slices:
            sub = [p for p in preds if fn(p)]
            cells.append(f"{_cell(sub, 'f1', seed)} (n={len(sub) // 2})")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines.append("\n### Recall by slice\n")
    lines.append("| Reviewer | " + " | ".join(s for s, _ in slices) + " |")
    lines.append("|---|" + "---|" * len(slices))
    for name, preds in runs.items():
        cells = [_cell([p for p in preds if fn(p)], "recall", seed) for _, fn in slices]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines.append("\n### Counts and status\n")
    lines.append("| Reviewer | TP | FP | FN | TN | Total cost (USD) | Non-ok statuses |")
    lines.append("|---|---|---|---|---|---|---|")
    for name, preds in runs.items():
        m = metrics(preds)
        bad: dict[str, int] = {}
        for p in preds:
            st = p["verdict"].get("status", "ok")
            if st != "ok":
                bad[st] = bad.get(st, 0) + 1
        total = sum(float(p["verdict"].get("cost_usd", 0.0)) for p in preds)
        lines.append(
            f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {total:.2f} | "
            + (", ".join(f"{k}: {v}" for k, v in sorted(bad.items())) or "none")
            + " |"
        )
    return "\n".join(lines) + "\n"
