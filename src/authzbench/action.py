"""`authzbench review-pr`: review one pull request and comment on it (used by the GitHub Action)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .diffs import build_diff, source_files
from .gh import GitHub
from .reviewers import Reviewer, Verdict

MARK = "<!-- authz-pr-review-bench -->"


def _clean(text: str) -> str:
    """Model output goes into a public comment: defuse @-mentions and keep it short."""
    return text.replace("@", "@\u200b")[:4000]


def _fence(code: str) -> str:
    ticks = "```"
    while ticks in code:
        ticks += "`"
    return f"{ticks}\n{code}\n{ticks}"


def render_comment(v: Verdict, threshold: float) -> str:
    level = "Likely" if v.confidence >= threshold else "Possible (below the failing threshold)"
    lines = [
        MARK,
        f"### {level} broken authorization: {v.cwe} (confidence {v.confidence:.2f})",
        "",
        _clean(v.explanation),
        "",
        "**Evidence**",
        "",
    ]
    for e in v.evidence[:10]:
        lines.append(f"- `{_clean(str(e.get('file', '')))}:{e.get('line', '?')}`")
        lines.append("")
        lines.append(_fence(_clean(str(e.get("code", "")))))
    if v.suggested_test:
        lines += ["", "**Suggested failing test**", "", _fence(_clean(v.suggested_test))]
    lines += [
        "",
        f"<sub>authz-pr-review-bench · {v.steps} tool steps · ${v.cost_usd:.4f} · "
        "an automated reviewer can be wrong; check before acting.</sub>",
    ]
    return "\n".join(lines)


def _comment(gh: GitHub, repo: str, number: int, body: str) -> None:
    status, _, _ = gh.request("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
    if status >= 300:
        print(f"::warning::could not post the PR comment (HTTP {status})", file=sys.stderr)


def review_pr(gh: GitHub, reviewer: Reviewer, repo: str, number: int, threshold: float = 0.7) -> int:
    """Return the process exit code: 1 only for a finding at or above the threshold."""
    try:
        status, pr, _ = gh.request("GET", f"/repos/{repo}/pulls/{number}")
        if status != 200 or not isinstance(pr, dict):
            raise RuntimeError(f"cannot read PR (HTTP {status})")
        status, files, _ = gh.request("GET", f"/repos/{repo}/pulls/{number}/files?per_page=100")
        if status != 200 or not isinstance(files, list):
            raise RuntimeError(f"cannot read PR files (HTTP {status})")
        src = [f for f in source_files(files) if "patch" in f]
        if not src:
            print("no Python/JS/TS source changes to review")
            return 0
        view = {"repo": repo, "head_sha": pr["head"]["sha"], "diff": build_diff(src, reverse=False)}
        v = reviewer.review(view)
    except Exception as e:  # noqa: BLE001 (fail open on the reviewer's own errors)
        print(f"::warning::authz review could not run: {type(e).__name__}", file=sys.stderr)
        _comment(gh, repo, number, f"{MARK}\nThe authorization review could not run ({type(e).__name__}). "
                 "This check passes so it does not block the merge.")  # fmt: skip
        return 0
    print(json.dumps({"flag": v.flag, "cwe": v.cwe, "confidence": v.confidence, "status": v.status}))
    if not v.flag or v.status not in ("ok", "budget_exhausted"):
        return 0
    _comment(gh, repo, number, render_comment(v, threshold))
    return 1 if v.confidence >= threshold else 0


def main_from_env(reviewer_kind: str, model: str, threshold: float, max_steps: int, cache: Path) -> int:
    from .gh import find_token
    from .llm import AnthropicClient, CachedLLM
    from .repo import RepoSnapshot
    from .reviewers import AgentReviewer, OneShotReviewer

    repo = os.environ["GITHUB_REPOSITORY"]
    event: dict[str, Any] = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    number = int((event.get("pull_request") or {}).get("number") or event.get("number") or 0)
    if not number:
        print("not a pull_request event; nothing to review")
        return 0
    gh = GitHub(token=find_token(), base_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    llm = CachedLLM(AnthropicClient(), cache / "llm")
    reviewer: Reviewer
    if reviewer_kind == "agent":
        reviewer = AgentReviewer(model, llm, lambda r, s: RepoSnapshot(gh, r, s), max_steps=max_steps)
    else:
        reviewer = OneShotReviewer(model, llm)
    return review_pr(gh, reviewer, repo, number, threshold)
