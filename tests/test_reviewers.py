from pathlib import Path

import pytest

from authzbench.dataset import BuildConfig, build_cases
from authzbench.llm import CachedLLM, CacheMiss
from authzbench.repo import RepoSnapshot
from authzbench.reviewers import AgentReviewer, OneShotReviewer

from .fakes import (
    FLAG,
    NO_FLAG,
    FakeGitHub,
    ScriptedLLM,
    advisory,
    billing_routes,
    text_response,
    tool_response,
)

HAIKU = "claude-haiku-5-5"


def _cases():  # type: ignore[no-untyped-def]
    gh = FakeGitHub(billing_routes())
    cases, _ = build_cases(
        [advisory("GHSA-aaaa-bbbb-cccc", ["https://github.com/acme/billing/commit/f1a0000000"])],
        gh,
        BuildConfig(),
    )
    return {c.label: c for c in cases}


def test_oneshot_returns_model_verdict_and_second_run_is_cached(tmp_path: Path) -> None:
    fake = ScriptedLLM(lambda req: text_response(FLAG))
    llm = CachedLLM(fake, tmp_path)
    case = _cases()[1]
    v = OneShotReviewer(HAIKU, llm).review(case.reviewer_view())
    assert v.flag and v.cwe == "CWE-639" and v.confidence == 0.9
    assert v.evidence[0]["file"] == "billing/views.py"
    assert v.input_tokens == 1000 and v.cost_usd > 0
    assert "invoice.owner_id" in fake.requests[0]["messages"][0]["content"]
    v2 = OneShotReviewer(HAIKU, llm).review(case.reviewer_view())
    assert len(fake.requests) == 1  # served from cache
    assert v2.flag == v.flag and v2.cached


def test_cache_only_mode_raises_on_miss(tmp_path: Path) -> None:
    llm = CachedLLM(ScriptedLLM(lambda req: text_response(NO_FLAG)), tmp_path, cache_only=True)
    with pytest.raises(CacheMiss):
        OneShotReviewer(HAIKU, llm).review(_cases()[0].reviewer_view())


def _snapshot_routes() -> dict[str, object]:
    import base64

    sha = "pa7" + "0" * 37
    routes = dict(billing_routes())
    routes[f"/repos/acme/billing/git/trees/{sha}?recursive=1"] = {
        "tree": [
            {"path": "billing", "type": "tree"},
            {"path": "billing/views.py", "type": "blob", "size": 40},
            {"path": "billing/models.py", "type": "blob", "size": 40},
        ],
        "truncated": False,
    }
    body = base64.b64encode(b"class Invoice:\n    owner_id = 1\n").decode()
    routes[f"/repos/acme/billing/contents/billing/models.py?ref={sha}"] = {
        "encoding": "base64",
        "content": body,
    }
    return routes


def test_agent_stops_at_step_budget(tmp_path: Path) -> None:
    def script(req: dict) -> dict:  # type: ignore[type-arg]
        if req.get("tool_choice", {}).get("type") == "none":
            return text_response(FLAG)
        return tool_response("list_dir", {"path": "billing"}, len(fake.requests))

    fake = ScriptedLLM(script)
    gh = FakeGitHub(_snapshot_routes())
    agent = AgentReviewer(
        HAIKU, CachedLLM(fake, tmp_path), lambda repo, sha: RepoSnapshot(gh, repo, sha), max_steps=3
    )
    v = agent.review(_cases()[1].reviewer_view())
    assert v.status == "budget_exhausted"
    assert v.steps == 3
    assert len(fake.requests) == 4  # 3 tool steps + 1 forced final answer
    assert v.flag


def test_agent_reads_files_only_inside_the_snapshot(tmp_path: Path) -> None:
    calls = iter(
        [
            tool_response("read_file", {"path": "../../../Windows/win.ini"}, 1),
            tool_response("read_file", {"path": "billing/models.py"}, 2),
        ]
    )

    def script(req: dict) -> dict:  # type: ignore[type-arg]
        return next(calls, text_response(FLAG))

    fake = ScriptedLLM(script)
    gh = FakeGitHub(_snapshot_routes())
    agent = AgentReviewer(HAIKU, CachedLLM(fake, tmp_path), lambda repo, sha: RepoSnapshot(gh, repo, sha))
    v = agent.review(_cases()[1].reviewer_view())
    first_result = fake.requests[1]["messages"][-1]["content"][0]
    assert first_result["is_error"] is True and "not in repository" in first_result["content"]
    second_result = fake.requests[2]["messages"][-1]["content"][0]
    assert "owner_id = 1" in second_result["content"]
    assert v.status == "ok" and v.steps == 2
    assert all("Windows" not in c for c in gh.calls)
