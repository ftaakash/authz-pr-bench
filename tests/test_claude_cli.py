import json
import sys
from pathlib import Path

import pytest

from authzbench.budget import Budget, BudgetStop
from authzbench.claude_cli import ClaudeCodeCLI, UsageLimitReached
from authzbench.evaluate import run_reviewer
from authzbench.llm import CachedLLM
from authzbench.repo import RepoSnapshot
from authzbench.reviewers import OneShotReviewer, TextAgentReviewer

from .fakes import FakeGitHub
from .test_dataset import advisory, billing_routes
from .test_reviewers import _snapshot_routes

FAKE = [sys.executable, str(Path(__file__).with_name("fake_claude.py"))]
MODEL = "claude-haiku-5-5"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_CLAUDE_LOG", str(log))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-not-reach-the-cli")
    return log


def _calls(log: Path) -> list[dict]:  # type: ignore[type-arg]
    return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


def _cases(n: int = 1):  # type: ignore[no-untyped-def]
    from authzbench.dataset import BuildConfig, build_cases

    advs = [
        advisory(f"GHSA-{i:04d}-bbbb-cccc", ["https://github.com/acme/billing/commit/f1a0000000"])
        for i in range(n)
    ]
    cases, _ = build_cases(advs, FakeGitHub(billing_routes()), BuildConfig(per_repo_cap=99))
    return cases


def test_oneshot_through_cli_is_isolated_cached_and_counts_tokens(env: Path, tmp_path: Path) -> None:
    llm = CachedLLM(ClaudeCodeCLI(FAKE, workdir=tmp_path / "w"), tmp_path / "cache")
    case = [c for c in _cases() if c.label == 1][0]
    v = OneShotReviewer(MODEL, llm).review(case.reviewer_view())
    assert v.flag and v.cwe == "CWE-639" and v.confidence == 0.9
    assert v.input_tokens == 1200 and v.output_tokens == 300
    assert v.cost_usd == 0.0  # subscription: tokens are recorded instead of dollars
    (call,) = _calls(env)
    a = call["args"]
    for flag in [
        "-p",
        "--output-format",
        "--model",
        "--system-prompt",
        "--json-schema",
        "--tools",
        "--safe-mode",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--disable-slash-commands",
    ]:
        assert flag in a, flag
    assert a[a.index("--tools") + 1] == "" and a[a.index("--model") + 1] == MODEL
    assert call["api_key_seen"] is False  # never an API key: the CLI must use the claude.ai login
    assert "invoice.owner_id" in call["prompt"]
    OneShotReviewer(MODEL, llm).review(case.reviewer_view())
    assert len(_calls(env)) == 1  # second review served from the response cache


def test_usage_limit_raises_and_records_nothing(
    env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "limit")
    llm = CachedLLM(ClaudeCodeCLI(FAKE, workdir=tmp_path / "w"), tmp_path / "cache")
    run = tmp_path / "run"
    with pytest.raises(UsageLimitReached):
        run_reviewer(_cases(), OneShotReviewer(MODEL, llm), run)
    assert not list((tmp_path / "cache").rglob("*.json"))
    assert not (run / f"oneshot_{MODEL}.jsonl").exists() or not (run / f"oneshot_{MODEL}.jsonl").read_text()


def test_batch_stops_at_max_pairs_and_resumes(env: Path, tmp_path: Path) -> None:
    llm = CachedLLM(ClaudeCodeCLI(FAKE, workdir=tmp_path / "w"), tmp_path / "cache")
    cases = _cases(3)
    run = tmp_path / "run"
    with pytest.raises(BudgetStop, match="pairs"):
        run_reviewer(cases, OneShotReviewer(MODEL, llm), run, budget=Budget(run / "ledger.json", max_pairs=2))
    done = (run / f"oneshot_{MODEL}.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(done) == 4  # two whole pairs, never half a pair
    run_reviewer(cases, OneShotReviewer(MODEL, llm), run, budget=Budget(run / "ledger.json", max_pairs=2))
    assert len((run / f"oneshot_{MODEL}.jsonl").read_text(encoding="utf-8").splitlines()) == 6


def test_token_cap_and_five_hour_window(env: Path, tmp_path: Path) -> None:
    llm = CachedLLM(ClaudeCodeCLI(FAKE, workdir=tmp_path / "w"), tmp_path / "cache")
    run = tmp_path / "run"
    # one case costs 1,500 tokens; a 2,000-token batch cap stops after the first pair (3,000 tokens)
    with pytest.raises(BudgetStop, match="tokens"):
        run_reviewer(
            _cases(3), OneShotReviewer(MODEL, llm), run, budget=Budget(run / "ledger.json", max_tokens=2000)
        )
    ledger = json.loads((run / "ledger.json").read_text(encoding="utf-8"))
    assert sum(e["tokens"] for e in ledger["entries"]) == 3000
    # the window cap counts tokens already spent in the last 5 hours, across invocations
    with pytest.raises(BudgetStop, match="window"):
        run_reviewer(
            _cases(3),
            OneShotReviewer(MODEL, llm),
            run,
            budget=Budget(run / "ledger.json", window_tokens=3000),
        )


def test_text_agent_through_cli_reads_a_file_then_answers(
    env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "agent")
    gh = FakeGitHub(_snapshot_routes())
    llm = CachedLLM(ClaudeCodeCLI(FAKE, workdir=tmp_path / "w"), tmp_path / "cache")
    agent = TextAgentReviewer(MODEL, llm, lambda r, s: RepoSnapshot(gh, r, s), max_steps=4)
    case = [c for c in _cases() if c.label == 1][0]
    v = agent.review(case.reviewer_view())
    assert v.flag and v.steps == 1 and v.status == "ok"
    calls = _calls(env)
    assert len(calls) == 2 and "owner_id = 1" in calls[1]["prompt"]
    assert v.input_tokens == 2400
