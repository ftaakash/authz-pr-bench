import json
import sys
from pathlib import Path

import pytest

from authzbench.agy_cli import DENY_ALL, AgyCLI, ApiKeyRouteConfigured, ToolUseDetected
from authzbench.budget import Budget
from authzbench.claude_cli import CLIError, UsageLimitReached
from authzbench.evaluate import run_reviewer
from authzbench.llm import CachedLLM
from authzbench.reviewers import OneShotReviewer

from .test_claude_cli import _cases

FAKE = [sys.executable, str(Path(__file__).with_name("fake_agy.py"))]
NEON = "gemini-4-neon-medium"


@pytest.fixture
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    p = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_AGY_LOG", str(p))
    for k in ("GEMINI_API_KEY", "AGY_ADC_AUTH", "GOOGLE_GEMINI_BASE_URL"):
        monkeypatch.setenv(k, "must-not-reach-agy")
    return p


def _agy(tmp_path: Path, settings: Path | None = None) -> AgyCLI:
    return AgyCLI(FAKE, workdir=tmp_path / "w", settings_path=settings or tmp_path / "none.json")


def test_neon_oneshot_isolated_cached_and_counts_tokens(log: Path, tmp_path: Path) -> None:
    llm = CachedLLM(_agy(tmp_path), tmp_path / "cache")
    case = [c for c in _cases() if c.label == 1][0]
    v = OneShotReviewer(NEON, llm).review(case.reviewer_view())
    assert v.flag and v.cwe == "CWE-639" and v.cost_usd == 0.0
    # documented usage: total 11,072 = input 10,415 (8,113 of it cache reads) + output 657
    assert (v.input_tokens, v.cache_read_tokens, v.output_tokens) == (2302, 8113, 657)
    (call,) = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    a = call["args"]
    assert a[a.index("--model") + 1] == NEON
    for flag in [
        "-p",
        "--input-format",
        "--output-format",
        "--disable-slash-commands",
        "--agent",
    ]:
        assert flag in a, flag
    assert "--json-schema" not in a  # agy re-prompts in a loop when it cannot satisfy the schema
    assert call["event"] == "user" and call["env_seen"] == []
    # lockdown: a custom agent with no tools and no default components, plus deny-all rules in strict mode
    md = call["agent_md"]
    assert (
        "tools: []" in md and "excludeDefaultComponents: true" in md and 'commandExecutionPolicy: "off"' in md
    )
    assert "untrusted" in md.lower()  # the reviewer instructions are the agent's system prompt
    assert "Output format: reply with one JSON object" in md and '"required"' in md
    assert call["settings"]["toolPermission"] == "strict"
    assert set(call["settings"]["permissions"]["deny"]) == set(DENY_ALL) and "command(*)" in DENY_ALL
    assert "invoice.owner_id" in call["prompt"] and "untrusted" not in call["prompt"].lower()
    OneShotReviewer(NEON, llm).review(case.reviewer_view())
    assert len(log.read_text(encoding="utf-8").splitlines()) == 1


def test_nested_result_event(log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_AGY_NESTED", "1")
    v = OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())
    assert v.status == "ok" and v.flag and v.output_tokens == 657


def test_fenced_text_answer_without_structured_output(
    log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "text_only")
    v = OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())
    assert v.status == "ok" and v.flag


def test_quota_exhaustion_stops_the_run(log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "quota")
    run = tmp_path / "run"
    with pytest.raises(UsageLimitReached):
        run_reviewer(
            _cases(),
            OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")),
            run,
            budget=Budget(run / "ledger.json", max_pairs=5),
        )
    assert not list((tmp_path / "c").rglob("*.json"))


def test_missing_login_is_an_error_not_a_limit(
    log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "noauth")
    with pytest.raises(CLIError, match="authentication required"):
        OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())


def test_refuses_when_settings_route_to_an_api_key(log: Path, tmp_path: Path) -> None:
    s = tmp_path / "settings.json"
    s.write_text(json.dumps({"modelProvider": "gemini"}), encoding="utf-8")
    with pytest.raises(ApiKeyRouteConfigured):
        OneShotReviewer(NEON, CachedLLM(_agy(tmp_path, s), tmp_path / "c")).review(
            _cases()[0].reviewer_view()
        )
    assert not log.exists()


def test_any_tool_use_is_refused(log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "tooluse")
    with pytest.raises(ToolUseDetected, match="view_file"):
        OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())
    assert not list((tmp_path / "c").rglob("*.json"))  # nothing cached from a run that used a tool


def test_agys_own_task_list_is_tolerated(log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "manage_task")
    v = OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())
    assert v.status == "ok"


def test_repeated_answers_use_the_last_one(
    log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_AGY_MODE", "repeated")
    v = OneShotReviewer(NEON, CachedLLM(_agy(tmp_path), tmp_path / "c")).review(_cases()[0].reviewer_view())
    assert v.status == "ok" and v.flag and v.confidence == 0.7
