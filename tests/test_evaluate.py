import json
from pathlib import Path

from authzbench.evaluate import bootstrap_ci, metrics, render_report


def _p(i: int, label: int, flag: bool, cwe: str = "CWE-639", post: bool = False) -> dict:  # type: ignore[type-arg]
    return {
        "case_id": f"G{i}:{'pos' if label else 'neg'}",
        "pair_id": f"G{i}:pos",
        "label": label,
        "cwe": cwe,
        "ecosystem": "pip",
        "post_cutoff": post,
        "reviewer": "r",
        "verdict": {"flag": flag, "cost_usd": 0.01, "latency_s": float(i), "status": "ok"},
    }


PREDS = [
    _p(1, 1, True), _p(1, 0, False),
    _p(2, 1, True), _p(2, 0, True),
    _p(3, 1, False), _p(3, 0, False),
    _p(4, 1, True, "CWE-862", True), _p(4, 0, False, "CWE-862", True),
]  # fmt: skip


def test_metrics_match_hand_computed_values() -> None:
    m = metrics(PREDS)
    # TP=3 (G1,G2,G4), FN=1 (G3), FP=1 (G2 neg), TN=3
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (3, 1, 1, 3)
    assert m["precision"] == 0.75 and m["recall"] == 0.75 and m["f1"] == 0.75
    sub = metrics([p for p in PREDS if p["cwe"] == "CWE-862"])
    assert sub["precision"] == 1.0 and sub["recall"] == 1.0


def test_bootstrap_is_deterministic_for_a_seed() -> None:
    a = bootstrap_ci(PREDS, "f1", seed=1, n=300)
    b = bootstrap_ci(PREDS, "f1", seed=1, n=300)
    assert a == b
    assert a[0] <= 0.75 <= a[1]


def test_report_rebuilds_from_saved_predictions(tmp_path: Path) -> None:
    (tmp_path / "r.jsonl").write_text("".join(json.dumps(p) + "\n" for p in PREDS), encoding="utf-8")
    one = render_report(tmp_path, seed=0)
    two = render_report(tmp_path, seed=0)
    assert one == two
    assert "| r |" in one and "0.75" in one
    assert "post-cutoff" in one
