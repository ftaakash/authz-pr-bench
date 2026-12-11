from authzbench.semgrep import head_hunks, verdicts_from_results

DIFF = (
    "diff --git a/app/views.py b/app/views.py\n--- a/app/views.py\n+++ b/app/views.py\n"
    "@@ -10,8 +10,6 @@ def f():\n x\n-    if a:\n-        raise\n y\n"
    "diff --git a/old.py b/old.py\n--- a/old.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-x\n"
)


def _r(path: str, line: int, cwe: list[str], owasp: list[str] | None = None) -> dict:  # type: ignore[type-arg]
    return {
        "path": f"/tmp/w/{path}",
        "check_id": "rule.x",
        "start": {"line": line},
        "end": {"line": line},
        "extra": {"metadata": {"cwe": cwe, "owasp": owasp or []}},
    }


def test_head_hunks_skips_deleted_files() -> None:
    assert head_hunks(DIFF) == {"app/views.py": [(10, 15)]}


def test_only_findings_on_changed_hunks_count_and_authz_filter() -> None:
    hunks = {"c0": head_hunks(DIFF), "c1": head_hunks(DIFF)}
    results = [
        _r("c0/app/views.py", 12, ["CWE-862: Missing Authorization"]),
        _r("c1/app/views.py", 40, ["CWE-862: Missing Authorization"]),  # outside the hunk
        _r("c1/app/views.py", 11, ["CWE-79: XSS"]),
    ]
    authz = verdicts_from_results(results, hunks, authz_only=True)
    assert authz["c0"].flag and not authz["c1"].flag
    anyrule = verdicts_from_results(results, hunks, authz_only=False)
    assert anyrule["c1"].flag
