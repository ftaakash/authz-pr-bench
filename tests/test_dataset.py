from authzbench.dataset import BuildConfig, build_cases
from authzbench.diffs import reverse_patch

from .fakes import FIX_PATCH, FakeGitHub, advisory, billing_routes


def test_reverse_patch_swaps_lines_and_ranges() -> None:
    rev = reverse_patch(FIX_PATCH)
    assert rev.startswith("@@ -10,8 +10,6 @@")
    assert "-    if invoice.owner_id != request.user.id:" in rev
    assert "-        raise PermissionDenied" in rev
    assert "+    if" not in rev


def test_build_positive_and_negative_from_linked_advisory() -> None:
    gh = FakeGitHub(billing_routes())
    advs = [
        advisory("GHSA-aaaa-bbbb-cccc", ["https://github.com/acme/billing/commit/f1a0000000"]),
        advisory("GHSA-nolink-0000-0000", ["https://nvd.nist.gov/vuln/detail/CVE-2026-1"]),
    ]
    cases, report = build_cases(advs, gh, BuildConfig())
    pos = [c for c in cases if c.label == 1]
    neg = [c for c in cases if c.label == 0]
    assert len(pos) == 1 and len(neg) == 1
    p = pos[0]
    assert p.repo == "acme/billing" and p.cwe == "CWE-639"
    # the positive removes the check the fix added, and carries no test file
    assert "-    if invoice.owner_id != request.user.id:" in p.diff
    assert "tests/test_views.py" not in p.diff
    assert p.head_sha == "pa7" + "0" * 37  # the vulnerable state
    assert p.post_cutoff is True
    # the negative is from the same repo, before the fix, and not the security commit
    n = neg[0]
    assert n.repo == "acme/billing" and n.head_sha.startswith("ne9")
    assert "+import os" in n.diff
    assert n.pair_id == p.id
    assert report.dropped == {"no_link": 1}
    assert report.positives == 1 and report.negatives == 1


def test_case_dict_hides_label_hints_from_reviewer_view() -> None:
    gh = FakeGitHub(billing_routes())
    cases, _ = build_cases(
        [advisory("GHSA-aaaa-bbbb-cccc", ["https://github.com/acme/billing/commit/f1a0000000"])],
        gh,
        BuildConfig(),
    )
    view = cases[0].reviewer_view()
    assert set(view) == {"repo", "head_sha", "diff"}
    assert "GHSA" not in view["diff"]


def test_reverse_of_added_file_is_a_deletion() -> None:
    from authzbench.diffs import file_diff

    d = file_diff(
        {"filename": "app/guard.py", "status": "added", "patch": "@@ -0,0 +1,1 @@\n+check()\n"}, True
    )
    assert "--- a/app/guard.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-check()" in d


def test_test_and_vendor_files_are_not_source() -> None:
    from authzbench.diffs import is_source

    assert is_source("pkg/views.py")
    assert not is_source("tests/test_views.py")
    assert not is_source("src/app.spec.ts")
    assert not is_source("dist/bundle.js")
    assert not is_source("README.md")


def test_oversized_fix_and_repo_cap_are_counted() -> None:
    routes = billing_routes()
    big = dict(routes["/repos/acme/billing/commits/f1a0000000"])
    big["files"] = [dict(big["files"][0], additions=500)]
    routes["/repos/acme/billing/commits/b19a000000"] = big
    gh = FakeGitHub(routes)
    advs = [
        advisory("GHSA-1", ["https://github.com/acme/billing/commit/b19a000000"]),
        advisory("GHSA-2", ["https://github.com/acme/billing/commit/f1a0000000"]),
        advisory("GHSA-3", ["https://github.com/acme/billing/commit/f1a0000000"]),
    ]
    cases, report = build_cases(advs, gh, BuildConfig(per_repo_cap=1))
    assert report.positives == 1
    assert report.dropped == {"repo_cap": 1, "too_large": 1}


def test_more_test_file_shapes_are_not_source() -> None:
    from authzbench.diffs import is_source

    for path in [
        "weblate/api/tests.py",
        "libs/x/test_utils/_e2e.py",
        "src/test-utils/ports.ts",
        "ag2/testing.py",
        "vitest.config.ts",
        "apps/admin/vitest.acceptance.config.ts",
        "pkg/conftest.py",
        "packages/better-auth/vitest.config.adapters.ts",
    ]:
        assert not is_source(path), path
    assert is_source("jupyter_server/kernelspecs/handlers.py")
    assert is_source("packages/api-spec/src/dashboard/index.ts")


def test_advisory_ids_in_the_diff_drop_the_case() -> None:
    routes = billing_routes()
    fix = dict(routes["/repos/acme/billing/commits/f1a0000000"])
    f0 = dict(fix["files"][0])
    f0["patch"] = f0["patch"].replace(
        "raise PermissionDenied", "raise PermissionDenied  # GHSA-aaaa-bbbb-cccc"
    )
    fix["files"] = [f0]
    routes["/repos/acme/billing/commits/f1a0000000"] = fix
    cases, report = build_cases(
        [advisory("GHSA-aaaa-bbbb-cccc", ["https://github.com/acme/billing/commit/f1a0000000"])],
        FakeGitHub(routes),
        BuildConfig(),
    )
    assert cases == [] and report.dropped == {"advisory_id_in_diff": 1}


def test_advisory_id_split_across_lines_is_detected() -> None:
    from authzbench.diffs import ADVISORY_ID_RE

    assert ADVISORY_ID_RE.search("// a past regression, GHSA-wr5r-wqp2-")
    assert not ADVISORY_ID_RE.search("const ghsa = 1")
