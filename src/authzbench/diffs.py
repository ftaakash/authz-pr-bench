"""Unified-diff helpers: classify files, reverse GitHub per-file patches, assemble a PR diff."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

SRC_EXT = (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
_TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|e2e|fixtures?|__mocks__|test[-_]utils?|testing|testdata)/"
    r"|(^|/)(tests?|testing|conftest)\.py$"
    r"|(_test|\.test|\.spec|test_|-test-harness|\.test-harness)[^/]*$"
    r"|(^|/)(vitest|jest|playwright|karma)[^/]*\.config\.[cm]?[jt]s$",
    re.I,
)
ADVISORY_ID_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,}", re.I)
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
AUTHZ_RE = re.compile(
    r"permission|authori[sz]|forbidden|403|401|owner|tenant|role|admin|is_staff|superuser|"
    r"has_perm|can[A-Z_]|access|scope|user_id|userId|request\.user|current_user|currentUser|"
    r"session|deny|denied|allowed|policy|guard|check|verify|auth",
    re.I,
)


def is_test(path: str) -> bool:
    return bool(_TEST_RE.search(path))


def is_source(path: str) -> bool:
    return (
        path.endswith(SRC_EXT)
        and not is_test(path)
        and ".min." not in path
        and not re.search(r"(^|/)(dist|build|vendor|node_modules)/", path)
    )


def reverse_patch(patch: str) -> str:
    """Reverse the hunks of one file's patch (as GitHub returns it: hunks only, no file header)."""
    out: list[str] = []
    for line in patch.splitlines():
        m = _HUNK_RE.match(line)
        if m:
            a, alen, b, blen, rest = m.groups()
            old = f"{b}" if blen is None else f"{b},{blen}"
            new = f"{a}" if alen is None else f"{a},{alen}"
            out.append(f"@@ -{old} +{new} @@{rest}")
        elif line.startswith("+"):
            out.append("-" + line[1:])
        elif line.startswith("-"):
            out.append("+" + line[1:])
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def file_diff(f: dict[str, Any], reverse: bool) -> str:
    """Full git-style diff text for one file entry of a GitHub commit/PR files list."""
    name = f["filename"]
    prev = f.get("previous_filename") or name
    status = f.get("status", "modified")
    old, new = (name, prev) if reverse else (prev, name)
    created = status == "added"
    deleted = status == "removed"
    if reverse:
        created, deleted = deleted, created
    head = [f"diff --git a/{old} b/{new}"]
    head.append("--- /dev/null" if created else f"--- a/{old}")
    head.append("+++ /dev/null" if deleted else f"+++ b/{new}")
    patch = f.get("patch", "")
    body = reverse_patch(patch) if reverse else (patch if patch.endswith("\n") else patch + "\n")
    return "\n".join(head) + "\n" + body


def build_diff(files: Iterable[dict[str, Any]], reverse: bool) -> str:
    return "".join(file_diff(f, reverse) for f in files)


def source_files(files: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in files if is_source(f["filename"])]


def changed_lines(files: Iterable[dict[str, Any]]) -> int:
    return sum(int(f.get("additions", 0)) + int(f.get("deletions", 0)) for f in files)


def added_lines(files: Iterable[dict[str, Any]]) -> list[str]:
    return [
        ln[1:]
        for f in files
        for ln in f.get("patch", "").splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]
