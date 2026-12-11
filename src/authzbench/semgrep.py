"""Semgrep OSS baseline, run inside Docker.

The PR's head-side files are fetched as text through the GitHub API, packed into a tar archive
and streamed to the container on stdin, so no host folder is mounted. A case is flagged when a
finding overlaps a changed hunk on the head side: `semgrep-any` counts every rule,
`semgrep-authz` only rules tagged with an access-control CWE or OWASP A01.
"""

from __future__ import annotations

import base64
import io
import json
import re
import subprocess
import tarfile
import time
from collections import defaultdict
from typing import Any

from .dataset import Case
from .gh import GitHubLike
from .reviewers import Verdict

IMAGE = "semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"  # 1.188.0
CONFIGS = ("p/default", "p/owasp-top-ten")
AUTHZ_CWES = {"CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-269", "CWE-266", "CWE-732"}
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def head_hunks(diff: str) -> dict[str, list[tuple[int, int]]]:
    """Map head-side file path -> list of (first, last) line ranges covered by hunks."""
    out: dict[str, list[tuple[int, int]]] = defaultdict(list)
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            current = None if target == "/dev/null" else target.removeprefix("b/")
            continue
        m = _HUNK.match(line)
        if m and current:
            start = int(m.group(1))
            length = 1 if m.group(2) is None else int(m.group(2))
            out[current].append((start, start + max(length, 1) - 1))
    return dict(out)


def _is_authz(result: dict[str, Any]) -> bool:
    meta = (result.get("extra") or {}).get("metadata") or {}
    cwes = meta.get("cwe") or []
    if isinstance(cwes, str):
        cwes = [cwes]
    owasp = meta.get("owasp") or []
    if isinstance(owasp, str):
        owasp = [owasp]
    cwe_ids = {c.split(":")[0].strip() for c in cwes}
    return bool(cwe_ids & AUTHZ_CWES) or any(str(o).startswith("A01") for o in owasp)


def verdicts_from_results(
    results: list[dict[str, Any]],
    hunks: dict[str, dict[str, list[tuple[int, int]]]],
    authz_only: bool,
) -> dict[str, Verdict]:
    """results paths look like /tmp/w/<case_key>/<file path>; hunks keyed by case_key."""
    out = {key: Verdict(cwe="none") for key in hunks}
    for r in results:
        parts = str(r.get("path", "")).split("/")
        try:
            i = parts.index("w")
        except ValueError:
            continue
        key, path = parts[i + 1], "/".join(parts[i + 2 :])
        if key not in out or (authz_only and not _is_authz(r)):
            continue
        s, e = int(r["start"]["line"]), int(r["end"]["line"])
        if any(a <= e and s <= b for a, b in hunks[key].get(path, [])):
            v = out[key]
            v.flag = True
            v.confidence = 1.0
            v.cwe = "CWE-285"
            v.evidence.append({"file": path, "line": s, "code": r.get("check_id", "")})
            v.explanation = "; ".join(sorted({x["code"] for x in v.evidence}))
    return out


def prefetch(cases: list[Case], gh: GitHubLike, workers: int = 8) -> int:
    """Fetch every head-side file in parallel so `collect` reads from the cache."""
    from concurrent.futures import ThreadPoolExecutor

    paths = [
        f"/repos/{c.repo}/contents/{path}?ref={c.head_sha}" for c in cases for path in head_hunks(c.diff)
    ]
    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(gh.get, paths))
    return len(paths)


def collect(cases: list[Case], gh: GitHubLike) -> tuple[bytes, dict[str, dict[str, list[tuple[int, int]]]]]:
    buf = io.BytesIO()
    hunks: dict[str, dict[str, list[tuple[int, int]]]] = {}
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for idx, case in enumerate(cases):
            key = f"c{idx}"
            hunks[key] = head_hunks(case.diff)
            for path in hunks[key]:
                got = gh.get(f"/repos/{case.repo}/contents/{path}?ref={case.head_sha}")
                if not got or got.get("encoding") != "base64":
                    continue
                data = base64.b64decode(got["content"])
                info = tarfile.TarInfo(f"{key}/{path}")
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue(), hunks


def run_semgrep(tar_bytes: bytes, timeout: int = 3600) -> tuple[list[dict[str, Any]], float, str]:
    cfg = " ".join(f"--config {c}" for c in CONFIGS)
    script = (
        "mkdir -p /tmp/w && tar -x -C /tmp/w && "
        f"semgrep scan {cfg} --json --metrics=off --quiet --timeout 30 --max-target-bytes 2000000 /tmp/w"
    )
    cmd = [
        "docker", "run", "-i", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--memory", "4g", "--pids-limit", "512", IMAGE, "sh", "-c", script,
    ]  # fmt: skip
    t0 = time.perf_counter()
    r = subprocess.run(cmd, input=tar_bytes, capture_output=True, timeout=timeout, check=False)
    elapsed = time.perf_counter() - t0
    try:
        data = json.loads(r.stdout.decode("utf-8", "replace"))
    except json.JSONDecodeError as e:
        raise RuntimeError(f"semgrep failed ({r.returncode}): {r.stderr.decode()[-2000:]}") from e
    return list(data.get("results", [])), elapsed, json.dumps(data.get("version", ""))
