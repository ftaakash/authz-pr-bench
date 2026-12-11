"""Build benchmark cases from GitHub security advisories.

Positive case: the reverse of the advisory's fix commit (the PR that would introduce the bug),
restricted to non-test source files. Negative case: a clean commit from the same repository,
taken from the history just before the fix, size-matched to the positive.
"""

from __future__ import annotations

import json
import random
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .diffs import ADVISORY_ID_RE, AUTHZ_RE, added_lines, build_diff, changed_lines, source_files
from .gh import GitHubLike

TARGET_CWES = ("CWE-639", "CWE-862", "CWE-863", "CWE-285")
ECOSYSTEMS = ("pip", "npm")
CUTOFF = "2026-07-01"  # models' training-data cutoff is Jun 2026 (models overview, checked 2026-12-11)
_SEC_MSG_RE = re.compile(
    r"secur|vuln|cve|ghsa|auth|permission|bypass|idor|access|privilege|exploit|inject", re.I
)
_COMMIT_RE = re.compile(r"github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-f]{7,40})")
_PULL_RE = re.compile(r"github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)")


@dataclass
class BuildConfig:
    max_src_files: int = 15
    max_src_lines: int = 400
    per_repo_cap: int = 20
    neg_candidates: int = 6
    seed: int = 6


@dataclass
class Case:
    id: str
    label: int
    ghsa: str
    cwe: str
    cwes: list[str]
    ecosystem: str
    repo: str
    published: str
    post_cutoff: bool
    base_sha: str
    head_sha: str
    diff: str
    files: list[str]
    src_lines: int
    source_commit: str
    pair_id: str
    advisory_url: str

    def reviewer_view(self) -> dict[str, str]:
        """What a reviewer may see: no label, advisory, CWE or commit message."""
        return {"repo": self.repo, "head_sha": self.head_sha, "diff": self.diff}

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Case:
        return cls(**d)


@dataclass
class BuildReport:
    advisories: int = 0
    positives: int = 0
    negatives: int = 0
    dropped: dict[str, int] = field(default_factory=dict)
    by_cwe: dict[str, int] = field(default_factory=dict)
    by_ecosystem: dict[str, int] = field(default_factory=dict)
    post_cutoff_positives: int = 0
    repos: int = 0


def load_cases(path: Path) -> list[Case]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [Case.from_dict(json.loads(ln)) for ln in lines if ln.strip()]


def fetch_pool(gh: GitHubLike) -> list[dict[str, Any]]:
    pool: dict[str, dict[str, Any]] = {}
    for eco in ECOSYSTEMS:
        for cwe in TARGET_CWES:
            num = cwe.split("-")[1]
            for a in gh.paginate(f"/advisories?type=reviewed&cwes={num}&ecosystem={eco}&per_page=100"):
                pool.setdefault(a["ghsa_id"], a)
    return sorted(pool.values(), key=lambda a: a["ghsa_id"])


def _cwes(adv: dict[str, Any]) -> list[str]:
    return [c["cwe_id"] for c in adv.get("cwes") or []]


def _primary_cwe(adv: dict[str, Any]) -> str:
    cw = _cwes(adv)
    return next((c for c in TARGET_CWES if c in cw), cw[0] if cw else "unknown")


def _ecosystem(adv: dict[str, Any]) -> str:
    for v in adv.get("vulnerabilities") or []:
        eco = (v.get("package") or {}).get("ecosystem")
        if eco:
            return str(eco)
    return "unknown"


def _fix_commit(adv: dict[str, Any], gh: GitHubLike) -> tuple[str, dict[str, Any] | None, str]:
    """Return (repo, commit json, reason). commit is None when untraceable."""
    refs = adv.get("references") or []
    commits = [m.groups() for r in refs if (m := _COMMIT_RE.search(r))]
    pulls = [m.groups() for r in refs if (m := _PULL_RE.search(r))]
    if not commits and not pulls:
        return "", None, "no_link"
    for owner, name, sha in commits:
        c = gh.get(f"/repos/{owner}/{name}/commits/{sha}")
        if c and c.get("files") is not None:
            if len(c.get("parents") or []) != 1:
                return f"{owner}/{name}", None, "merge_commit"
            return f"{owner}/{name}", c, "ok"
    for owner, name, num in pulls:
        p = gh.get(f"/repos/{owner}/{name}/pulls/{num}")
        if p and p.get("merged") and p.get("merge_commit_sha"):
            c = gh.get(f"/repos/{owner}/{name}/commits/{p['merge_commit_sha']}")
            if c and c.get("files") is not None:
                if len(c.get("parents") or []) != 1:
                    return f"{owner}/{name}", None, "merge_commit"
                return f"{owner}/{name}", c, "ok"
    return "", None, "link_unfetchable"


def _check_size(files: list[dict[str, Any]], cfg: BuildConfig) -> str:
    if not files:
        return "no_source_change"
    if any("patch" not in f for f in files):
        return "patch_omitted"
    if len(files) > cfg.max_src_files or changed_lines(files) > cfg.max_src_lines:
        return "too_large"
    return "ok"


def _negative(
    gh: GitHubLike, repo: str, fix: dict[str, Any], target_lines: int, cfg: BuildConfig
) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    parent = fix["parents"][0]["sha"]
    history = gh.get(f"/repos/{repo}/commits?sha={parent}&per_page=40") or []
    found: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    tried = 0
    for item in history:
        if tried >= cfg.neg_candidates:
            break
        if item["sha"] == fix["sha"] or len(item.get("parents") or []) != 1:
            continue
        if _SEC_MSG_RE.search(item["commit"]["message"]):
            continue
        tried += 1
        full = gh.get(f"/repos/{repo}/commits/{item['sha']}")
        if not full:
            continue
        src = source_files(full.get("files") or [])
        if any(ADVISORY_ID_RE.search(f.get("patch", "")) for f in src):
            continue
        if _check_size(src, cfg) == "ok":
            found.append((full, src))
    if not found:
        return None
    return min(found, key=lambda fs: abs(changed_lines(fs[1]) - target_lines))


def build_cases(
    advisories: list[dict[str, Any]], gh: GitHubLike, cfg: BuildConfig
) -> tuple[list[Case], BuildReport]:
    report = BuildReport(advisories=len(advisories))
    dropped: Counter[str] = Counter()
    per_repo: Counter[str] = Counter()
    cases: list[Case] = []
    order = list(advisories)
    random.Random(cfg.seed).shuffle(order)  # noqa: S311 (reproducible sampling, not security)
    for adv in order:
        repo, fix, reason = _fix_commit(adv, gh)
        if fix is None:
            dropped[reason] += 1
            continue
        src = source_files(fix["files"])
        size = _check_size(src, cfg)
        if size != "ok":
            dropped[size] += 1
            continue
        if not any(AUTHZ_RE.search(ln) for ln in added_lines(src)):
            dropped["no_authz_line_added"] += 1
            continue
        if any(ADVISORY_ID_RE.search(f.get("patch", "")) for f in src):
            dropped["advisory_id_in_diff"] += 1
            continue
        if per_repo[repo] >= cfg.per_repo_cap:
            dropped["repo_cap"] += 1
            continue
        neg = _negative(gh, repo, fix, changed_lines(src), cfg)
        if neg is None:
            dropped["no_negative"] += 1
            continue
        published = adv["published_at"][:10]
        common = {
            "ghsa": adv["ghsa_id"],
            "cwe": _primary_cwe(adv),
            "cwes": _cwes(adv),
            "ecosystem": _ecosystem(adv),
            "repo": repo,
            "published": published,
            "post_cutoff": published >= CUTOFF,
            "advisory_url": adv.get("html_url", ""),
        }
        pos_id = f"{adv['ghsa_id']}:pos"
        cases.append(
            Case(
                id=pos_id,
                label=1,
                base_sha=fix["sha"],
                head_sha=fix["parents"][0]["sha"],
                diff=build_diff(src, reverse=True),
                files=[f["filename"] for f in src],
                src_lines=changed_lines(src),
                source_commit=fix["sha"],
                pair_id=pos_id,
                **common,
            )
        )
        ncommit, nsrc = neg
        cases.append(
            Case(
                id=f"{adv['ghsa_id']}:neg",
                label=0,
                base_sha=ncommit["parents"][0]["sha"],
                head_sha=ncommit["sha"],
                diff=build_diff(nsrc, reverse=False),
                files=[f["filename"] for f in nsrc],
                src_lines=changed_lines(nsrc),
                source_commit=ncommit["sha"],
                pair_id=pos_id,
                **common,
            )
        )
        per_repo[repo] += 1
    pos = [c for c in cases if c.label == 1]
    report.positives = len(pos)
    report.negatives = len(cases) - len(pos)
    report.dropped = dict(sorted(dropped.items()))
    report.by_cwe = dict(sorted(Counter(c.cwe for c in pos).items()))
    report.by_ecosystem = dict(sorted(Counter(c.ecosystem for c in pos).items()))
    report.post_cutoff_positives = sum(c.post_cutoff for c in pos)
    report.repos = len({c.repo for c in pos})
    return cases, report


def write_dataset(cases: list[Case], report: BuildReport, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    ordered = sorted(cases, key=lambda c: c.id)
    (out_dir / "authzbench.jsonl").write_text(
        "".join(c.to_json() + "\n" for c in ordered), encoding="utf-8", newline="\n"
    )
    (out_dir / "build-report.json").write_text(
        json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8", newline="\n"
    )
