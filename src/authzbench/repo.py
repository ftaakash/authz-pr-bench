"""Read-only view of one repository at one commit, fetched as text through the GitHub API.

Nothing is cloned or executed. Paths are checked against the commit's tree, so a tool call can
only ever reach files of that repository at that sha.
"""

from __future__ import annotations

import base64
import fnmatch
import posixpath
import re
from typing import Any

from .diffs import is_source
from .gh import GitHubLike

MAX_FILE_CHARS = 20_000
MAX_GREP_FILES = 25
MAX_GREP_HITS = 60


class RepoSnapshot:
    def __init__(self, gh: GitHubLike, repo: str, sha: str) -> None:
        self.gh = gh
        self.repo = repo
        self.sha = sha
        self._tree: dict[str, dict[str, Any]] | None = None
        self.fetches = 0

    @property
    def tree(self) -> dict[str, dict[str, Any]]:
        if self._tree is None:
            t = self.gh.get(f"/repos/{self.repo}/git/trees/{self.sha}?recursive=1") or {}
            self._tree = {e["path"]: e for e in t.get("tree", [])}
        return self._tree

    def _norm(self, path: str) -> str | None:
        p = path.replace("\\", "/").strip()
        if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p):
            return None
        p = posixpath.normpath(p)
        if p == ".":
            return ""
        if p.startswith(".."):
            return None
        return p

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        p = self._norm(path)
        if p is None or p not in self.tree or self.tree[p].get("type") != "blob":
            raise FileNotFoundError(f"{path}: not in repository at this commit")
        text = self._content(p)
        lines = text.splitlines()
        end = min(len(lines), end_line or len(lines))
        start = max(1, start_line)
        out = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
        if len(out) > MAX_FILE_CHARS:
            out = out[:MAX_FILE_CHARS] + "\n[truncated: ask for a line range]"
        return out

    def _content(self, p: str) -> str:
        self.fetches += 1
        got = self.gh.get(f"/repos/{self.repo}/contents/{p}?ref={self.sha}")
        if not got or got.get("encoding") != "base64":
            raise FileNotFoundError(f"{p}: content unavailable (too large or binary)")
        return base64.b64decode(got["content"]).decode("utf-8", "replace")

    def list_dir(self, path: str = "") -> str:
        p = self._norm(path or ".")
        if p is None:
            raise FileNotFoundError(f"{path}: not in repository at this commit")
        prefix = p + "/" if p else ""
        if p and p not in self.tree:
            raise FileNotFoundError(f"{path}: not in repository at this commit")
        kids = sorted(
            {
                k[len(prefix) :].split("/")[0] + ("/" if "/" in k[len(prefix) :] else "")
                for k in self.tree
                if k.startswith(prefix) and k != p
            }
        )
        return "\n".join(kids[:300]) or "(empty)"

    def grep(self, pattern: str, path: str = "", glob: str = "*") -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ValueError(f"bad regex: {e}") from e
        p = self._norm(path or ".")
        if p is None:
            raise FileNotFoundError(f"{path}: not in repository at this commit")
        prefix = p + "/" if p else ""
        files = [
            k
            for k, e in sorted(self.tree.items())
            if e.get("type") == "blob"
            and k.startswith(prefix)
            and is_source(k)
            and fnmatch.fnmatch(posixpath.basename(k), glob)
        ]
        note = ""
        if len(files) > MAX_GREP_FILES:
            note = f"\n[searched first {MAX_GREP_FILES} of {len(files)} files; narrow the path]"
            files = files[:MAX_GREP_FILES]
        hits: list[str] = []
        for f in files:
            try:
                text = self._content(f)
            except FileNotFoundError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{f}:{i}: {line.strip()[:200]}")
                    if len(hits) >= MAX_GREP_HITS:
                        return "\n".join(hits) + "\n[hit limit reached]" + note
        return ("\n".join(hits) or "(no matches)") + note
