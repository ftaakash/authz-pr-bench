"""Minimal read-only GitHub REST client with an on-disk response cache.

GET requests for reading; one POST helper for the Action's PR comment. Third-party code is
fetched as text and never executed.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

API = "https://api.github.com"


class GitHubLike(Protocol):
    def get(self, path: str) -> Any: ...

    def paginate(self, path: str) -> list[Any]: ...


def find_token() -> str | None:
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(var):
            return os.environ[var]
    gh = shutil.which("gh")
    if gh:
        r = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, check=False)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return None


class GitHub:
    def __init__(
        self,
        token: str | None = None,
        base_url: str = API,
        cache_dir: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.cache_dir = cache_dir
        self.timeout = timeout
        self.requests_made = 0

    def _cache_path(self, key: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def request(
        self, method: str, path: str, body: Any = None, accept: str = "application/vnd.github+json"
    ) -> tuple[int, Any, dict[str, str]]:
        url = path if path.startswith("http") else self.base_url + path
        if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("refusing non-HTTPS GitHub URL")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 (scheme checked above)
        req.add_header("Accept", accept)
        req.add_header("User-Agent", "authz-pr-bench")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        for attempt in range(4):
            self.requests_made += 1
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                    raw = resp.read().decode("utf-8", "replace")
                    ctype = resp.headers.get("Content-Type", "")
                    parsed = json.loads(raw) if "json" in ctype and raw else raw
                    return resp.status, parsed, dict(resp.headers)
            except urllib.error.HTTPError as e:
                retry_after = e.headers.get("Retry-After")
                if e.code in (403, 429) and retry_after and attempt < 3:
                    time.sleep(min(60, int(retry_after)))
                    continue
                if e.code >= 500 and attempt < 3:
                    time.sleep(2 * (attempt + 1))
                    continue
                return e.code, None, dict(e.headers)
            except (http.client.HTTPException, TimeoutError, ConnectionError, urllib.error.URLError):
                if attempt < 3:
                    time.sleep(3 * (attempt + 1))
                    continue
        return 599, None, {}

    def _cached(self, path: str) -> tuple[int, Any, str | None]:
        """GET with cache; returns (status, body, next-page URL from the Link header)."""
        cp = self._cache_path("GET " + path)
        if cp is not None and cp.exists():
            rec = json.loads(cp.read_text(encoding="utf-8"))
            return int(rec["status"]), rec["body"], rec.get("next")
        status, body, headers = self.request("GET", path)
        link = {k.lower(): v for k, v in headers.items()}.get("link", "")
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        nxt = m.group(1) if m else None
        result = body if 200 <= status < 300 else None
        if cp is not None and (200 <= status < 300 or status in (404, 409, 410, 422)):
            cp.parent.mkdir(parents=True, exist_ok=True)
            rec = {"path": path, "status": status, "body": result, "next": nxt}
            tmp = cp.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(rec), encoding="utf-8")
            os.replace(tmp, cp)  # atomic: concurrent readers never see a partial file
        return status, result, nxt

    def get(self, path: str) -> Any:
        """GET one resource; None on 404/422/etc. Successful bodies (and 404s) are cached."""
        return self._cached(path)[1]

    def paginate(self, path: str, max_pages: int = 50) -> list[Any]:
        """Follow the Link rel="next" header (works for both page and cursor pagination)."""
        out: list[Any] = []
        url: str | None = path
        for _ in range(max_pages):
            if url is None:
                break
            _, body, url = self._cached(url)
            if not body:
                break
            out.extend(body)
        return out
