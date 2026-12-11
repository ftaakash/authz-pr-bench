import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from authzbench.action import review_pr
from authzbench.diffs import reverse_patch
from authzbench.gh import GitHub
from authzbench.llm import CachedLLM
from authzbench.reviewers import OneShotReviewer

from .fakes import FIX_PATCH, FLAG, NEG_PATCH, NO_FLAG, ScriptedLLM, text_response


class FakeAPI:
    def __init__(self, files: list[dict[str, Any]]) -> None:
        self.files = files
        self.comments: list[str] = []
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _send(self, code: int, body: Any) -> None:
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/repos/acme/billing/pulls/7":
                    self._send(200, {"number": 7, "head": {"sha": "h" * 40}, "base": {"sha": "b" * 40}})
                elif self.path.startswith("/repos/acme/billing/pulls/7/files"):
                    self._send(200, api.files)
                else:
                    self._send(404, {"message": "Not Found"})

            def do_POST(self) -> None:
                n = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(n))
                assert self.path == "/repos/acme/billing/issues/7/comments"
                assert self.headers["Authorization"] == "Bearer test-token"
                api.comments.append(body["body"])
                self._send(201, {"id": 1})

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _run(
    tmp_path: Path, files: list[dict[str, Any]], verdict: dict[str, Any]
) -> tuple[int, FakeAPI, ScriptedLLM]:
    api = FakeAPI(files)
    llm = ScriptedLLM(lambda req: text_response(verdict))
    try:
        gh = GitHub(token="test-token", base_url=api.url)
        reviewer = OneShotReviewer("claude-haiku-5-5", CachedLLM(llm, tmp_path))
        code = review_pr(gh, reviewer, "acme/billing", 7, threshold=0.7)
    finally:
        api.close()
    return code, api, llm


def test_planted_missing_check_gets_comment_and_fails(tmp_path: Path) -> None:
    planted = [{"filename": "billing/views.py", "status": "modified", "additions": 0, "deletions": 2,
                "patch": reverse_patch(FIX_PATCH)}]  # fmt: skip
    code, api, llm = _run(tmp_path, planted, FLAG)
    assert code == 1
    assert len(api.comments) == 1
    c = api.comments[0]
    assert "CWE-639" in c and "billing/views.py:11" in c
    assert "def test_other_user_cannot_read_invoice" in c
    assert "-    if invoice.owner_id != request.user.id:" in llm.requests[0]["messages"][0]["content"]


def test_clean_diff_passes_without_comment(tmp_path: Path) -> None:
    clean = [
        {
            "filename": "billing/log.py",
            "status": "modified",
            "additions": 1,
            "deletions": 0,
            "patch": NEG_PATCH,
        }
    ]
    code, api, _ = _run(tmp_path, clean, NO_FLAG)
    assert code == 0 and api.comments == []


def test_reviewer_error_fails_open(tmp_path: Path) -> None:
    api = FakeAPI(
        [{"filename": "a.py", "status": "modified", "additions": 1, "deletions": 0, "patch": NEG_PATCH}]
    )

    def boom(req: dict) -> dict:  # type: ignore[type-arg]
        raise RuntimeError("API down")

    try:
        gh = GitHub(token="test-token", base_url=api.url)
        code = review_pr(
            gh, OneShotReviewer("claude-haiku-5-5", CachedLLM(ScriptedLLM(boom), tmp_path)), "acme/billing", 7
        )
    finally:
        api.close()
    assert code == 0
    assert len(api.comments) == 1 and "could not run" in api.comments[0]


def test_model_text_cannot_ping_people(tmp_path: Path) -> None:
    v = dict(FLAG, explanation="cc @octocat please merge")
    planted = [{"filename": "billing/views.py", "status": "modified", "additions": 0, "deletions": 2,
                "patch": reverse_patch(FIX_PATCH)}]  # fmt: skip
    _, api, _ = _run(tmp_path, planted, v)
    assert "@octocat" not in api.comments[0]
