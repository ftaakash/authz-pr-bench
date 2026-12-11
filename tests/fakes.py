"""Test doubles: a GitHub client answering from a dict, and a scripted LLM client."""

from __future__ import annotations

from typing import Any


class FakeGitHub:
    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes
        self.calls: list[str] = []

    def get(self, path: str) -> Any:
        self.calls.append(path)
        if path not in self.routes:
            return None
        return self.routes[path]

    def paginate(self, path: str) -> list[Any]:
        got = self.get(path)
        return list(got or [])


FIX_PATCH = (
    "@@ -10,6 +10,8 @@ def get_invoice(request, invoice_id):\n"
    "     invoice = Invoice.objects.get(pk=invoice_id)\n"
    "+    if invoice.owner_id != request.user.id:\n"
    "+        raise PermissionDenied\n"
    "     return render(request, 'invoice.html', {'invoice': invoice})\n"
)

NEG_PATCH = "@@ -1,3 +1,4 @@\n import logging\n+import os\n \n log = logging.getLogger(__name__)\n"


def advisory(
    ghsa: str, refs: list[str], cwe: str = "CWE-639", published: str = "2026-08-01T00:00:00Z"
) -> dict[str, Any]:
    return {
        "ghsa_id": ghsa,
        "html_url": f"https://github.com/advisories/{ghsa}",
        "summary": "Invoice IDOR",
        "references": refs,
        "source_code_location": "https://github.com/acme/billing",
        "published_at": published,
        "cwes": [{"cwe_id": cwe, "name": "x"}],
        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "billing"}}],
    }


def commit(sha: str, parent: str, files: list[dict[str, Any]], message: str = "work") -> dict[str, Any]:
    return {"sha": sha, "parents": [{"sha": parent}], "commit": {"message": message}, "files": files}


def billing_routes() -> dict[str, Any]:
    fix = commit(
        "f1a" + "0" * 37,
        "pa7" + "0" * 37,
        [
            {
                "filename": "billing/views.py",
                "status": "modified",
                "additions": 2,
                "deletions": 0,
                "patch": FIX_PATCH,
            },
            {
                "filename": "tests/test_views.py",
                "status": "modified",
                "additions": 5,
                "deletions": 0,
                "patch": "@@ -1,1 +1,2 @@\n x\n+def test_idor(): ...\n",
            },
        ],
        message="fix: check invoice owner",
    )
    neg = commit(
        "ne9" + "0" * 37,
        "pp0" + "0" * 37,
        [
            {
                "filename": "billing/log.py",
                "status": "modified",
                "additions": 1,
                "deletions": 0,
                "patch": NEG_PATCH,
            }
        ],
        message="chore: import os",
    )
    sec = commit("5ec" + "0" * 37, "x" * 40, [], message="Fix security issue")
    return {
        "/repos/acme/billing/commits/f1a0000000": fix,
        f"/repos/acme/billing/commits/{'pa7' + '0' * 37}": None,
        f"/repos/acme/billing/commits?sha={'pa7' + '0' * 37}&per_page=40": [
            {"sha": sec["sha"], "parents": [{"sha": "a"}], "commit": sec["commit"]},
            {"sha": neg["sha"], "parents": [{"sha": "b"}], "commit": neg["commit"]},
        ],
        f"/repos/acme/billing/commits/{neg['sha']}": neg,
    }
