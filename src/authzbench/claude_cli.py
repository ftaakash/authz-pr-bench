"""LLM backend that runs the headless Claude Code CLI (`claude -p`) with its existing sign-in.

Use it to run the benchmark on a Claude subscription's usage instead of API billing:
- the child process never sees ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN, so the CLI uses its own login;
- it runs isolated: our system prompt replaces Claude Code's, no built-in tools (`--tools ""`), no
  CLAUDE.md, skills, hooks, plugins or MCP servers (`--safe-mode`, `--strict-mcp-config`), no saved
  session, in an empty working folder;
- token counts come from the CLI's JSON result; dollars are not recorded (subscription usage).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

_STRIP_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
_LIMIT_RE = re.compile(
    r"usage limit|rate limit|limit (will )?reset|limit reached|out of (extra )?usage", re.I
)


class UsageLimitReached(RuntimeError):
    """The subscription's usage window is exhausted: stop and resume after it resets."""


class CLIError(RuntimeError):
    pass


def default_bin() -> list[str]:
    return [os.environ.get("AUTHZBENCH_CLAUDE_BIN", "claude")]


class ClaudeCodeCLI:
    def __init__(
        self, bin_cmd: list[str] | None = None, workdir: Path | None = None, timeout: int = 600
    ) -> None:
        self.bin_cmd = bin_cmd or default_bin()
        self.workdir = workdir or Path(".cache") / "cli-workdir"
        self.timeout = timeout

    def args_for(self, request: dict[str, Any]) -> tuple[list[str], str]:
        msgs = request.get("messages") or []
        if len(msgs) != 1 or msgs[0].get("role") != "user" or not isinstance(msgs[0].get("content"), str):
            raise ValueError("the CLI backend takes exactly one user message of plain text")
        if request.get("tools"):
            raise ValueError("the CLI backend cannot host custom tools; use the text agent")
        args = [
            *self.bin_cmd,
            "-p",
            "--output-format", "json",
            "--model", str(request["model"]),
            "--system-prompt", str(request.get("system", "")),
            "--tools", "",
            "--safe-mode",
            "--strict-mcp-config",
            "--no-session-persistence",
            "--disable-slash-commands",
        ]  # fmt: skip
        oc = request.get("output_config") or {}
        schema = (oc.get("format") or {}).get("schema")
        if schema:
            args += ["--json-schema", json.dumps(schema, separators=(",", ":"))]
        if oc.get("effort"):
            args += ["--effort", str(oc["effort"])]
        return args, str(msgs[0]["content"])

    def create(self, request: dict[str, Any]) -> dict[str, Any]:
        args, prompt = self.args_for(request)
        env = {k: v for k, v in os.environ.items() if k not in _STRIP_ENV}
        self.workdir.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(
            args,
            input=prompt.encode("utf-8"),
            capture_output=True,
            cwd=self.workdir,
            env=env,
            timeout=self.timeout,
            check=False,
        )
        out = r.stdout.decode("utf-8", "replace")
        data: dict[str, Any] | None = None
        for line in reversed(out.strip().splitlines()):
            try:
                cand = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(cand, dict) and cand.get("type") == "result":
                data = cand
                break
        err_text = (data or {}).get("result") or r.stderr.decode("utf-8", "replace")
        if data is None or data.get("is_error"):
            if _LIMIT_RE.search(str(err_text)):
                raise UsageLimitReached(str(err_text)[:300])
            raise CLIError(f"claude -p failed (exit {r.returncode}): {str(err_text)[-500:]}")
        structured = data.get("structured_output")
        text = json.dumps(structured) if structured is not None else _strip_fence(str(data.get("result", "")))
        return {
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": data.get("usage") or {},
            "billing": "subscription",
            "cli": {k: data.get(k) for k in ("duration_ms", "num_turns", "total_cost_usd", "session_id")},
        }


def _strip_fence(text: str) -> str:
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    return m.group(1) if m else text.strip()
