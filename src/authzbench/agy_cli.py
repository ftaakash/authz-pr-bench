"""LLM backend that runs the Antigravity CLI (`agy -p`) with its cached Google sign-in.

This is how the Gemini models in Antigravity (for example Gemini 4 Neon) are benchmarked on a Google AI
plan instead of an API key. Documented behaviour it relies on (antigravity.google/docs/cli):
- the prompt goes in on stdin as one `--input-format stream-json` line, so no prompt hits the Windows
  command-line length limit; the final `result` event has the same fields as `--output-format json`;
- usage: `input_tokens` (cache reads included), `cache_read_tokens`, `output_tokens` (thinking included);
- the API-key route needs `GEMINI_API_KEY` plus `modelProvider` in settings, ADC needs `AGY_ADC_AUTH`:
  those variables are stripped, and a settings file that sets `modelProvider` is refused.

Isolation: every call runs as a custom agent written into the empty working folder, with
`tools: []` and `excludeDefaultComponents: true` (no default tools or system prompt; the reviewer
instructions become the agent's prompt), plus `toolPermission: "strict"` and deny rules for every
documented action. A live probe on 2026-12-15 (agy 1.5.31) asked the model to list the folder, read a
decoy file inside and outside it, fetch a URL, search the web and run a command: it made no tool call
and had no tool but `manage_task` (agy's own task list, allowed). Any other tool use is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .claude_cli import CLIError, UsageLimitReached, _strip_fence

_STRIP_ENV = ("GEMINI_API_KEY", "AGY_ADC_AUTH", "GOOGLE_GEMINI_BASE_URL")
# agy's exact quota text is not documented; these cover the wording its docs and /usage use.
_LIMIT_RE = re.compile(
    r"quota|rate.?limit|usage limit|exhausted|resource_exhausted|\b429\b|refreshes in", re.I
)


DENY_ALL = (
    "read_file(*)",
    "write_file(*)",
    "read_url(*)",
    "execute_url(*)",
    "download_url(*)",
    "command(*)",
    "mcp(*)",
)
SESSION_SETTINGS = {"toolPermission": "strict", "permissions": {"deny": list(DENY_ALL)}}


# Acts only on agy's own background tasks in the same conversation; with no other tool none can exist.
HARMLESS_TOOLS = frozenset({"manage_task"})


class ToolUseDetected(RuntimeError):
    """The model used a tool despite the lockdown: the answer is discarded and the run stops."""


class ApiKeyRouteConfigured(RuntimeError):
    """agy's settings route it to an API key or a custom endpoint; refuse rather than bill that."""


def default_settings_path() -> Path:
    return Path.home() / ".gemini" / "antigravity-cli" / "settings.json"


class AgyCLI:
    def __init__(
        self,
        bin_cmd: list[str] | None = None,
        workdir: Path | None = None,
        timeout: int = 900,
        settings_path: Path | None = None,
    ) -> None:
        self.bin_cmd = bin_cmd or [os.environ.get("AUTHZBENCH_AGY_BIN", "agy")]
        self.workdir = workdir or Path(".cache") / "agy-workdir"
        self.timeout = timeout
        self.settings_path = settings_path or default_settings_path()

    def _check_settings(self) -> None:
        if not self.settings_path.exists():
            return
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(data, dict) and data.get("modelProvider"):
            raise ApiKeyRouteConfigured(
                f"{self.settings_path} sets modelProvider={data['modelProvider']!r}; "
                "remove it to use the sign-in"
            )

    def args_for(self, request: dict[str, Any]) -> tuple[list[str], str]:
        msgs = request.get("messages") or []
        if len(msgs) != 1 or msgs[0].get("role") != "user" or not isinstance(msgs[0].get("content"), str):
            raise ValueError("the agy backend takes exactly one user message of plain text")
        if request.get("tools"):
            raise ValueError("the agy backend cannot host custom tools; use the text agent")
        args = [
            *self.bin_cmd,
            "--input-format", "stream-json",
            "--output-format", "stream-json",
            "--model", str(request["model"]),
            "--agent", self._agent_name(self._agent_prompt(request)),
            "--settings", json.dumps(SESSION_SETTINGS, separators=(",", ":")),
            "--disable-slash-commands",
        ]  # fmt: skip
        # No --json-schema: with the default components excluded agy cannot satisfy it and re-prompts
        # the model turn after turn (observed 2026-12-15); the schema is stated in the agent prompt.
        args += ["-p", ""]  # print mode; with stream-json input the prompt comes from stdin
        return args, str(msgs[0]["content"])

    @staticmethod
    def _agent_prompt(request: dict[str, Any]) -> str:
        """The reviewer instructions plus the output format: with agy's default components excluded,
        `--json-schema` alone is not enforced, so the schema is also stated in the prompt."""
        system = str(request.get("system", ""))
        schema = ((request.get("output_config") or {}).get("format") or {}).get("schema")
        if not schema:
            return system
        return (
            f"{system}\n\nOutput format: reply with one JSON object and nothing else (no markdown, no code "
            f"fence), matching this JSON schema:\n{json.dumps(schema, separators=(',', ':'))}"
        )

    @staticmethod
    def _agent_name(system: str) -> str:
        return "authzbench-" + hashlib.sha256(system.encode("utf-8")).hexdigest()[:10]

    def _write_agent(self, system: str) -> None:
        d = self.workdir / ".agents" / "agents"
        d.mkdir(parents=True, exist_ok=True)
        name = self._agent_name(system)
        body = (
            "---\n"
            f"name: {name}\n"
            "description: Reviews one pull request diff for broken authorization, from the prompt only.\n"
            "tools: []\n"
            "excludeDefaultComponents: true\n"
            "mainAgent: true\n"
            "subagent: false\n"
            "model: inherit\n"
            'commandExecutionPolicy: "off"\n'
            "---\n"
            f"{system}\n"
        )
        (d / f"{name}.md").write_text(body, encoding="utf-8", newline="\n")

    def create(self, request: dict[str, Any]) -> dict[str, Any]:
        self._check_settings()
        args, prompt = self.args_for(request)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self._write_agent(self._agent_prompt(request))
        line = json.dumps({"event": "user", "message": {"content": prompt}}) + "\n"
        env = {k: v for k, v in os.environ.items() if k not in _STRIP_ENV}
        self.workdir.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(
            args,
            input=line.encode("utf-8"),
            capture_output=True,
            cwd=self.workdir,
            env=env,
            timeout=self.timeout,
            check=False,
        )
        stdout = r.stdout.decode("utf-8", "replace")
        (self.workdir.parent / "agy-last-stdout.jsonl").write_text(stdout, encoding="utf-8", newline="\n")
        used = _tools_used(stdout)
        if used:
            raise ToolUseDetected(f"agy used tools despite the lockdown: {', '.join(used)}")
        data = _result_event(stdout)
        stderr = r.stderr.decode("utf-8", "replace")
        if data is None or data.get("status") != "SUCCESS":
            err = str((data or {}).get("error") or stderr)
            if _LIMIT_RE.search(err):
                raise UsageLimitReached(err[:300])
            raise CLIError(f"agy -p failed (exit {r.returncode}): {err[-500:]}")
        structured = data.get("structured_output")
        text = json.dumps(structured) if structured is not None else _last_json(str(data.get("response", "")))
        u = data.get("usage") or {}
        cache_read = int(u.get("cache_read_tokens", 0))
        return {
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": max(int(u.get("input_tokens", 0)) - cache_read, 0),
                "cache_read_input_tokens": cache_read,
                "output_tokens": int(u.get("output_tokens", 0)),
                "thinking_tokens": int(u.get("thinking_tokens", 0)),
            },
            "billing": "subscription",
            "cli": {k: data.get(k) for k in ("conversation_id", "duration_seconds", "num_turns")},
        }


def _result_event(stdout: str) -> dict[str, Any] | None:
    """The final result, flat (`{"type": "result", "status": ...}`) or nested like agy's real events
    (`{"event": "result", "result": {...}}`)."""
    for raw in reversed(stdout.strip().splitlines()):
        try:
            cand = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(cand, dict):
            continue
        kind = cand.get("event") or cand.get("type")
        inner = cand.get(str(kind)) if kind else None
        if kind == "result" and isinstance(inner, dict):
            return {**{k: v for k, v in cand.items() if k != "result"}, **inner}
        if kind == "result" or "status" in cand:
            return cand
    return None


def _tools_used(stdout: str) -> list[str]:
    names: list[str] = []
    for raw in stdout.splitlines():
        try:
            e = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict):
            continue
        u = e.get("step_update")
        if isinstance(u, dict) and u.get("step_type") == "tool":
            names.append(str((u.get("tool_info") or {}).get("name") or u.get("tool_name") or "?"))
    return sorted(set(names) - HARMLESS_TOOLS)


def _last_json(text: str) -> str:
    """The last complete JSON object in a reply (agy may repeat the answer once per turn)."""
    text = _strip_fence(text)
    dec = json.JSONDecoder()
    last: str | None = None
    i = text.find("{")
    while i != -1:
        try:
            obj, end = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            i = text.find("{", i + 1)
            continue
        if isinstance(obj, dict):
            last = json.dumps(obj)
        i = text.find("{", end)
    return last if last is not None else text
