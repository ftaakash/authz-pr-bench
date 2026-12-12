"""Stand-in for `claude -p --output-format json`. Never calls a model.

Behaviour is chosen by the FAKE_CLAUDE_MODE env var; every call is logged to FAKE_CLAUDE_LOG.
"""

import json
import os
import sys

args = sys.argv[1:]
prompt = sys.stdin.read()
log = os.environ.get("FAKE_CLAUDE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({"args": args, "prompt": prompt, "api_key_seen": "ANTHROPIC_API_KEY" in os.environ})
            + "\n"
        )

mode = os.environ.get("FAKE_CLAUDE_MODE", "flag")
usage = {
    "input_tokens": 1200,
    "output_tokens": 300,
    "cache_read_input_tokens": 0,
    "cache_creation_input_tokens": 0,
}
if mode == "limit":
    print(
        json.dumps(
            {
                "type": "result",
                "subtype": "error",
                "is_error": True,
                "result": "Claude usage limit reached. Your limit will reset at 3pm.",
                "usage": usage,
            }
        )
    )
    sys.exit(1)
if mode == "agent":
    if "Result of read_file" in prompt:
        out = {
            "action": "final",
            "verdict": {
                "flag": True,
                "cwe": "CWE-639",
                "confidence": 0.8,
                "evidence": [],
                "explanation": "owner check removed",
                "suggested_test": "def test_x(): ...",
            },
        }
    else:
        out = {"action": "read_file", "path": "billing/models.py"}
elif mode == "flag":
    out = {
        "flag": True,
        "cwe": "CWE-639",
        "confidence": 0.9,
        "evidence": [{"file": "billing/views.py", "line": 11, "code": "invoice = ..."}],
        "explanation": "owner check removed",
        "suggested_test": "def test_x(): ...",
    }
else:
    out = {
        "flag": False,
        "cwe": "none",
        "confidence": 0.1,
        "evidence": [],
        "explanation": "",
        "suggested_test": "",
    }
print(
    json.dumps(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": json.dumps(out),
            "structured_output": out,
            "usage": usage,
            "total_cost_usd": 0.01,
            "duration_ms": 1500,
            "num_turns": 1,
        }
    )
)
