"""Stand-in for `agy -p --input-format stream-json --output-format stream-json`. Never calls a model.

Output follows the documented Antigravity CLI shapes: an `init` event, then a final `result` event whose
fields match `--output-format json`. Behaviour is chosen by FAKE_AGY_MODE; calls are logged to FAKE_AGY_LOG.
"""

import json
import os
import sys

args = sys.argv[1:]
line = sys.stdin.readline()
msg = json.loads(line)
prompt = msg["message"]["content"]
assert args[-2:] == ["-p", ""], "agy's -p takes a value: it must come last, with an empty prompt"
agent = args[args.index("--agent") + 1]
with open(os.path.join(".agents", "agents", agent + ".md"), encoding="utf-8") as f:
    agent_md = f.read()
settings = json.loads(args[args.index("--settings") + 1])
log = os.environ.get("FAKE_AGY_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        seen = [k for k in ("GEMINI_API_KEY", "AGY_ADC_AUTH", "GOOGLE_GEMINI_BASE_URL") if k in os.environ]
        fh.write(
            json.dumps(
                {
                    "args": args,
                    "prompt": prompt,
                    "event": msg["event"],
                    "env_seen": seen,
                    "agent_md": agent_md,
                    "settings": settings,
                }
            )
            + "\n"
        )

model = args[args.index("--model") + 1] if "--model" in args else None
print(json.dumps({"event": "init", "conversation_id": "c1", "init": {"model": model, "cwd": os.getcwd()}}))
usage = {
    "input_tokens": 10415,
    "output_tokens": 657,
    "thinking_tokens": 616,
    "cache_read_tokens": 8113,
    "total_tokens": 11072,
}
mode = os.environ.get("FAKE_AGY_MODE", "flag")
if mode == "quota":
    print(
        json.dumps(
            {
                "type": "result",
                "status": "ERROR",
                "error": "You have exhausted your quota for this model. It refreshes in 3h 12m.",
                "usage": usage,
            }
        )
    )
    sys.exit(1)
if mode == "manage_task":
    print(
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "step_type": "tool",
                    "state": "DONE",
                    "tool_info": {"name": "manage_task", "parameters": {"Action": "list"}},
                },
            }
        )
    )
if mode == "tooluse":
    print(
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "step_type": "tool",
                    "state": "DONE",
                    "tool_info": {"name": "view_file", "parameters": {"Path": "C:/secret.txt"}},
                },
            }
        )
    )
if mode == "noauth":
    print("authentication required: run agy login", file=sys.stderr)
    sys.exit(1)
out = {
    "flag": True,
    "cwe": "CWE-639",
    "confidence": 0.7,
    "evidence": [],
    "explanation": "owner check removed",
    "suggested_test": "def test_x(): ...",
}
res = {
    "type": "result",
    "conversation_id": "c1",
    "status": "SUCCESS",
    "response": "```json\n" + json.dumps(out) + "\n```",
    "duration_seconds": 7.16,
    "num_turns": 1,
    "usage": usage,
}
if mode == "repeated":
    first = dict(out, confidence=0.2, flag=False)
    res["response"] = json.dumps(first) + "\n" + json.dumps(out)
elif mode != "text_only":
    res["structured_output"] = out
if os.environ.get("FAKE_AGY_NESTED"):
    res = {
        "event": "result",
        "conversation_id": "c1",
        "result": {k: v for k, v in res.items() if k != "type"},
    }
print(json.dumps(res))
