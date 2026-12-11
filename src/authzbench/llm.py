"""LLM access with an on-disk response cache keyed by (model, sha256 of the request body)."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Protocol

# USD per million tokens, from https://platform.claude.com/docs/en/about-claude/models/overview (2026-12-11).
# Haiku 5.5 is "from" $0.10/$0.50 (prompts up to 100K tokens); cache reads 10% of input (5% on Sonnet 5.5),
# 5-minute cache writes 1.25x input.
PRICES: dict[str, dict[str, float]] = {
    "claude-haiku-5-5": {"in": 0.10, "out": 0.50, "cache_read": 0.010, "cache_write": 0.125},
    "claude-sonnet-5-5": {"in": 2.00, "out": 10.00, "cache_read": 0.10, "cache_write": 2.50},
    "claude-opus-5-5": {"in": 4.00, "out": 20.00, "cache_read": 0.20, "cache_write": 5.00},
}


class CacheMiss(RuntimeError):
    pass


class LLMClient(Protocol):
    def create(self, request: dict[str, Any]) -> dict[str, Any]: ...


class AnthropicClient:
    """Thin wrapper over the official SDK; returns the response as a plain dict."""

    def __init__(self) -> None:
        import anthropic

        self._client = anthropic.Anthropic(max_retries=4)

    def create(self, request: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.messages.create(**request)
        out: dict[str, Any] = resp.model_dump(mode="json", exclude_none=True)
        return out


def cost_usd(model: str, usage: dict[str, Any]) -> float:
    p = PRICES.get(model)
    if p is None:
        return 0.0
    return (
        float(
            usage.get("input_tokens", 0) * p["in"]
            + usage.get("output_tokens", 0) * p["out"]
            + usage.get("cache_read_input_tokens", 0) * p["cache_read"]
            + usage.get("cache_creation_input_tokens", 0) * p["cache_write"]
        )
        / 1_000_000
    )


def request_key(request: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(request, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class CachedLLM:
    def __init__(self, client: LLMClient | None, cache_dir: Path, cache_only: bool = False) -> None:
        self.client = client
        self.cache_dir = cache_dir
        self.cache_only = cache_only
        self.calls = 0

    def create(self, request: dict[str, Any]) -> tuple[dict[str, Any], float, bool]:
        """Return (response, latency in seconds as originally measured, served_from_cache)."""
        path = self.cache_dir / str(request["model"]) / f"{request_key(request)}.json"
        if path.exists():
            rec = json.loads(path.read_text(encoding="utf-8"))
            return rec["response"], float(rec["latency_s"]), True
        if self.cache_only or self.client is None:
            raise CacheMiss(f"no cached response for {path.name}")
        t0 = time.perf_counter()
        resp = self.client.create(request)
        latency = time.perf_counter() - t0
        self.calls += 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"response": resp, "latency_s": latency}), encoding="utf-8")
        return resp, latency, False
