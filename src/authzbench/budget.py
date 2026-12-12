"""Hard budget for subscription runs: tokens per batch, pairs per batch, tokens per 5-hour window.

A ledger file records the tokens of every uncached review with a timestamp, so the window cap holds
across separate invocations. Stops happen between advisory pairs, never inside one.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

WINDOW_S = 5 * 3600


class BudgetStop(RuntimeError):
    pass


@dataclass
class Budget:
    ledger: Path
    max_tokens: int | None = None  # this invocation
    max_pairs: int | None = None  # this invocation
    window_tokens: int | None = None  # rolling 5-hour window, all invocations
    batch_tokens: int = 0
    batch_pairs: int = 0
    _entries: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.ledger.exists():
            self._entries = list(json.loads(self.ledger.read_text(encoding="utf-8")).get("entries", []))

    def window_spent(self, now: float | None = None) -> int:
        t = time.time() if now is None else now
        return sum(int(e["tokens"]) for e in self._entries if t - float(e["time"]) < WINDOW_S)

    def check_before_pair(self) -> None:
        if self.max_pairs is not None and self.batch_pairs >= self.max_pairs:
            raise BudgetStop(f"batch limit of {self.max_pairs} pairs reached; run again to continue")
        if self.max_tokens is not None and self.batch_tokens >= self.max_tokens:
            raise BudgetStop(f"batch limit of {self.max_tokens} tokens reached ({self.batch_tokens} used)")
        if self.window_tokens is not None and self.window_spent() >= self.window_tokens:
            raise BudgetStop(
                f"5-hour window limit of {self.window_tokens} tokens reached ({self.window_spent()} used); "
                "resume when the oldest entries are 5 hours old"
            )

    def record(self, case_id: str, tokens: int) -> None:
        self.batch_tokens += tokens
        if tokens:
            self._entries.append({"time": time.time(), "case_id": case_id, "tokens": tokens})
            self.ledger.parent.mkdir(parents=True, exist_ok=True)
            self.ledger.write_text(
                json.dumps({"entries": self._entries}, indent=1), encoding="utf-8", newline="\n"
            )

    def pair_done(self) -> None:
        self.batch_pairs += 1
