"""A token bucket per key, for the ingest API.

bpcd is one process, so the buckets live in memory. Each authenticated
credential gets `burst` tokens that refill at `rate_per_s`; a request that
finds its bucket empty is told how long to wait. Clients already treat 429 as
"try later" and keep the record in their spool, so nothing is lost.

The key table is bounded. When it fills, buckets that have refilled completely
go first (forgetting them changes nothing), then the fullest ones, so a
credential that has drained its bucket cannot get a fresh one by crowding the
table.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable


class TokenBucket:
    def __init__(self, *, rate_per_s: float, burst: int, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = 10_000) -> None:
        if rate_per_s <= 0 or burst < 1 or max_keys < 1:
            raise ValueError("rate_per_s must be positive and burst and max_keys at least 1")
        self.rate, self.burst, self.max_keys = float(rate_per_s), burst, max_keys
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, last refill time)
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def _level(self, key: str, now: float) -> float:
        tokens, last = self._buckets.get(key, (float(self.burst), now))
        return min(float(self.burst), tokens + (now - last) * self.rate)

    def take(self, key: str) -> float | None:
        """Spend one token for `key`. None if allowed, otherwise the seconds until a token is free."""
        with self._lock:
            now = self._clock()
            tokens = self._level(key, now)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return (1 - tokens) / self.rate
            self._buckets[key] = (tokens - 1, now)
            if len(self._buckets) > self.max_keys:
                self._evict(now, keep=key)
            return None

    def _evict(self, now: float, *, keep: str) -> None:
        levels = {k: self._level(k, now) for k in self._buckets if k != keep}
        for k, level in levels.items():
            if level >= self.burst:
                del self._buckets[k]
        excess = len(self._buckets) - self.max_keys
        if excess > 0:
            for k in sorted((k for k in levels if k in self._buckets), key=lambda k: -levels[k])[:excess]:
                del self._buckets[k]


def retry_after_header(seconds: float) -> str:
    """Retry-After takes whole seconds; round up so a client that obeys it finds a token."""
    return str(max(1, math.ceil(seconds)))
