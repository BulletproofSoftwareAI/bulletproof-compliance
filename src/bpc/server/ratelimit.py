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
from collections import deque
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


class LineCap:
    """At most `limit` log lines in `window` seconds, for lines an unauthenticated client can cause at will.

    `allow()` answers (log this one?, lines dropped in the window before): the first line of a window
    carries how many were dropped in the last one.
    """

    def __init__(self, limit: int = 20, window: float = 60, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.window = limit, window
        self._clock = clock
        self._start: float | None = None
        self._seen = 0
        self._lock = threading.Lock()

    def allow(self) -> tuple[bool, int]:
        now = self._clock()
        with self._lock:
            dropped = 0
            if self._start is None or now - self._start >= self.window:
                dropped = max(0, self._seen - self.limit)
                self._start, self._seen = now, 0
            self._seen += 1
            return self._seen <= self.limit, dropped


class Throttle:
    """At most `limit` failures per key in `window` seconds (single process, so in memory).

    Unauthenticated clients choose the email keys, so the table is bounded: looking a key up never adds
    it, a key whose failures have all expired is dropped, and past `max_keys` the keys whose last failure
    is oldest go first (the newest lockouts stay).
    """

    def __init__(self, limit: int = 5, window: float = 900, *, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = 10_000) -> None:
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._hits)

    def _count(self, key: str, now: float) -> int:
        q = self._hits.get(key)
        if q is None:
            return 0
        while q and q[0] <= now - self.window:
            q.popleft()
        if not q:
            del self._hits[key]
        return len(q)

    def blocked(self, *keys: str) -> bool:
        now = self._clock()
        with self._lock:
            return any(self._count(k, now) >= self.limit for k in keys)

    def hit(self, *keys: str) -> None:
        now = self._clock()
        with self._lock:
            for k in keys:
                self._count(k, now)
                self._hits.setdefault(k, deque()).append(now)
            if len(self._hits) > self.max_keys:
                self._evict(now)

    def _evict(self, now: float) -> None:
        for k in list(self._hits):
            self._count(k, now)
        excess = len(self._hits) - self.max_keys
        if excess > 0:
            for k in sorted(self._hits, key=lambda k: self._hits[k][-1])[:excess]:
                del self._hits[k]
