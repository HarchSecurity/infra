
"""Canonical token-bucket implementation (imported by the Docker app)."""
from __future__ import annotations

import time


class TokenBucket:
    def __init__(self, rate: float, capacity: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.updated = time.monotonic()

    def take(self, now: float = None) -> bool:
        now = time.monotonic() if now is None else now
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.updated = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class RateLimiter:
    """Per-key limiter over hashed identifiers."""

    def __init__(self, rate: float, capacity: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self._buckets: dict = {}

    def allow(self, key: str, now: float = None) -> bool:
        bucket = self._buckets.setdefault(
            key, TokenBucket(self.rate, self.capacity))
        return bucket.take(now)
