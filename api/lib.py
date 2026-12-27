
"""Shared gateway helpers: auth, validation, rate limiting."""
from __future__ import annotations

import hashlib
import hmac
import os
import time

API_KEYS = tuple(k.strip() for k in
                 os.environ.get("HARCH_API_KEYS", "").split(",") if k.strip())
UPSTREAM_URL = os.environ.get("HARCH_UPSTREAM_URL", "").rstrip("/")
UPSTREAM_TOKEN = os.environ.get("HARCH_UPSTREAM_TOKEN", "")
MAX_TOKENS_LIMIT = int(os.environ.get("HARCH_MAX_TOKENS", "4096"))
RATE_LIMIT = float(os.environ.get("HARCH_RATE_LIMIT", "5"))
RATE_BURST = float(os.environ.get("HARCH_RATE_BURST", "20"))
SERVICE_NAME = "harch-inference-gateway"
MODELS = ("harch-zero-v0.1", "harch-pentest-v0.1", "harch-whitebox-v0.1",
          "harch-prguard-v0.1", "harch-vuln-v0.1")


def key_id(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()[:16]


def check_auth(header) -> bool:
    if not header or not header.startswith("Bearer "):
        return False
    candidate = header[7:].strip()
    return any(hmac.compare_digest(candidate, k) for k in API_KEYS)


class TokenBucket:
    def __init__(self, rate: float, capacity: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.updated = time.monotonic()

    def take(self, now: float) -> bool:
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.updated = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


_buckets: dict = {}


def check_rate(api_key: str, now: float = None) -> bool:
    """Per-key token bucket; keyed by a hash of the API key."""
    if not API_KEYS:
        return True
    bucket = _buckets.setdefault(key_id(api_key),
                                 TokenBucket(RATE_LIMIT, RATE_BURST))
    return bucket.take(time.monotonic() if now is None else now)


def validate_body(data):
    """Return (ok, error, normalized_request)."""
    if not isinstance(data, dict):
        return False, "body must be a JSON object", None
    messages = data.get("messages")
    if not isinstance(messages, list) or not messages:
        return False, "messages must be a non-empty array", None
    for m in messages:
        if (not isinstance(m, dict)
                or m.get("role") not in ("system", "user", "assistant")
                or not isinstance(m.get("content"), str)):
            return False, "each message needs role and string content", None
    model = data.get("model") or "harch-zero-v0.1"
    if model not in MODELS:
        return False, f"unknown model '{model}' (available: {', '.join(MODELS)})", None
    try:
        max_tokens = int(data.get("max_tokens", 1024))
    except (TypeError, ValueError):
        return False, "max_tokens must be an integer", None
    max_tokens = max(1, min(max_tokens, MAX_TOKENS_LIMIT))
    try:
        temperature = float(data.get("temperature", 0.2))
    except (TypeError, ValueError):
        temperature = 0.2
    return True, "", {"model": model, "messages": messages,
                      "max_tokens": max_tokens, "temperature": temperature}
