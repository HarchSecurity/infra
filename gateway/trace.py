
"""Leak tracing for the Harch inference gateway.

HARCH-ZERO is proprietary: the gateway is the only serving point, and every
response it returns is attributable. This module provides:

  - per-customer identity derived from the API key (no customer PII in
    gateway state — only hashes);
  - response watermarking keyed to the requesting customer, using the same
    tag-character scheme as harch_zero/protection/watermark.py;
  - payload-free audit events (who called which model, when, and whether
    any protection-layer finding fired) — never request or response text.

If a customer redistributes outputs, any leaked transcript can be matched
back to the exact key that produced it via `verify()`.
"""
from __future__ import annotations

import collections
import hashlib
import hmac
import json
import os
import time

_TAG_BASE = 0xE0000
_TOKEN_LEN = 8
_MIN_WORDS = 12

# customer registry: "cust-<hash8>" -> api_key hash (for revocation lookup)
WM_SECRET = os.environ.get("HARCH_WM_SECRET", "")
WM_ENABLED = bool(WM_SECRET)


def key_id(api_key: str) -> str:
    """Stable pseudonymous id for an API key (no raw key material)."""
    return "cust-" + hashlib.sha256(api_key.encode()).hexdigest()[:8]


def _token_for(customer: str, secret: str) -> str:
    digest = hmac.new(secret.encode(), customer.encode(),
                      hashlib.sha256).hexdigest()
    return digest[:_TOKEN_LEN]


def _encode_tag(text: str) -> str:
    return "".join(chr(_TAG_BASE + ord(c)) for c in text if ord(c) < 0x80)


def _decode_tag(text: str) -> str:
    return "".join(chr(ord(c) - _TAG_BASE)
                   for c in text if _TAG_BASE <= ord(c) < _TAG_BASE + 0x80)


def mark_response(text: str, api_key: str, secret: str = "") -> str:
    """Watermark a completion for the API key's customer (gateway mode).

    No-op when text is too short or watermarking is not configured.
    """
    secret = secret or WM_SECRET
    if not secret:
        return text
    customer = key_id(api_key)
    words = text.split(" ")
    if len(words) < _MIN_WORDS:
        return text
    tag = _encode_tag(_token_for(customer, secret))
    a = max(1, len(words) // 3)
    b = max(a + 1, (2 * len(words)) // 3)
    return (" ".join(words[:a]) + tag + " " + " ".join(words[a:b])
            + tag + " " + " ".join(words[b:]))


def verify(text: str, secret: str = "",
           keys: tuple[str, ...] = ()) -> str | None:
    """Return the customer id a leaked transcript is watermarked for.

    `keys` are the currently-issued API keys; only tokens derived from
    them are accepted (a forged random token cannot be attributed).
    """
    secret = secret or WM_SECRET
    if not secret:
        return None
    runs, current = [], []
    for ch in text:
        if _TAG_BASE <= ord(ch) < _TAG_BASE + 0x80:
            current.append(ch)
        elif current:
            runs.append("".join(current))
            current = []
    if current:
        runs.append("".join(current))

    valid = {_token_for(key_id(k), secret) for k in keys}
    tokens = [t for t in (_decode_tag(r) for r in runs)
              if len(t) == _TOKEN_LEN and t in valid]
    if not tokens:
        return None
    best = collections.Counter(tokens).most_common(1)[0][0]
    for k in keys:
        if _token_for(key_id(k), secret) == best:
            return key_id(k)
    return None


class AuditLog:
    """Append-only, payload-free audit trail of gateway calls."""

    def __init__(self, path: str | None = None) -> None:
        self.path = path
        self.events: list[dict] = []

    def record(self, api_key: str, model: str, status: str,
               findings: tuple[str, ...] = ()) -> None:
        event = {
            "ts": int(time.time()),
            "customer": key_id(api_key),
            "model": model,
            "status": status,                    # ok | blocked | upstream_error
            "findings": list(findings),          # protection-layer finding types
            "watermarked": WM_ENABLED,
        }
        self.events.append(event)
        if self.path:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
