
"""Harch inference gateway — Vercel Python serverless function.

Routes:
  GET  /health               -> service status + model catalogue
  GET  /v1/models            -> OpenAI-style model list
  POST /v1/chat/completions  -> authenticated, rate-limited completion,
                                forwarded to the upstream model server.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from lib import (
    API_KEYS,
    MODELS,
    SERVICE_NAME,
    UPSTREAM_TOKEN,
    UPSTREAM_URL,
    check_auth,
    check_rate,
    validate_body,
)

from gateway.trace import AuditLog, mark_response

ALLOWED_ORIGIN = os.environ.get("HARCH_ALLOWED_ORIGIN", "https://harchsecurity.tech")

AUDIT = AuditLog(os.environ.get("HARCH_AUDIT_PATH") or None)


class handler(BaseHTTPRequestHandler):  # noqa: N801 - Vercel expects lowercase
    """Vercel Python serverless entrypoint."""

    def log_message(self, fmt, *args):  # never log payloads or keys
        pass

    def _send(self, code: int, payload: dict):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers",
                         "Authorization, Content-Type")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": SERVICE_NAME,
                             "models": list(MODELS),
                             "upstream_configured": bool(UPSTREAM_URL),
                             "auth_configured": bool(API_KEYS)})
        elif self.path == "/v1/models":
            self._send(200, {"object": "list", "data": [
                {"id": m, "object": "model", "owned_by": "harch-security"}
                for m in MODELS]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self._send(404, {"error": "not found"})
            return
        if not API_KEYS:
            self._send(503, {"error": "gateway is not configured with API keys "
                                      "(fail-closed)"})
            return
        auth = self.headers.get("Authorization")
        if not check_auth(auth):
            self._send(401, {"error": "invalid or missing bearer key"})
            return
        api_key = auth[7:].strip()
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send(400, {"error": "invalid JSON body"})
            return
        ok, error, norm = validate_body(data)
        if not ok:
            self._send(400, {"error": error})
            return
        if not check_rate(api_key):
            self._send(429, {"error": "rate limit exceeded"})
            return
        if not UPSTREAM_URL:
            self._send(503, {"error": "upstream model server not configured "
                                      "yet — gateway is live, completions "
                                      "pending upstream"})
            return
        req = urllib.request.Request(
            UPSTREAM_URL + "/v1/chat/completions",
            data=json.dumps(norm).encode(),
            headers={"Authorization": f"Bearer {UPSTREAM_TOKEN}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=55) as r:
                payload = json.loads(r.read())
                # proprietary-model tracing: every served response carries
                # an invisible per-customer watermark (leak attribution)
                content = ((payload.get("choices") or [{}])[0]
                           .get("message", {}).get("content"))
                if isinstance(content, str):
                    payload["choices"][0]["message"]["content"] = (
                        mark_response(content, api_key))
                AUDIT.record(api_key, norm["model"], "ok")
                self._send(200, payload)
        except urllib.error.HTTPError as e:
            AUDIT.record(api_key, norm["model"], "upstream_error")
            self._send(502, {"error": f"upstream error ({e.code})"})
        except (urllib.error.URLError, TimeoutError):
            AUDIT.record(api_key, norm["model"], "upstream_error")
            self._send(504, {"error": "upstream timeout"})
