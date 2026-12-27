
"""Self-host gateway (FastAPI) — same behavior as the Vercel function."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from gateway.ratelimit import RateLimiter
from gateway.trace import AuditLog, mark_response

API_KEYS = tuple(k.strip() for k in
                 os.environ.get("HARCH_API_KEYS", "").split(",") if k.strip())
UPSTREAM_URL = os.environ.get("HARCH_UPSTREAM_URL", "").rstrip("/")
UPSTREAM_TOKEN = os.environ.get("HARCH_UPSTREAM_TOKEN", "")
MODELS = ("harch-zero-v0.1", "harch-pentest-v0.1", "harch-whitebox-v0.1",
          "harch-prguard-v0.1", "harch-vuln-v0.1")

app = FastAPI(title="harch-inference-gateway", version="0.1.0")
limiter = RateLimiter(rate=float(os.environ.get("HARCH_RATE_LIMIT", "5")),
                      capacity=float(os.environ.get("HARCH_RATE_BURST", "20")))
audit = AuditLog(os.environ.get("HARCH_AUDIT_PATH") or None)


@app.get("/health")
def health():
    return {"status": "ok", "service": "harch-inference-gateway",
            "models": list(MODELS),
            "upstream_configured": bool(UPSTREAM_URL),
            "auth_configured": bool(API_KEYS)}


@app.get("/v1/models")
def models():
    return {"object": "list", "data": [
        {"id": m, "object": "model", "owned_by": "harch-security"}
        for m in MODELS]}


@app.post("/v1/chat/completions")
async def completions(request: Request):
    if not API_KEYS:
        return JSONResponse(status_code=503,
                            content={"error": "gateway not configured (fail-closed)"})
    auth = request.headers.get("Authorization", "")
    key = auth[7:].strip() if auth.startswith("Bearer ") else ""
    if key not in API_KEYS:
        return JSONResponse(status_code=401, content={"error": "invalid key"})
    if not limiter.allow(key):
        return JSONResponse(status_code=429, content={"error": "rate limit exceeded"})
    data = await request.json()
    model = data.get("model", "harch-zero-v0.1")
    if model not in MODELS:
        return JSONResponse(status_code=400, content={"error": "unknown model"})
    if not UPSTREAM_URL:
        return JSONResponse(status_code=503,
                            content={"error": "upstream not configured yet"})
    req = urllib.request.Request(
        UPSTREAM_URL + "/v1/chat/completions",
        data=json.dumps(data).encode(),
        headers={"Authorization": f"Bearer {UPSTREAM_TOKEN}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=55) as r:
            payload = json.loads(r.read())
            # proprietary-model tracing: watermark every served response
            content = ((payload.get("choices") or [{}])[0]
                       .get("message", {}).get("content"))
            if isinstance(content, str):
                payload["choices"][0]["message"]["content"] = (
                    mark_response(content, key))
            audit.record(key, model, "ok")
            return Response(content=json.dumps(payload),
                            media_type="application/json")
    except urllib.error.HTTPError as e:
        audit.record(key, model, "upstream_error")
        return JSONResponse(status_code=502,
                            content={"error": f"upstream error ({e.code})"})
    except (urllib.error.URLError, TimeoutError):
        audit.record(key, model, "upstream_error")
        return JSONResponse(status_code=504, content={"error": "upstream timeout"})
