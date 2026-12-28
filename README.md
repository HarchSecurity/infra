
# Harch Security infrastructure

> The **inference gateway** serving the Harch model family — Vercel
> serverless for the edge deployment, Docker for self-hosting, one behavior.

## Architecture

```text
clients (pr-guard action, pentest/whitebox/vuln agents, harchbench)
        |
        v
   Harch Inference Gateway  (this repo)
   - Bearer-key auth (constant-time compare)
   - per-key token-bucket rate limiting
   - request validation (model allowlist, max_tokens clamp)
   - upstream forwarding (model server)
        |
        v
   model runtime (HARCH-ZERO + specialist adapters)
```

## API

| Route | Method | Description |
| --- | --- | --- |
| `/health` | GET | service status + model catalogue (no auth) |
| `/v1/models` | GET | OpenAI-style model list (no auth) |
| `/v1/chat/completions` | POST | authenticated chat completion |

```bash
curl https://<deployment>/v1/chat/completions \
  -H "Authorization: Bearer $HARCH_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model": "harch-zero-v0.1",
       "messages": [{"role": "user", "content": "ping"}]}'
```

## Environment

| Variable | Required | Description |
| --- | --- | --- |
| `HARCH_API_KEYS` | yes (prod) | comma-separated bearer keys |
| `HARCH_UPSTREAM_URL` | yes (prod) | model server base URL |
| `HARCH_UPSTREAM_TOKEN` | yes (prod) | upstream bearer token |
| `HARCH_RATE_LIMIT` / `HARCH_RATE_BURST` | no | per-key rate / burst (default 5/20) |
| `HARCH_MAX_TOKENS` | no | clamp for max_tokens (default 4096) |
| `HARCH_ALLOWED_ORIGIN` | no | CORS origin (default harchsecurity.tech) |

Without `HARCH_API_KEYS` the gateway answers 503 on completions (fail-closed)
while `/health` and `/v1/models` stay live.

## Deploy on Vercel

```bash
npm i -g vercel
vercel link                     # import this repository
vercel env add HARCH_API_KEYS production
vercel env add HARCH_UPSTREAM_URL production
vercel env add HARCH_UPSTREAM_TOKEN production
vercel --prod
```

`api/inference.py` is a Vercel Python serverless function
(`vercel.json` sets maxDuration 60s). Full walkthrough in
[docs/deploy-vercel.md](docs/deploy-vercel.md).

## Self-host (Docker)

```bash
docker compose -f docker/compose.yaml up --build
# -> http://localhost:8080  (same routes, same env vars)
```

## Security notes

- The gateway never logs request payloads or keys (logging is disabled on the handler).
- Auth is constant-time; rate limits are per-key (keys are hashed in memory).
- The gateway is fail-closed: no keys configured -> no completions.
# branch-protection verification marker 00:44:04
