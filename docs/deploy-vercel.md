
# Deploying the gateway on Vercel

1. **Import the repo** — Vercel dashboard -> Add New Project -> import
   `HarchSecurity/infra` (or `vercel link` from a checkout). Vercel detects
   `api/inference.py` + `vercel.json` automatically (Python runtime,
   maxDuration 60s).

2. **Environment variables** (Production):

   | Key | Value |
   | --- | --- |
   | `HARCH_API_KEYS` | comma-separated bearer keys for clients |
   | `HARCH_UPSTREAM_URL` | base URL of the model server |
   | `HARCH_UPSTREAM_TOKEN` | bearer token for the model server |

3. **Deploy** — `vercel --prod`. Verify:

   ```bash
   curl https://<deployment>.vercel.app/health
   ```

4. **Custom domain** — point `api.harchsecurity.tech` at the project
   (Vercel dashboard -> Domains).

The gateway is fail-closed: with no `HARCH_API_KEYS`, completions return 503
while `/health` and `/v1/models` stay public.
