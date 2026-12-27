
# Gateway architecture

```text
            +--------------------------------------------+
clients --> |  auth (constant-time)                      |
            |  rate limit (token bucket per key)         |
            |  validation (model allowlist, clamp)       |
            |  forward (timeout 55s)                     |
            +----------------------+---------------------+
                                   |
                          upstream model server
                    (HARCH-ZERO + specialist adapters)
```

Design rules:
1. **Fail-closed** — misconfiguration must never open the API.
2. **No payload logging** — findings and prompts are client data.
3. **Same behavior everywhere** — Vercel function and Docker app implement
   identical logic; tests cover the shared modules.
