# RUNBOOK — universal-url-proxy

Operational guide for deploying, redeploying, observing and troubleshooting the
Worker.

- **Worker name:** `universal-url-proxy`
- **Cloudflare account:** `2d318a59e0403b6e651837bef6566c72` (Aryn.hmd@gmail.com)
- **Live URL:** _filled in after first deploy — see "Verify" below._

---

## Prerequisites

- Node 18+ and `npm`.
- Cloudflare auth, via **one** of:
  - `wrangler login` (interactive OAuth), or
  - `CLOUDFLARE_API_TOKEN` env var (token with **Workers Scripts: Edit**), and
    optionally `CLOUDFLARE_ACCOUNT_ID`.

> Note: this project was first deployed via the Cloudflare API (the
> `cloudflare-api` MCP `execute` tool) because the local `wrangler` CLI was not
> authenticated. Both paths produce the same Worker; use whichever is available.

---

## Deploy / redeploy

### Path A — Wrangler (preferred for ongoing work)

```bash
cd cloudflare-worker-universal-url-proxy
npm install
npm test                 # gate: do not deploy on failing tests
npx wrangler deploy      # or: CLOUDFLARE_API_TOKEN=... npx wrangler deploy
```

`wrangler deploy` reads `wrangler.toml` (`name = universal-url-proxy`,
`main = src/index.js`). On success it prints the deployed URL, typically
`https://universal-url-proxy.<your-subdomain>.workers.dev`.

To enable the public `*.workers.dev` route the first time, ensure
"workers.dev subdomain" is enabled for the account (dashboard → Workers &
Pages → your subdomain).

### Path B — Cloudflare API (no local wrangler auth)

Upload the module script with a multipart `PUT`:

```
PUT /accounts/{account_id}/workers/scripts/universal-url-proxy
Content-Type: multipart/form-data; boundary=...
  part "metadata" (application/json):
    { "main_module": "index.js",
      "compatibility_date": "2025-06-01",
      "observability": { "enabled": true } }
  part "index.js" (application/javascript+module):
    <bundled module source>
```

Because the Worker is split across `src/index.js` + `src/proxy.js`, bundle them
into a single module before upload (the API multipart upload here uses a single
inlined module). `wrangler deploy` does this bundling automatically; for the API
path the import is inlined.

Enable the workers.dev route:

```
POST /accounts/{account_id}/workers/scripts/universal-url-proxy/subdomain
  { "enabled": true }
```

---

## Verify (live, safe targets only)

```bash
BASE="https://universal-url-proxy.<subdomain>.workers.dev"

# Usage page
curl -s "$BASE/" | head

# Canonical ?url= form
curl -s "$BASE/?url=https%3A%2F%2Fexample.com%2F" | head

# httpbin echoes back what it received (good for header/method checks)
curl -s "$BASE/?url=https%3A%2F%2Fhttpbin.org%2Fget%3Ffoo%3Dbar"

# Path form
curl -s "$BASE/https://httpbin.org/get?foo=bar"

# SSRF guard should refuse this (expect HTTP 403)
curl -s -o /dev/null -w '%{http_code}\n' \
  "$BASE/?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
```

Do **not** send secrets to test targets.

---

## Logs / observability

```bash
npx wrangler tail universal-url-proxy           # live stream
npx wrangler tail universal-url-proxy --format pretty
```

Or in the dashboard: Workers & Pages → `universal-url-proxy` → Logs.
`[observability] enabled = true` in `wrangler.toml` retains structured logs.

The `X-Proxy-Target` response header on every proxied response shows the exact
upstream URL the proxy used — useful when debugging path/encoding issues.

---

## Configuration changes

Set vars without a full redeploy via the dashboard (Settings → Variables), or in
`wrangler.toml` `[vars]` then `wrangler deploy`:

- `ALLOWED_HOSTS="example.com,api.github.com"` — lock the proxy to specific
  hosts (strongly recommended if the URL is shared).
- `BLOCKED_HOSTS="..."` — extra denied hosts.
- `REDIRECT_MODE="manual"` — surface upstream redirects instead of following.

---

## Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| `400 Invalid target URL` | Target not percent-encoded (use `?url=`), or not a valid absolute URL. |
| `400 Unsupported scheme` | Only `http`/`https` are allowed. |
| `403 Refusing to proxy private/internal host` | SSRF guard hit (target is loopback/private/link-local). Expected for internal IPs. |
| `403 not in the configured allowlist` | `ALLOWED_HOSTS` is set and the target isn't covered. |
| `502 Upstream fetch failed` | Target unreachable / DNS error / TLS failure. Check `X-Proxy-Target` and the message. |
| Garbled / truncated body | Should not happen — `content-encoding`/`content-length` are stripped. If it does, check for an upstream that requires those headers. |
| CORS error in browser | Confirm the request reaches the Worker; preflight `OPTIONS` returns `204`. Non-2xx upstream still includes CORS headers. |
| `wrangler whoami` hangs | CLI not authenticated and no TTY. Use `CLOUDFLARE_API_TOKEN=...` env, or deploy via the API path. |

---

## Rollback

```bash
# List deployments and roll back to a previous version
npx wrangler deployments list
npx wrangler rollback [<deployment-id>]
```

Or delete the Worker entirely:

```bash
npx wrangler delete universal-url-proxy
```
