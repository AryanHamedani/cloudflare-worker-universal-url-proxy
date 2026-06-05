# cloudflare-worker-universal-url-proxy

A **universal, per-request HTTP proxy** running on Cloudflare Workers. Unlike a
single-target proxy, the destination is supplied *in each request* — so one
deployed Worker can forward to any (public) URL.

```
https://<worker-url>/?url=https%3A%2F%2Fexample.com%2Fpath%3Fx%3D1
```

It forwards the method, query string, headers and body to the target, applies
SSRF guardrails, adds CORS for browser use, and returns the upstream status,
headers and body.

---

## Usage

There are three supported ways to specify the target URL.

### 1. `?url=` query parameter — **canonical / recommended**

Unambiguous and easy to generate from any language. Percent-encode the target.

```bash
curl "https://<worker-url>/?url=https%3A%2F%2Fhttpbin.org%2Fget%3Ffoo%3Dbar"
```

### 2. `/proxy/<base64url>` — safe encoded form

Use when the target contains characters that are awkward in a path or query.
Encode the full target URL as **base64url** (URL-safe alphabet, padding
optional).

```bash
TARGET="https://httpbin.org/get?foo=bar"
ENC=$(printf '%s' "$TARGET" | basenc --base64url | tr -d '=')
curl "https://<worker-url>/proxy/$ENC"
```

### 3. `/<target>` — convenience path form

Everything after the first slash, plus this request's own query string, is
treated as the target. Most ergonomic for quick manual use; least robust if the
target URL itself has a complex query.

```bash
curl "https://<worker-url>/https://httpbin.org/get?foo=bar"
```

> Precedence: if `?url=` is present it always wins; otherwise `/proxy/...`;
> otherwise the path form.

A `GET /` with no target returns a JSON usage/help page.

---

## What gets forwarded

| Aspect | Behavior |
| --- | --- |
| **Method** | Preserved (GET/POST/PUT/PATCH/DELETE/HEAD). |
| **Query string** | Preserved (part of the target URL). |
| **Request headers** | Forwarded, **except** `Host` and hop-by-hop / Cloudflare-internal headers (`connection`, `cf-connecting-ip`, `cf-ray`, `x-forwarded-host`, …). |
| **`Host` header** | Removed; the runtime sets the correct `Host` for the target. |
| **Request body** | Streamed through for non-GET/HEAD methods. |
| **`Authorization` & other caller headers** | **Forwarded as-is.** The proxy injects **no** credentials of its own (see Security). |
| **Response status** | Upstream status returned verbatim. |
| **Response headers** | Forwarded, **except** runtime-managed `content-encoding`, `content-length`, `transfer-encoding`, `connection` (stripping these avoids body/encoding corruption). |
| **Response body** | Streamed back to the caller. |
| **`X-Proxy-Target`** | Added to the response so you can see where the proxy actually went. |

### Redirects

By default the proxy **follows** upstream 3xx redirects server-side, so the
caller receives the final response. Following is done in code (the request is
always issued with `redirect: "manual"`): **every redirect hop's `Location` is
re-validated against the same SSRF guard** — scheme, private/loopback/link-local
blocks, and any `ALLOWED_HOSTS`/`BLOCKED_HOSTS` policy — *before* it is fetched.
This prevents a public target from bouncing the proxy to an internal address
(e.g. `169.254.169.254`). Following is capped at 5 hops (`502` beyond that).

Set `REDIRECT_MODE = "manual"` (see Configuration) to instead **surface** the
raw 3xx (status + `Location`) to the caller and not follow at all.

### CORS

CORS is enabled for browser use:

- `OPTIONS` preflight is answered with `204` and permissive CORS headers.
- Proxied responses include `Access-Control-Allow-Origin` (echoes the request
  `Origin`, or `*`), `Access-Control-Expose-Headers: *`, and `Vary: Origin`.

---

## Security & guardrails

This is a proxy, so it is deliberately conservative about *where* it will
connect:

- **Scheme allowlist:** only `http:` and `https:` targets. `file:`, `ftp:`,
  `data:`, `gopher:`, etc. are rejected with `400`.
- **SSRF blocks (`403`):** private, loopback, link-local and internal targets
  are refused, including:
  - IPv4: `0.0.0.0/8`, `10/8`, `127/8`, `169.254/16` (incl. **cloud metadata
    `169.254.169.254`**), `172.16/12`, `192.168/16`, `100.64/10` (CGNAT),
    multicast/reserved.
  - IPv6: `::`, `::1`, `fc00::/7`, `fe80::/10`, and IPv4-mapped equivalents
    (both `::ffff:127.0.0.1` and the canonicalized `::ffff:7f00:1` hex form).
  - Name patterns: `localhost`, `*.local`, `*.internal`, `*.lan`,
    `*.home.arpa`, `metadata.google.internal`.
- **Optional allowlist:** set `ALLOWED_HOSTS` to restrict the proxy to specific
  hosts (and their subdomains) — recommended for production / shared use.
- **Optional denylist:** `BLOCKED_HOSTS` adds extra suffix-matched blocks.

### Important caveat — DNS rebinding

The guard inspects the **literal host/IP in the URL**. A Worker cannot see what
a public DNS name resolves to before `fetch`, so a hostname that resolves to a
private IP (DNS rebinding) **cannot be fully blocked at the edge**. If you need
hard guarantees about reachable destinations, use `ALLOWED_HOSTS`.

### Credentials

The proxy **never adds credentials**. Any `Authorization`, `Cookie`, or API-key
headers you send are forwarded to the target unchanged. Conversely, the proxy
does not strip them — **do not send secrets to targets you do not trust**, and
do not expose this Worker publicly without an `ALLOWED_HOSTS` policy if that is a
concern.

This is an **open proxy** when deployed without `ALLOWED_HOSTS`. Anyone who
knows the URL can route arbitrary public traffic through it (counting against
your Workers quota). Lock it down for anything beyond personal/testing use.

---

## Configuration

All optional, set as Worker vars (in `wrangler.toml` `[vars]` or the dashboard):

| Var | Default | Meaning |
| --- | --- | --- |
| `ALLOWED_HOSTS` | *(unset = allow any public host)* | Comma/space list. When set, only these hosts and subdomains may be proxied. |
| `BLOCKED_HOSTS` | *(empty)* | Comma/space list of extra hosts to deny (suffix match). |
| `REDIRECT_MODE` | `follow` | Set to `manual` to surface upstream redirects instead of following them. |

---

## Develop & test

```bash
npm install
npm test          # vitest: parser + SSRF + handler unit tests
npm run dev       # wrangler dev (local Worker)
```

## Deploy

See **[RUNBOOK.md](./RUNBOOK.md)** for full deploy / redeploy / tail / troubleshooting steps.

```bash
npx wrangler deploy
```

## License

MIT.
