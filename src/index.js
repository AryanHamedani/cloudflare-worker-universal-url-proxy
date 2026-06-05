// Universal URL proxy — Cloudflare Worker (ES module syntax).
//
// Usage (see README.md for full docs):
//   GET  /?url=https%3A%2F%2Fexample.com%2Fpath%3Fx%3D1   (canonical)
//   GET  /proxy/<base64url-of-target>                      (safe encoded)
//   GET  /https://example.com/path?x=1                     (convenience)
//
// Forwards method, query, headers and body to the target, applies SSRF
// guardrails, and returns the upstream status/headers/body with CORS added.

import {
  parseTarget,
  validateTarget,
  parseHostList,
} from "./proxy.js";

// Hop-by-hop headers (RFC 7230 §6.1) plus Cloudflare-internal request headers
// that should not be forwarded to the upstream target.
const STRIP_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
  "cf-worker",
  "cf-ew-via",
  "x-forwarded-host",
  "x-real-ip",
]);

// Response headers that the Workers runtime manages itself; forwarding the
// upstream values can corrupt the body (e.g. content-encoding after the
// runtime has already decompressed) or the connection.
const STRIP_RESPONSE_HEADERS = new Set([
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
]);

function corsHeaders(request) {
  const origin = request.headers.get("Origin");
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
    "Access-Control-Allow-Headers":
      request.headers.get("Access-Control-Request-Headers") || "*",
    "Access-Control-Expose-Headers": "*",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function jsonError(message, status, request, extra = {}) {
  return new Response(
    JSON.stringify({ error: message, status, ...extra }, null, 2),
    {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...corsHeaders(request),
      },
    }
  );
}

function usagePage(request) {
  const self = new URL(request.url).origin;
  const body = {
    service: "universal-url-proxy",
    description:
      "Per-request HTTP proxy. Provide the target URL and it is forwarded.",
    canonical_usage: `${self}/?url=<percent-encoded-target-url>`,
    forms: {
      query: `${self}/?url=https%3A%2F%2Fexample.com%2Fget%3Fx%3D1`,
      base64url: `${self}/proxy/<base64url-of-target-url>`,
      path: `${self}/https://example.com/get?x=1`,
    },
    notes: [
      "Method, query, headers and body are forwarded.",
      "CORS is enabled for browser use (OPTIONS preflight handled).",
      "Only http/https targets; private/loopback/link-local hosts are blocked (SSRF guard).",
      "Caller-provided headers (incl. Authorization) are forwarded as-is; the proxy injects no credentials.",
      "Redirects are followed server-side by default, but every hop is re-checked against the SSRF guard before being fetched. Set REDIRECT_MODE=manual to surface 3xx to the caller instead.",
    ],
  };
  return new Response(JSON.stringify(body, null, 2), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(request),
    },
  });
}

export default {
  /**
   * @param {Request} request
   * @param {Record<string, string>} env
   * @param {ExecutionContext} ctx
   */
  async fetch(request, env, ctx) {
    // CORS preflight.
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const incoming = new URL(request.url);

    // Friendly help at the root with no target.
    if (
      (incoming.pathname === "/" || incoming.pathname === "") &&
      !incoming.searchParams.has("url")
    ) {
      return usagePage(request);
    }

    const parsed = parseTarget(request.url);
    if ("error" in parsed) {
      return jsonError(parsed.error, 400, request);
    }

    const policy = {
      allowedHosts: parseHostList(env && env.ALLOWED_HOSTS),
      blockedHosts: parseHostList(env && env.BLOCKED_HOSTS),
    };
    const validated = validateTarget(parsed.target, policy);
    if ("error" in validated) {
      return jsonError(validated.error, validated.status, request, {
        target: parsed.target,
        mode: parsed.mode,
      });
    }

    const targetUrl = validated.url;

    // Build forwarded request headers.
    const outHeaders = new Headers();
    for (const [key, value] of request.headers) {
      if (!STRIP_REQUEST_HEADERS.has(key.toLowerCase())) {
        outHeaders.set(key, value);
      }
    }

    // Redirect policy. We ALWAYS fetch with redirect:"manual" so the Workers
    // runtime can never silently follow a 3xx to a host the SSRF guard never
    // saw. We then decide what to do with a redirect ourselves:
    //   - REDIRECT_MODE=manual : surface the 3xx to the caller (don't follow).
    //   - default ("follow")   : follow in code, re-validating EACH hop's
    //                            Location against the same SSRF policy before
    //                            fetching it. This closes the redirect-bypass
    //                            hole: a public target that 302s to e.g.
    //                            169.254.169.254 is rejected, not chased.
    const followRedirects = !(env && env.REDIRECT_MODE === "manual");
    const MAX_REDIRECTS = 5;

    const hasBody = !["GET", "HEAD"].includes(request.method);

    let currentUrl = targetUrl;
    // The request body is a single-use stream; it can only be sent on the
    // first hop. Redirects (301/302/303) normally drop the body anyway.
    let outBody = hasBody ? request.body : undefined;
    let upstream;
    let hops = 0;

    while (true) {
      try {
        upstream = await fetch(currentUrl.toString(), {
          method: request.method,
          headers: outHeaders,
          body: outBody,
          redirect: "manual",
        });
      } catch (err) {
        return jsonError(
          `Upstream fetch failed: ${err && err.message ? err.message : String(err)}`,
          502,
          request,
          { target: currentUrl.toString() }
        );
      }

      const isRedirect =
        upstream.status >= 300 &&
        upstream.status < 400 &&
        upstream.headers.has("location");

      // Stop unless we're configured to follow and this is a followable 3xx.
      if (!followRedirects || !isRedirect) break;

      if (hops >= MAX_REDIRECTS) {
        return jsonError("Too many redirects.", 502, request, {
          target: currentUrl.toString(),
          hops,
        });
      }

      // Resolve the Location relative to the current URL, then re-validate it
      // against the full policy (scheme, SSRF/private-host, allow/deny lists).
      let next;
      try {
        next = new URL(upstream.headers.get("location"), currentUrl);
      } catch {
        return jsonError("Upstream sent an invalid redirect Location.", 502, request, {
          target: currentUrl.toString(),
        });
      }
      const revalidated = validateTarget(next.toString(), policy);
      if ("error" in revalidated) {
        return jsonError(revalidated.error, revalidated.status, request, {
          target: next.toString(),
          via: "redirect",
        });
      }

      currentUrl = revalidated.url;
      outBody = undefined; // stream already consumed; never replay it.
      hops += 1;
    }

    // Copy upstream response, stripping runtime-managed headers and adding CORS.
    const respHeaders = new Headers();
    for (const [key, value] of upstream.headers) {
      if (!STRIP_RESPONSE_HEADERS.has(key.toLowerCase())) {
        respHeaders.set(key, value);
      }
    }
    const cors = corsHeaders(request);
    for (const [k, v] of Object.entries(cors)) respHeaders.set(k, v);

    // Surface where the proxy actually went (final hop), for debuggability.
    respHeaders.set("X-Proxy-Target", currentUrl.toString());

    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: respHeaders,
    });
  },
};
