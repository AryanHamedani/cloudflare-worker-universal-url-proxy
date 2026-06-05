// Pure, side-effect-free helpers for the universal URL proxy.
//
// Kept separate from the Worker entrypoint (index.js) so the parsing and
// SSRF-guard logic can be unit tested under plain Node/vitest without a
// Workers runtime or network.

/**
 * Decode a base64url string to UTF-8. Returns null on malformed input.
 * @param {string} s
 * @returns {string|null}
 */
export function decodeBase64Url(s) {
  try {
    let b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4;
    if (pad) b64 += "=".repeat(4 - pad);
    // atob is available in Workers and modern Node (>=16) globals.
    const bin = atob(b64);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Extract the intended target URL string from an incoming request URL.
 *
 * Supported, in precedence order:
 *   1. ?url=<percent-encoded target>      (CANONICAL, unambiguous)
 *   2. /proxy/<base64url target>          (safe, avoids path/query parsing)
 *   3. /<target>                          (convenience: everything after the
 *                                          first slash + this request's own
 *                                          query string is the target)
 *
 * @param {string} requestUrl  Absolute URL of the incoming request.
 * @returns {{target: string, mode: "query"|"base64"|"path"} | {error: string}}
 */
export function parseTarget(requestUrl) {
  let u;
  try {
    u = new URL(requestUrl);
  } catch {
    return { error: "Could not parse incoming request URL." };
  }

  // 1. ?url= takes precedence — the cleanest, least ambiguous form.
  if (u.searchParams.has("url")) {
    const target = u.searchParams.get("url");
    if (!target) return { error: "Empty `url` query parameter." };
    return { target, mode: "query" };
  }

  // Strip leading slashes from the path.
  const path = u.pathname.replace(/^\/+/, "");

  if (path === "" ) {
    return { error: "No target URL provided." };
  }

  // 2. /proxy/<base64url>
  if (path === "proxy" || path.startsWith("proxy/")) {
    const encoded = path.slice("proxy/".length);
    if (!encoded) return { error: "Empty base64url target after /proxy/." };
    const decoded = decodeBase64Url(encoded);
    if (decoded === null) return { error: "Invalid base64url target." };
    return { target: decoded, mode: "base64" };
  }

  // 3. /<target> convenience form. The target's own query string lives in
  //    this request's search component, so re-attach it.
  let candidate = path + u.search;
  candidate = normalizeSchemeSlashes(candidate);
  return { target: candidate, mode: "path" };
}

/**
 * The URL parser collapses the "//" in "https://" when it appears inside a
 * path, yielding "https:/host". Repair that so the path form is forgiving.
 * @param {string} s
 * @returns {string}
 */
export function normalizeSchemeSlashes(s) {
  return s.replace(/^(https?):\/(?!\/)/i, "$1://");
}

/**
 * Validate and normalize a target URL against the proxy's security policy.
 *
 * @param {string} targetStr
 * @param {{allowedHosts?: string[], blockedHosts?: string[]}} [opts]
 * @returns {{url: URL} | {error: string, status: number}}
 */
export function validateTarget(targetStr, opts = {}) {
  let url;
  try {
    url = new URL(targetStr);
  } catch {
    return { error: `Invalid target URL: ${targetStr}`, status: 400 };
  }

  const scheme = url.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    return {
      error: `Unsupported scheme "${url.protocol}". Only http/https are allowed.`,
      status: 400,
    };
  }

  const host = url.hostname.toLowerCase();
  if (!host) {
    return { error: "Target URL has no host.", status: 400 };
  }

  if (isPrivateHost(host)) {
    return {
      error: `Refusing to proxy private/internal host "${host}" (SSRF guard).`,
      status: 403,
    };
  }

  const blocked = opts.blockedHosts || [];
  if (blocked.some((b) => hostMatches(host, b))) {
    return { error: `Host "${host}" is denied by policy.`, status: 403 };
  }

  const allowed = opts.allowedHosts || [];
  if (allowed.length > 0 && !allowed.some((a) => hostMatches(host, a))) {
    return {
      error: `Host "${host}" is not in the configured allowlist.`,
      status: 403,
    };
  }

  return { url };
}

/**
 * Suffix-aware host match: "example.com" matches "example.com" and
 * "api.example.com", but not "notexample.com".
 * @param {string} host
 * @param {string} pattern
 */
export function hostMatches(host, pattern) {
  host = host.toLowerCase();
  pattern = pattern.toLowerCase().replace(/^\*\.?/, "").replace(/^\./, "");
  if (!pattern) return false;
  return host === pattern || host.endsWith("." + pattern);
}

/**
 * Decide whether a hostname/IP literal points at a private, loopback,
 * link-local, or otherwise internal target that we must not proxy.
 *
 * NOTE: This inspects the literal host in the URL only. It cannot see what a
 * public DNS name resolves to, so DNS-rebinding to a private IP is NOT fully
 * preventable at the edge. Use ALLOWED_HOSTS for hard guarantees.
 *
 * @param {string} host  lowercase hostname (no port, no brackets stripped yet)
 * @returns {boolean}
 */
export function isPrivateHost(host) {
  host = host.toLowerCase().trim();
  if (!host) return true;

  // Bracketed IPv6, e.g. "[::1]"
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }

  // Internal-only / loopback name patterns.
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa") ||
    host === "metadata.google.internal"
  ) {
    return true;
  }

  if (isIPv4(host)) return isPrivateIPv4(host);
  if (host.includes(":")) return isPrivateIPv6(host);

  return false;
}

/** @param {string} h */
export function isIPv4(h) {
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  return m.slice(1).every((o) => Number(o) <= 255);
}

/** @param {string} h  a dotted-quad IPv4 literal */
export function isPrivateIPv4(h) {
  const [a, b] = h.split(".").map(Number);
  if (a === 0) return true; // 0.0.0.0/8 "this host"
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local (incl. cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

/** @param {string} h  an IPv6 literal (brackets already stripped) */
export function isPrivateIPv6(h) {
  h = h.toLowerCase();

  if (h === "::" || h === "::1") return true; // unspecified / loopback

  // IPv4-mapped, dotted form: ::ffff:169.254.169.254 / ::ffff:127.0.0.1
  const v4 = h.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4 && isPrivateIPv4(v4[1])) return true;

  // IPv4-mapped, hex form: new URL() canonicalizes ::ffff:169.254.169.254
  // into ::ffff:a9fe:a9fe — decode the two trailing hextets back to a v4.
  const mapped = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mapped) {
    const hi = parseInt(mapped[1], 16);
    const lo = parseInt(mapped[2], 16);
    const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    if (isPrivateIPv4(dotted)) return true;
  }

  // fc00::/7 unique-local (fc.. / fd..)
  if (/^f[cd][0-9a-f]*:/.test(h)) return true;
  // fe80::/10 link-local
  if (/^fe[89ab][0-9a-f]*:/.test(h)) return true;

  return false;
}

/**
 * Parse a comma/whitespace separated env string into a clean host list.
 * @param {string|undefined} v
 * @returns {string[]}
 */
export function parseHostList(v) {
  if (!v) return [];
  return v
    .split(/[,\s]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}
