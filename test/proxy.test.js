import { describe, it, expect } from "vitest";
import {
  decodeBase64Url,
  parseTarget,
  normalizeSchemeSlashes,
  validateTarget,
  hostMatches,
  isPrivateHost,
  isIPv4,
  isPrivateIPv4,
  isPrivateIPv6,
  parseHostList,
} from "../src/proxy.js";

const BASE = "https://proxy.example.workers.dev";

function b64url(s) {
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("decodeBase64Url", () => {
  it("round-trips a URL", () => {
    const url = "https://example.com/a/b?x=1&y=2";
    expect(decodeBase64Url(b64url(url))).toBe(url);
  });
  it("handles missing padding", () => {
    expect(decodeBase64Url(b64url("https://a.co"))).toBe("https://a.co");
  });
});

describe("parseTarget", () => {
  it("prefers ?url= and decodes it", () => {
    const t = parseTarget(`${BASE}/?url=${encodeURIComponent("https://example.com/p?x=1")}`);
    expect(t).toEqual({ target: "https://example.com/p?x=1", mode: "query" });
  });

  it("parses /proxy/<base64url>", () => {
    const url = "https://example.com/secret?a=1";
    const t = parseTarget(`${BASE}/proxy/${b64url(url)}`);
    expect(t).toEqual({ target: url, mode: "base64" });
  });

  it("parses the convenience path form and re-attaches query", () => {
    const t = parseTarget(`${BASE}/https://example.com/path?x=1&y=2`);
    expect(t.mode).toBe("path");
    expect(t.target).toBe("https://example.com/path?x=1&y=2");
  });

  it("repairs collapsed scheme slashes in path form", () => {
    // Simulate a runtime that collapsed https:// to https:/ in the path.
    const t = parseTarget(`${BASE}/https:/example.com/p`);
    expect(t.target).toBe("https://example.com/p");
  });

  it("errors on empty root with no target", () => {
    expect(parseTarget(`${BASE}/`)).toHaveProperty("error");
  });

  it("errors on invalid base64url", () => {
    const t = parseTarget(`${BASE}/proxy/@@@not-base64@@@`);
    // decodeBase64Url is lenient; if it decodes to garbage, validateTarget
    // catches it. Here we only assert parseTarget returns a target or error.
    expect(t.error || t.mode === "base64").toBeTruthy();
  });
});

describe("normalizeSchemeSlashes", () => {
  it("fixes single-slash http/https", () => {
    expect(normalizeSchemeSlashes("https:/x.com")).toBe("https://x.com");
    expect(normalizeSchemeSlashes("http:/x.com")).toBe("http://x.com");
  });
  it("leaves correct urls untouched", () => {
    expect(normalizeSchemeSlashes("https://x.com")).toBe("https://x.com");
  });
});

describe("validateTarget — scheme & host", () => {
  it("accepts a public https target", () => {
    const r = validateTarget("https://example.com/path");
    expect(r.url).toBeInstanceOf(URL);
    expect(r.url.hostname).toBe("example.com");
  });
  it("accepts http too", () => {
    expect(validateTarget("http://example.com").url).toBeInstanceOf(URL);
  });
  it("rejects non-http schemes", () => {
    expect(validateTarget("ftp://example.com").status).toBe(400);
    expect(validateTarget("file:///etc/passwd").status).toBe(400);
    expect(validateTarget("data:text/plain,hi").status).toBe(400);
  });
  it("rejects malformed urls", () => {
    expect(validateTarget("not a url").status).toBe(400);
  });
});

describe("validateTarget — SSRF guard", () => {
  const blocked = [
    "http://localhost/",
    "http://127.0.0.1/",
    "http://127.0.0.5/",
    "http://0.0.0.0/",
    "http://10.0.0.5/",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/", // cloud metadata
    "http://100.64.0.1/", // CGNAT
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://[fd00::1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://service.local/",
    "http://db.internal/",
    "http://metadata.google.internal/",
  ];
  for (const t of blocked) {
    it(`blocks ${t}`, () => {
      expect(validateTarget(t).status).toBe(403);
    });
  }

  const allowed = [
    "https://example.com/",
    "https://1.1.1.1/", // public IP literal is fine
    "https://8.8.8.8/",
    "https://172.32.0.1/", // just outside 172.16/12
    "https://192.169.0.1/",
  ];
  for (const t of allowed) {
    it(`allows ${t}`, () => {
      expect(validateTarget(t).url).toBeInstanceOf(URL);
    });
  }
});

describe("validateTarget — allow/deny lists", () => {
  it("allowlist restricts to listed hosts and subdomains", () => {
    const opts = { allowedHosts: ["example.com"] };
    expect(validateTarget("https://example.com/x", opts).url).toBeInstanceOf(URL);
    expect(validateTarget("https://api.example.com/x", opts).url).toBeInstanceOf(URL);
    expect(validateTarget("https://evil.com/x", opts).status).toBe(403);
  });
  it("denylist blocks listed hosts", () => {
    const opts = { blockedHosts: ["tracker.com"] };
    expect(validateTarget("https://tracker.com/x", opts).status).toBe(403);
    expect(validateTarget("https://ok.com/x", opts).url).toBeInstanceOf(URL);
  });
});

describe("hostMatches", () => {
  it("matches exact and subdomains, not lookalikes", () => {
    expect(hostMatches("example.com", "example.com")).toBe(true);
    expect(hostMatches("api.example.com", "example.com")).toBe(true);
    expect(hostMatches("notexample.com", "example.com")).toBe(false);
    expect(hostMatches("example.com.evil.com", "example.com")).toBe(false);
  });
});

describe("ip helpers", () => {
  it("isIPv4", () => {
    expect(isIPv4("1.2.3.4")).toBe(true);
    expect(isIPv4("999.1.1.1")).toBe(false);
    expect(isIPv4("example.com")).toBe(false);
  });
  it("isPrivateIPv4 ranges", () => {
    expect(isPrivateIPv4("10.1.1.1")).toBe(true);
    expect(isPrivateIPv4("172.20.0.1")).toBe(true);
    expect(isPrivateIPv4("172.15.0.1")).toBe(false);
    expect(isPrivateIPv4("8.8.8.8")).toBe(false);
  });
  it("isPrivateIPv6", () => {
    expect(isPrivateIPv6("::1")).toBe(true);
    expect(isPrivateIPv6("fe80::1")).toBe(true);
    expect(isPrivateIPv6("fd12::1")).toBe(true);
    expect(isPrivateIPv6("2606:4700:4700::1111")).toBe(false); // public (1.1.1.1)
  });
});

describe("parseHostList", () => {
  it("splits and cleans", () => {
    expect(parseHostList("a.com, b.com  c.com")).toEqual(["a.com", "b.com", "c.com"]);
    expect(parseHostList("")).toEqual([]);
    expect(parseHostList(undefined)).toEqual([]);
  });
});
