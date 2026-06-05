import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import worker from "../src/index.js";

const BASE = "https://proxy.example.workers.dev";
const ctx = { waitUntil() {}, passThroughOnException() {} };

function call(url, init) {
  return worker.fetch(new Request(url, init), {}, ctx);
}

describe("OPTIONS preflight", () => {
  it("returns 204 with CORS headers", async () => {
    const res = await call(`${BASE}/?url=https://example.com`, { method: "OPTIONS" });
    expect(res.status).toBe(204);
    expect(res.headers.get("Access-Control-Allow-Methods")).toContain("GET");
  });
});

describe("usage page", () => {
  it("serves help at root with no target", async () => {
    const res = await call(`${BASE}/`);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.service).toBe("universal-url-proxy");
  });
});

describe("error responses", () => {
  it("400 on non-http scheme", async () => {
    const res = await call(`${BASE}/?url=${encodeURIComponent("ftp://example.com")}`);
    expect(res.status).toBe(400);
    const b = await res.json();
    expect(b.error).toMatch(/scheme/i);
  });

  it("403 on SSRF target", async () => {
    const res = await call(`${BASE}/?url=${encodeURIComponent("http://169.254.169.254/latest/meta-data/")}`);
    expect(res.status).toBe(403);
  });
});

describe("proxying with mocked upstream", () => {
  let fetchMock;
  beforeEach(() => {
    fetchMock = vi.fn(async (url, init) => {
      return new Response(JSON.stringify({ ok: true, sawUrl: url, method: init.method }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          "content-encoding": "gzip", // should be stripped by the proxy
          "x-upstream": "yes",
        },
      });
    });
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("forwards a GET and returns upstream body + status", async () => {
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/get?x=1")}`);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [calledUrl, init] = fetchMock.mock.calls[0];
    expect(calledUrl).toBe("https://example.com/get?x=1");
    expect(init.method).toBe("GET");
    // We always fetch with redirect:"manual" and handle following ourselves
    // (re-validating each hop) — the runtime must never auto-follow.
    expect(init.redirect).toBe("manual");
  });

  it("strips content-encoding from the response", async () => {
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`);
    expect(res.headers.get("content-encoding")).toBeNull();
    expect(res.headers.get("x-upstream")).toBe("yes");
    expect(res.headers.get("X-Proxy-Target")).toBe("https://example.com/");
  });

  it("adds CORS to proxied responses", async () => {
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`, {
      headers: { Origin: "https://app.test" },
    });
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://app.test");
  });

  it("strips Host and CF headers but forwards Authorization", async () => {
    await call(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`, {
      headers: {
        Authorization: "Bearer caller-token",
        "CF-Connecting-IP": "1.2.3.4",
      },
    });
    const init = fetchMock.mock.calls[0][1];
    expect(init.headers.get("authorization")).toBe("Bearer caller-token");
    expect(init.headers.get("cf-connecting-ip")).toBeNull();
    expect(init.headers.get("host")).toBeNull();
  });

  it("forwards POST with body", async () => {
    await call(`${BASE}/?url=${encodeURIComponent("https://example.com/post")}`, {
      method: "POST",
      body: JSON.stringify({ a: 1 }),
      headers: { "content-type": "application/json" },
    });
    const init = fetchMock.mock.calls[0][1];
    expect(init.method).toBe("POST");
    expect(init.body).toBeDefined();
  });

  it("honors REDIRECT_MODE=manual via env", async () => {
    const res = await worker.fetch(
      new Request(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`),
      { REDIRECT_MODE: "manual" },
      ctx
    );
    expect(res.status).toBe(200);
    expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
  });

  it("enforces ALLOWED_HOSTS env", async () => {
    const res = await worker.fetch(
      new Request(`${BASE}/?url=${encodeURIComponent("https://evil.com/")}`),
      { ALLOWED_HOSTS: "example.com" },
      ctx
    );
    expect(res.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("redirect handling (SSRF re-validation)", () => {
  // Helper: a fetch mock that returns a queued sequence of responses, one per
  // call, so we can simulate an upstream redirect chain.
  function sequencedFetch(responses) {
    const calls = [];
    const fn = vi.fn(async (url, init) => {
      calls.push({ url, init });
      const next = responses.shift();
      if (!next) throw new Error("unexpected extra fetch call");
      return next();
    });
    fn.calls = calls;
    return fn;
  }
  function redirectTo(location, status = 302) {
    return () =>
      new Response(null, { status, headers: { location } });
  }
  function ok(bodyObj = { ok: true }) {
    return () =>
      new Response(JSON.stringify(bodyObj), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
  }
  afterEach(() => vi.unstubAllGlobals());

  it("never lets the runtime auto-follow: fetch is called with redirect:manual", async () => {
    const fetchMock = sequencedFetch([ok()]);
    vi.stubGlobal("fetch", fetchMock);
    await call(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`);
    expect(fetchMock.calls[0].init.redirect).toBe("manual");
  });

  it("refuses to follow a redirect to a private/SSRF host", async () => {
    const fetchMock = sequencedFetch([
      redirectTo("http://169.254.169.254/latest/meta-data/"),
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/start")}`);
    expect(res.status).toBe(403);
    const b = await res.json();
    expect(b.error).toMatch(/SSRF|private/i);
    // Crucially, the metadata host was NEVER fetched.
    expect(fetchMock.calls).toHaveLength(1);
    expect(fetchMock.calls[0].url).toBe("https://example.com/start");
  });

  it("refuses a redirect that violates ALLOWED_HOSTS", async () => {
    const fetchMock = sequencedFetch([redirectTo("https://evil.com/")]);
    vi.stubGlobal("fetch", fetchMock);
    const res = await worker.fetch(
      new Request(`${BASE}/?url=${encodeURIComponent("https://example.com/start")}`),
      { ALLOWED_HOSTS: "example.com" },
      ctx
    );
    expect(res.status).toBe(403);
    expect(fetchMock.calls).toHaveLength(1);
  });

  it("follows a redirect to an allowed public host and returns the final body", async () => {
    const fetchMock = sequencedFetch([
      redirectTo("https://example.com/final"),
      ok({ ok: true, final: true }),
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/start")}`);
    expect(res.status).toBe(200);
    const b = await res.json();
    expect(b.final).toBe(true);
    expect(fetchMock.calls).toHaveLength(2);
    expect(fetchMock.calls[1].url).toBe("https://example.com/final");
    // X-Proxy-Target reflects where we actually ended up.
    expect(res.headers.get("X-Proxy-Target")).toBe("https://example.com/final");
  });

  it("surfaces the 3xx to the caller when REDIRECT_MODE=manual (no server-side follow)", async () => {
    const fetchMock = sequencedFetch([redirectTo("https://example.com/elsewhere")]);
    vi.stubGlobal("fetch", fetchMock);
    const res = await worker.fetch(
      new Request(`${BASE}/?url=${encodeURIComponent("https://example.com/start")}`),
      { REDIRECT_MODE: "manual" },
      ctx
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("https://example.com/elsewhere");
    expect(fetchMock.calls).toHaveLength(1);
  });

  it("stops with 502 after too many redirects", async () => {
    const fetchMock = sequencedFetch([
      redirectTo("https://example.com/1"),
      redirectTo("https://example.com/2"),
      redirectTo("https://example.com/3"),
      redirectTo("https://example.com/4"),
      redirectTo("https://example.com/5"),
      redirectTo("https://example.com/6"),
    ]);
    vi.stubGlobal("fetch", fetchMock);
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/0")}`);
    expect(res.status).toBe(502);
    const b = await res.json();
    expect(b.error).toMatch(/redirect/i);
  });
});

describe("upstream failure", () => {
  it("returns 502 when fetch throws", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("boom"); }));
    const res = await call(`${BASE}/?url=${encodeURIComponent("https://example.com/")}`);
    expect(res.status).toBe(502);
    const b = await res.json();
    expect(b.error).toMatch(/boom/);
    vi.unstubAllGlobals();
  });
});
