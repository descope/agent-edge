import { guardsPath } from "../src/config";
import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { cachedJsonFetcher } from "../src/keyCache";
import { loadConfig, type Env } from "../src/config";
import worker from "../src/index";

const env: Env = {
  DESCOPE_ISSUER: "https://api.descope.com/P123",
  FRONT_DOOR_URL: "https://agents.example.com",
  RESOURCE_URL: "https://example.com/api",
};

const realFetch = globalThis.fetch;
const g = globalThis as unknown as { caches?: unknown };
afterEach(() => {
  globalThis.fetch = realFetch;
  delete g.caches;
});

function fakeCache() {
  const puts: string[] = [];
  g.caches = {
    default: {
      match: async () => undefined,
      put: async (req: Request) => { puts.push(req.url); },
    },
  };
  return puts;
}

const ctx = {
  waitUntil: (p: Promise<unknown>) => { void p; },
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

/** A cache that actually remembers, for the refresh cooldown. */
function statefulCache() {
  const store = new Map<string, Response>();
  g.caches = {
    default: {
      match: async (req: Request) => store.get(req.url)?.clone(),
      put: async (req: Request, res: Response) => { store.set(req.url, res); },
    },
  };
  return store;
}

// A refresh exists so a key rotation doesn't refuse correctly signed tokens for an hour.
// It is rate-limited because a token can name any kid it likes, and a made-up one would
// otherwise buy the sender a fetch to the issuer on every single request.
test("a refresh reaches the network once per cooldown", async () => {
  statefulCache();
  const pending: Promise<unknown>[] = [];
  const counting = {
    waitUntil: (p: Promise<unknown>) => { pending.push(p); },
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;
  let fetches = 0;
  globalThis.fetch = (async () => {
    fetches += 1;
    return new Response(JSON.stringify({ keys: [] }), { headers: { "content-type": "application/json" } });
  }) as typeof fetch;

  const fetchJson = cachedJsonFetcher(counting);
  const url = "https://issuer.test/jwks.json";

  await fetchJson(url);
  await Promise.all(pending);
  assert.equal(fetches, 1, "cold cache fetches");

  await fetchJson(url);
  assert.equal(fetches, 1, "a warm cache does not");

  await fetchJson(url, { refresh: true });
  await Promise.all(pending);
  assert.equal(fetches, 2, "a refresh sets the cached copy aside");

  await fetchJson(url, { refresh: true });
  assert.equal(fetches, 2, "and the next one waits for the cooldown");
});

/** Captures what the worker forwards to the origin. */
function captureOrigin(): Request[] {
  const seen: Request[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push(new Request(input as RequestInfo, init));
    return new Response("ok");
  }) as typeof fetch;
  return seen;
}

test("configured URLs must be absolute http(s) URLs", () => {
  assert.throws(() => loadConfig({ ...env, RESOURCE_URL: "example.com/api" }), /RESOURCE_URL/);
  assert.throws(() => loadConfig({ ...env, FRONT_DOOR_URL: "javascript:alert(1)" }), /FRONT_DOOR_URL/);
  assert.doesNotThrow(() => loadConfig(env));
});

test("agent headers are stripped even when configuration is invalid", async () => {
  const seen = captureOrigin();
  const request = new Request("https://example.com/orders", {
    headers: { "x-descope-agent": "verified", "x-descope-agent-origin": "https://chatgpt.com" },
  });
  await worker.fetch(request as never, { ...env, DESCOPE_ISSUER: "https://api.descope.com/v1/apps/YOUR_PROJECT_ID" }, ctx);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].headers.get("x-descope-agent"), null);
  assert.equal(seen[0].headers.get("x-descope-agent-origin"), null);
});

test("a rejected signature doesn't forward the claimed agent origin", async () => {
  fakeCache();
  const seen = captureOrigin();
  const request = new Request("https://example.com/orders", {
    headers: {
      "Signature-Agent": 'sig1="https://chatgpt.com";type=directory',
      "Signature-Input": 'sig1=("@authority");created=1;keyid="x";tag="web-bot-auth"',
      Signature: "sig1=:AAAA:",
    },
  });
  await worker.fetch(request as never, env, ctx);
  const forwarded = seen.at(-1)!;
  assert.equal(forwarded.headers.get("x-descope-agent"), "unverified");
  assert.equal(forwarded.headers.get("x-descope-agent-origin"), null);
});

test("an oversized key directory is rejected without buffering it all", async () => {
  fakeCache();
  let pulled = 0;
  globalThis.fetch = (async () => new Response(new ReadableStream({
    pull(controller) {
      pulled++;
      controller.enqueue(new Uint8Array(16_000).fill(32));
      if (pulled > 1000) controller.close();
    },
  }))) as typeof fetch;
  await assert.rejects(cachedJsonFetcher(ctx)("https://agent.test/dir"), /too large/);
  assert.ok(pulled < 20, `read ${pulled} chunks`);
});

test("a key directory that isn't JSON is not cached", async () => {
  const puts = fakeCache();
  globalThis.fetch = (async () => new Response("<html>error</html>")) as typeof fetch;
  await assert.rejects(cachedJsonFetcher(ctx)("https://agent.test/dir"));
  assert.deepEqual(puts, []);
});

test("key directory redirects are not followed", async () => {
  fakeCache();
  let init: RequestInit | undefined;
  globalThis.fetch = (async (_: unknown, i?: RequestInit) => {
    init = i;
    return new Response(null, { status: 302, headers: { location: "http://evil.test/" } });
  }) as typeof fetch;
  await assert.rejects(cachedJsonFetcher(ctx)("https://agent.test/dir"), /302/);
  assert.equal(init?.redirect, "manual");
});

test("token checks guard configured paths before forwarding and default to off", async () => {
  const seen = captureOrigin();
  const request = (path: string) => new Request("https://example.com" + path);
  const enabled = { ...env, CHECK_ACCESS_TOKENS: "true", DESCOPE_JWKS_URL: "https://api.descope.com/keys" };
  const denied = await worker.fetch(request("/api/orders") as never, enabled, ctx);
  assert.equal(denied.status, 401);
  const challenge = denied.headers.get("www-authenticate")!;
  assert.match(challenge, /Bearer resource_metadata="https:\/\/example.com\/.well-known\/oauth-protected-resource\/api"/);
  assert.match(challenge, /DPoP resource_metadata=/);
  assert.doesNotMatch(challenge, /error=/);
  assert.equal(seen.length, 0);
  await worker.fetch(request("/api/orders") as never, env, ctx);
  await worker.fetch(request("/about") as never, enabled, ctx);
  assert.deepEqual(seen.map(req => new URL(req.url).pathname), ["/api/orders", "/about"]);
});

test("token checks cover encoded, cased and bare spellings of a guarded path", async () => {
  const seen = captureOrigin();
  const enabled = { ...env, CHECK_ACCESS_TOKENS: "true", DESCOPE_JWKS_URL: "https://api.descope.com/keys" };
  for (const path of ["/%61pi/orders", "/API/orders", "//api/orders", "/api", "/api%2Forders", "/%E0%A4%A",
    "/api;v=1/orders", "/public/..;/api/orders", "/public%2F..%2Fapi/orders", "/api%5Corders", "/;a%2Fb/api/orders", "/;a%5Cb/api/orders"]) {
    const response = await worker.fetch(new Request("https://example.com" + path) as never, enabled, ctx);
    assert.equal(response.status, 401, path);
  }
  assert.equal(seen.length, 0);
  const apiary = await worker.fetch(new Request("https://example.com/apiary") as never, enabled, ctx);
  assert.equal(apiary.status, 200);
});

test("token checks fail closed when the key directory is unreachable or unconfigured", async () => {
  fakeCache();
  const seen = captureOrigin();
  const enabled = { ...env, CHECK_ACCESS_TOKENS: "true" };
  const missing = await worker.fetch(new Request("https://example.com/api/orders") as never, enabled, ctx);
  assert.equal(missing.status, 503);
  const http = { ...enabled, DESCOPE_JWKS_URL: "http://api.descope.com/keys" };
  assert.equal((await worker.fetch(new Request("https://example.com/about") as never, http, ctx)).status, 503);
  const down = { ...enabled, DESCOPE_JWKS_URL: "https://api.descope.com/keys" };
  globalThis.fetch = (async () => new Response(null, { status: 500 })) as typeof fetch;
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "k" })).toString("base64url");
  const token = `${header}.${header}.${header}`;
  const request = new Request("https://example.com/api/orders", { headers: { authorization: "Bearer " + token } });
  assert.equal((await worker.fetch(request as never, down, ctx)).status, 503);
  assert.equal(seen.length, 0);
});

test("token checks cover a trailing slash on an exact path and let CORS preflight through", async () => {
  const seen = captureOrigin();
  const enabled = { ...env, API_PATHS: "/api/orders", CHECK_ACCESS_TOKENS: "true", DESCOPE_JWKS_URL: "https://api.descope.com/keys" };
  const url = "https://example.com/api/orders";
  assert.equal((await worker.fetch(new Request(url + "/") as never, enabled, ctx)).status, 401);
  const bare = new Request(url, { method: "OPTIONS" });
  assert.equal((await worker.fetch(bare as never, enabled, ctx)).status, 401);
  const preflight = new Request(url, { method: "OPTIONS", headers: { "access-control-request-method": "GET" } });
  assert.equal((await worker.fetch(preflight as never, enabled, ctx)).status, 200);
  assert.deepEqual(seen.map(req => req.method), ["OPTIONS"]);
});

test("token validation covers the spellings of a guarded path, and answers 503 when keys are unreadable", async () => {
  fakeCache();
  const seen = captureOrigin();
  globalThis.fetch = (async () => new Response(null, { status: 500 })) as typeof fetch;
  const enabled = { ...env, VALIDATE_ACCESS_TOKENS: "true" };
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "k" })).toString("base64url");
  const headers = { authorization: `Bearer ${header}.${header}.${header}` };
  for (const path of ["/api/orders", "/%61pi/orders", "/API/orders", "//api/orders", "/api", "/public/..;/api/orders"]) {
    const response = await worker.fetch(new Request("https://example.com" + path, { headers }) as never, enabled, ctx);
    assert.equal(response.status, 503, path);
  }
  assert.equal(seen.length, 0);
});

test("a failed key refresh stays unavailable for the rest of the cooldown", async () => {
  statefulCache();
  const pending: Promise<unknown>[] = [];
  const waiting = {
    waitUntil: (p: Promise<unknown>) => { pending.push(p); },
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;
  let status = 200;
  globalThis.fetch = (async () => new Response(JSON.stringify({ keys: [] }), { status })) as typeof fetch;
  const fetchJson = cachedJsonFetcher(waiting);
  const url = "https://issuer.test/jwks.json";
  await fetchJson(url);
  await Promise.all(pending);
  status = 500;
  await assert.rejects(fetchJson(url, { refresh: true }));
  await assert.rejects(fetchJson(url, { refresh: true }), /unavailable/);
});

test("with validation on, a refused token never reaches the origin", async () => {
  fakeCache();
  const seen = captureOrigin();
  const enabled = { ...env, VALIDATE_ACCESS_TOKENS: "true" };
  const request = new Request("https://example.com/api/orders", { headers: { authorization: "Bearer junk" } });
  const response = await worker.fetch(request as never, enabled, ctx);
  assert.equal(response.status, 401);
  assert.equal(seen.length, 0);
});

test("client-sent identity headers are dropped, in either spelling", async () => {
  fakeCache();
  const seen = captureOrigin();
  const headers = { "x-descope-agent-subject": "a", "x_descope_agent_scope": "b" };
  await worker.fetch(new Request("https://example.com/api/orders", { headers }) as never, env, ctx);
  assert.equal(seen[0].headers.get("x-descope-agent-subject"), null);
  assert.equal(seen[0].headers.get("x_descope_agent_scope"), null);
});

test("a longer-lived fetch of a URL does not serve a shorter-lived one", async () => {
  statefulCache();
  let fetches = 0;
  globalThis.fetch = (async () => {
    fetches += 1;
    return new Response("{}");
  }) as typeof fetch;
  const url = "https://issuer.test/jwks.json";
  await cachedJsonFetcher(ctx)(url);
  await cachedJsonFetcher(ctx, 300)(url);
  assert.equal(fetches, 2);
});

test("a percent-encoded path pattern guards every spelling of the path", () => {
  for (const path of ["/caf%c3%a9/orders", "/caf%C3%A9/orders", "/CAF%C3%89/orders"]) {
    assert.equal(guardsPath(path, ["/caf%C3%A9/*"]), true, path);
  }
  assert.equal(guardsPath("/other", ["/caf%C3%A9/*", "/%zz"]), false);
});

test("token checks guard every spelling of a percent-encoded path pattern", async () => {
  fakeCache();
  const strict = { ...env, CHECK_ACCESS_TOKENS: "true", DESCOPE_JWKS_URL: "https://keys.example.com/jwks", API_PATHS: "/caf%C3%A9/*" };
  for (const path of ["/caf%c3%a9/orders", "/CAF%C3%89/orders"]) {
    const response = await worker.fetch(new Request(`https://api.example.com${path}`), strict, ctx);
    assert.equal(response.status, 401, path);
  }
});

test("CHECK_ACCESS_TOKENS as a boolean or upper case turns the check on", () => {
  for (const value of [true, "TRUE"]) {
    const config = loadConfig({ ...env, DESCOPE_JWKS_URL: "https://keys.example.com/jwks", CHECK_ACCESS_TOKENS: value as string });
    assert.equal(config.checkAccessTokens, true, String(value));
  }
});
