import assert from "node:assert/strict";
import { test } from "node:test";
import { loadConfig, type Env } from "../src/config";
import type { JsonFetcher } from "../src/agentDetection";
import { invalidTokenResponse, validateAccessToken } from "@descope/poppy-edge";
import { withResourceMetadata, withScope } from "../src/challenge";

const ISSUER = "https://api.descope.com/v1/apps/P123";
const RESOURCE = "https://example.com/api";
const JWKS_URI = "https://api.descope.com/P123/.well-known/jwks.json";
const NOW = 1_790_900_000;
const REQUEST_URL = "https://example.com/api/orders";

const env: Env = {
  DESCOPE_ISSUER: ISSUER,
  RESOURCE_URL: RESOURCE,
  SCOPES_SUPPORTED: "orders:read,orders:write",
};
const config = loadConfig(env);

const encoder = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function segment(value: unknown): string {
  return b64url(encoder.encode(JSON.stringify(value)));
}

function stripPrivate(jwk: JsonWebKey): Record<string, unknown> {
  const { d, p, q, dp, dq, qi, key_ops, ext, use, alg, ...rest } = jwk as Record<string, unknown>;
  return rest;
}

/** The issuer's signing key. Descope signs access tokens RS256. */
const issuerKey = await (async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  return { privateKey: pair.privateKey, publicJwk: { ...stripPrivate(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "issuer-1" } };
})();

/** The agent's DPoP key. */
const dpopKey = await (async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return { privateKey: pair.privateKey, publicJwk: stripPrivate(await crypto.subtle.exportKey("jwk", pair.publicKey)) };
})();

async function thumbprint(jwk: Record<string, unknown>): Promise<string> {
  const canonical = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify(canonical)))));
}

async function accessToken(
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
  signer: CryptoKey = issuerKey.privateKey,
): Promise<string> {
  const payload = {
    iss: ISSUER,
    aud: RESOURCE,
    sub: "U2abc",
    scope: "orders:read",
    client_id: "https://muse.ai/poppy/agent.json",
    token_type: "access_token",
    exp: NOW + 300,
    iat: NOW,
    ...claims,
  };
  const signingInput = `${segment({ alg: "RS256", typ: "at+jwt", kid: "issuer-1", ...header })}.${segment(payload)}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signer, encoder.encode(signingInput));
  return `${signingInput}.${b64url(new Uint8Array(signature))}`;
}

async function dpopProof(token: string, claims: Record<string, unknown> = {}, jwk = dpopKey.publicJwk): Promise<string> {
  const payload = {
    htm: "GET",
    htu: REQUEST_URL,
    iat: NOW,
    jti: "proof-1",
    ath: b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(token)))),
    ...claims,
  };
  const signingInput = `${segment({ alg: "ES256", typ: "dpop+jwt", jwk })}.${segment(payload)}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, dpopKey.privateKey, encoder.encode(signingInput));
  return `${signingInput}.${b64url(new Uint8Array(signature))}`;
}

function fetcher(options: { issuer?: string; keys?: unknown[] } = {}): JsonFetcher {
  return async (url: string) => {
    if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
      return { issuer: options.issuer ?? ISSUER, jwks_uri: JWKS_URI };
    }
    if (url === JWKS_URI) return { keys: options.keys ?? [issuerKey.publicJwk] };
    throw new Error(`unexpected fetch: ${url}`);
  };
}

function request(headers: Record<string, string> = {}, url = REQUEST_URL, method = "GET"): Request {
  return new Request(url, { method, headers });
}

// --- the token --------------------------------------------------------------------------

test("a valid token yields its subject and scopes", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "valid", result.reason);
  assert.equal(result.subject, "U2abc");
  assert.deepEqual(result.scopes, ["orders:read"]);
  assert.equal(result.clientId, "https://muse.ai/poppy/agent.json");
});

test("no Authorization header is not a failure", async () => {
  const result = await validateAccessToken(request(), config, fetcher(), NOW);
  assert.equal(result.status, "none");
});

test("a token signed by another key is refused", async () => {
  const stranger = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const publicJwk = { ...stripPrivate(await crypto.subtle.exportKey("jwk", stranger.publicKey)), kid: "issuer-1" };
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    fetcher({ keys: [publicJwk] }),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /signature does not verify/);
});

test("a token from another issuer is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ iss: "https://evil.example" })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /iss is not this site's issuer/);
});

test("a token for another resource is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ aud: "https://other.example/api" })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /aud does not include/);
});

// RFC 9068 allows either shape, and an agent signed in for several resources gets an array.
test("aud may be an array containing the resource", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ aud: ["https://other.example", RESOURCE] })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "valid", result.reason);
});

test("an expired token is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ exp: NOW - 1 })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /expired/);
});

// Metadata that names someone else means this site is pointed at the wrong issuer, or the
// issuer is serving the wrong document. Either way the token is not what is broken, so it
// is reported as unavailable, not as invalid_token.
test("issuer metadata naming a different issuer is an outage, not a bad token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    fetcher({ issuer: "https://somewhere-else.example" }),
    NOW,
  );
  assert.equal(result.status, "unavailable");
  assert.match(result.reason, /different issuer/);
});

test("a token whose kid names no published key is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({}, { kid: "rotated-away" })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /no key in the issuer's JWKS/);
});

test("an unsupported alg is refused rather than guessed at", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({}, { alg: "none" })}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /unsupported alg/);
});

// --- DPoP binding -----------------------------------------------------------------------

test("a DPoP-bound token with a good proof is valid", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "valid", result.reason);
  assert.equal(result.subject, "U2abc");
});

// The binding is the whole point: a bound token accepted without its proof is a bearer
// token with extra steps, and a stolen one would work.
test("a DPoP-bound token with no proof is refused", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}` }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /carries no proof/);
});

test("a proof signed by a key the token does not name is refused", async () => {
  const otherKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const otherJwk = stripPrivate(await crypto.subtle.exportKey("jwk", otherKey.publicKey));
  const token = await accessToken({ cnf: { jkt: await thumbprint(otherJwk) } });
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /does not match the token's cnf.jkt/);
});

test("a proof for a different method or URL is refused", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const wrongMethod = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, { htm: "POST" }) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(wrongMethod.status, "invalid");
  assert.match(wrongMethod.reason, /htm does not match/);

  const wrongUrl = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, { htu: "https://example.com/api/cart" }) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(wrongUrl.status, "invalid");
  assert.match(wrongUrl.reason, /htu does not match/);
});

test("a proof whose ath is for another token is refused", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, { ath: "not-the-right-hash" }) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /ath does not match/);
});

test("a stale proof is refused", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, { iat: NOW - 600 }) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /outside the window/);
});

test("a proof carrying private key material is refused", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const leaky = { ...dpopKey.publicJwk, d: "not-a-real-scalar" };
  const result = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, {}, leaky) }),
    config,
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /private key material/);
});

// An outage is not a bad token. Reporting one as `invalid_token` tells an agent to throw
// away a token that was fine, so it re-authenticates against the issuer that is already
// struggling. The worker answers 503 instead.
test("an issuer outage is not an invalid token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    async () => {
      throw new Error("connect ECONNREFUSED 10.1.2.3:443");
    },
    NOW,
  );
  assert.equal(result.status, "unavailable");
});

test("an outage does not echo the upstream error back to the caller", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    async () => {
      throw new Error("connect ECONNREFUSED 10.1.2.3:443");
    },
    NOW,
  );
  assert.doesNotMatch(result.reason, /ECONNREFUSED|10\.1\.2\.3/);
});

// A key set that doesn't parse is the issuer having a bad day, not the token being forged.
test("a key set that is not a key set is an outage, not a bad token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    async (url: string) =>
      url.endsWith("/.well-known/oauth-authorization-server")
        ? { issuer: ISSUER, jwks_uri: JWKS_URI }
        : "<html>502 Bad Gateway</html>",
    NOW,
  );
  assert.equal(result.status, "unavailable");
});

// When the issuer rotates, the new kid is correct and the cached key set is simply old.
// Refusing it turns a routine rotation into every agent re-authenticating at once.
test("a rotated kid is fetched once more before being refused", async () => {
  const rotated = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const rotatedJwk = { ...stripPrivate(await crypto.subtle.exportKey("jwk", rotated.publicKey)), kid: "issuer-2" };
  let refreshes = 0;
  const rotating: JsonFetcher = async (url: string, options?: { refresh?: boolean }) => {
    if (url === `${ISSUER}/.well-known/oauth-authorization-server`) return { issuer: ISSUER, jwks_uri: JWKS_URI };
    if (url === JWKS_URI) {
      if (options?.refresh) {
        refreshes += 1;
        return { keys: [issuerKey.publicJwk, rotatedJwk] };
      }
      return { keys: [issuerKey.publicJwk] };
    }
    throw new Error(`unexpected fetch: ${url}`);
  };
  const token = await accessToken({}, { kid: "issuer-2" }, rotated.privateKey);
  const result = await validateAccessToken(request({ authorization: `Bearer ${token}` }), config, rotating, NOW);
  assert.equal(result.status, "valid", result.reason);
  assert.equal(refreshes, 1);
});

// --- the refusal it sends back ------------------------------------------------------------

const META = "https://example.com/.well-known/oauth-protected-resource";

// error_description carries the reason, and a reason can quote something the caller chose
// (`unsupported alg ...`). A trailing backslash would escape the closing quote, so an RFC
// 7230 parser reads resource_metadata as part of the description and the agent is left with
// no way to discover anything.
test("a reason ending in a backslash cannot escape its quote", () => {
  const response = invalidTokenResponse({ status: "invalid", reason: "unsupported alg ES256\\" }, META, []);
  const header = response.headers.get("www-authenticate") ?? "";
  assert.doesNotMatch(header, /ES256\\"/);
  assert.match(header, /resource_metadata="https:\/\/example\.com/);
});

test("a reason carrying a quote cannot end the parameter early", () => {
  const response = invalidTokenResponse({ status: "invalid", reason: 'alg "none"' }, META, []);
  const header = response.headers.get("www-authenticate") ?? "";
  assert.equal(header.match(/"/g)?.length, 6);
});

// --- the challenge ----------------------------------------------------------------------

// Poppy section 7: a refusal names the scopes, so the agent knows what to go and ask for.
test("a challenge with no scope gains the resource's scopes", () => {
  const challenge = withScope('Bearer resource_metadata="https://example.com/.well-known/x"', [
    "orders:read",
    "orders:write",
  ]);
  assert.match(challenge, /scope="orders:read orders:write"/);
});

// The origin knows which scope *this* operation needs; the configured list is only the
// resource's whole vocabulary, so a narrower answer must win.
test("a challenge that already names a scope is left alone", () => {
  const existing = 'Bearer error="insufficient_scope", scope="orders:write"';
  assert.equal(withScope(existing, ["orders:read", "orders:write"]), existing);
});

// `scope=` can appear inside a quoted value, and did: the origin's own description said
// "needs scope=orders:write". Matching it there left the challenge with no scope parameter
// at all, which is the one case this function exists to handle.
test("a scope named inside a quoted value is not a scope parameter", () => {
  const existing = 'Bearer error="insufficient_scope", error_description="needs scope=orders:write"';
  assert.equal(withScope(existing, ["orders:write"]), `${existing}, scope="orders:write"`);
});

test("with no configured scopes the challenge is unchanged", () => {
  const existing = "Bearer";
  assert.equal(withScope(existing, []), existing);
});

test("resource metadata and scope compose", () => {
  const challenge = withScope(withResourceMetadata(null, "https://example.com/.well-known/x"), ["orders:read"]);
  assert.match(challenge, /^Bearer resource_metadata="https:\/\/example\.com\/\.well-known\/x", scope="orders:read"$/);
});

test("keys, headers and claims are held to what they state", async () => {
  const good = await accessToken();
  const refused: [string, string, Record<string, unknown>][] = [
    ["key for encryption", good, { use: "enc" }],
    ["key for another alg", good, { alg: "PS256" }],
    ["key without verify", good, { key_ops: ["encrypt"] }],
    ["key with private parts", good, { d: "AQAB" }],
    ["no kid", await accessToken({}, { kid: undefined }), {}],
    ["nbf not a number", await accessToken({ nbf: "1" }), {}],
    ["nbf in the future", await accessToken({ nbf: NOW + 60 }), {}],
    ["no exp", await accessToken({ exp: undefined }), {}],
    ["exp is now", await accessToken({ exp: NOW }), {}],
    ["padded signature", `${good}==`, {}],
  ];
  for (const [name, token, key] of refused) {
    const result = await validateAccessToken(
      request({ authorization: `Bearer ${token}` }),
      config,
      fetcher({ keys: [{ ...issuerKey.publicJwk, ...key }] }),
      NOW,
    );
    assert.equal(result.status, "invalid", name);
  }
});

test("a bound token needs the DPoP scheme and a proof signed by its key", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const proof = await dpopProof(token);
  const [head, body] = proof.split(".");
  const forged = `${head}.${body}.${(await dpopProof(token, { jti: "proof-2" })).split(".")[2]}`;
  const status = async (headers: Record<string, string>) =>
    (await validateAccessToken(request(headers), config, fetcher(), NOW)).status;
  assert.equal(await status({ authorization: `DPoP ${token}`, dpop: proof }), "valid");
  assert.equal(await status({ authorization: `Bearer ${token}`, dpop: proof }), "invalid");
  assert.equal(await status({ authorization: `DPoP ${token}`, dpop: forged }), "invalid");
});

test("each DPoP proof claim is required", async () => {
  const token = await accessToken({ cnf: { jkt: await thumbprint(dpopKey.publicJwk) } });
  const status = async (proof: string) =>
    (await validateAccessToken(request({ authorization: `DPoP ${token}`, dpop: proof }), config, fetcher(), NOW)).status;
  const [, body] = (await dpopProof(token)).split(".");
  const wrongType = `${segment({ alg: "ES256", typ: "jwt", jwk: dpopKey.publicJwk })}.${body}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, dpopKey.privateKey, encoder.encode(wrongType));
  assert.equal(await status(`${wrongType}.${b64url(new Uint8Array(signature))}`), "invalid", "typ");
  const bad: Record<string, unknown>[] = [
    { htu: "https://other.example/api/orders" },
    { htm: "POST" },
    { iat: undefined },
    { iat: NOW + 120 },
    { iat: NOW - 120 },
    { jti: "" },
    { ath: undefined },
    { ath: "x" },
  ];
  for (const claims of bad) {
    assert.equal(await status(await dpopProof(token, claims)), "invalid", JSON.stringify(claims));
  }
});

test("an empty key set says nothing about the token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    config,
    fetcher({ keys: [] }),
    NOW,
  );
  assert.equal(result.status, "unavailable");
});

test("one credential of another scheme is signed out, anything ambiguous is refused", async () => {
  const token = await accessToken();
  const status = async (headers: Headers) =>
    (await validateAccessToken(new Request(REQUEST_URL, { headers }), config, fetcher(), NOW)).status;
  const one = (value: string) => new Headers({ authorization: value });
  for (const value of ["Basic x", "Basic dXNlcjpwYXNz==", 'Digest username="a, b", realm=c']) {
    assert.equal(await status(one(value)), "none", value);
  }
  for (const value of [
    `Basic x, Bearer ${token}`, token, `Token ${token}, x`, `Digest a=1, Bearer ${token}`,
    `Bearer ${token}, Basic x`, `Bearer ${token} extra`, "Bearer", "DPoP a b", ", Bearer x",
  ]) {
    assert.equal(await status(one(value)), "invalid", value);
  }
  const two = one("Basic x");
  two.append("authorization", `Bearer ${token}`);
  assert.equal(await status(two), "invalid", "two headers");
});

test("only an access token is accepted", async () => {
  const status = async (token_type: unknown) =>
    (await validateAccessToken(
      request({ authorization: `Bearer ${await accessToken({ token_type })}` }),
      config,
      fetcher(),
      NOW,
    )).status;
  assert.equal(await status("access_token"), "valid");
  assert.equal(await status("id_token"), "invalid", "ID token");
  assert.equal(await status("refresh_token"), "invalid", "refresh token");
  assert.equal(await status(undefined), "invalid", "ID token with its token_type left out");
});

test("added parameters stay on the Bearer challenge when another follows it", () => {
  const url = "https://example.com/m";
  assert.equal(
    withScope(withResourceMetadata('Bearer error="a, Basic b", Basic realm="x"', url), ["r"]),
    `Bearer error="a, Basic b", resource_metadata="${url}", scope="r", Basic realm="x"`,
  );
  assert.equal(
    withResourceMetadata('Basic realm="x", Bearer, Negotiate', url),
    `Basic realm="x", Bearer resource_metadata="${url}", Negotiate`,
  );
});

test("a DPoP challenge with no Bearer beside it gets the scope itself", () => {
  const header = 'DPoP resource_metadata="m", algs="ES256"';
  assert.equal(withScope(header, ["r"]), `${header}, scope="r"`);
  assert.equal(withScope('DPoP algs="ES256", Basic realm="x"', ["r"]), 'DPoP algs="ES256", scope="r", Basic realm="x"');
});

test("an unclosed quote runs to the end of the header", () => {
  for (const header of ['Basic realm="a, Bearer x', 'Basic realm="a, Bearer x\\']) {
    assert.equal(withScope(header, ["r"]), `${header}, Bearer scope="r"`);
  }
});

test("reading an unclosed quote takes time in step with its length", () => {
  const time = (pairs: number) => {
    const header = `"${'\\"'.repeat(pairs)}`;
    const start = performance.now();
    withScope(header, ["r"]);
    return performance.now() - start;
  };
  const small = time(16_000);
  const large = time(128_000);
  assert.ok(large < small * 20 + 100, `${small} ms, then ${large} ms for 8 times the length`);
});

test("the token check is on for true however it is written", () => {
  const on = (value: unknown) => loadConfig({ ...env, VALIDATE_ACCESS_TOKENS: value as string }).validateAccessTokens;
  for (const value of ["true", true, "True", " TRUE "]) assert.equal(on(value), true, `${value}`);
  for (const value of [undefined, "", "false", false, "1", "yes"]) assert.equal(on(value), false, `${value}`);
});
