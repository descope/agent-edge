import assert from "node:assert/strict";
import { test } from "node:test";
import { loadConfig, type Env } from "../src/config";
import type { JsonFetcher } from "../src/agentDetection";
import { invalidTokenResponse, validateAccessToken } from "../src/accessToken";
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
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "valid", result.reason);
  assert.equal(result.subject, "U2abc");
  assert.deepEqual(result.scopes, ["orders:read"]);
  assert.equal(result.clientId, "https://muse.ai/poppy/agent.json");
});

test("no Authorization header is not a failure", async () => {
  const result = await validateAccessToken(request(), { issuer: ISSUER, resource: RESOURCE }, fetcher(), NOW);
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
    { issuer: ISSUER, resource: RESOURCE },
    fetcher({ keys: [publicJwk] }),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /signature does not verify/);
});

test("a token from another issuer is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ iss: "https://evil.example" })}` }),
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /iss is not this site's issuer/);
});

test("a token for another resource is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ aud: "https://other.example/api" })}` }),
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "valid", result.reason);
});

test("an expired token is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({ exp: NOW - 1 })}` }),
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /expired/);
});

// Metadata that names someone else means this site is pointed at the wrong issuer, or the
// issuer is serving the wrong document. Either way the token is not what is broken, so it
// goes to the origin rather than coming back as invalid_token.
test("issuer metadata naming a different issuer is an outage, not a bad token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    { issuer: ISSUER, resource: RESOURCE },
    fetcher({ issuer: "https://somewhere-else.example" }),
    NOW,
  );
  assert.equal(result.status, "unavailable");
  assert.match(result.reason, /different issuer/);
});

test("a token whose kid names no published key is refused", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({}, { kid: "rotated-away" })}` }),
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /no key in the issuer's JWKS/);
});

test("an unsupported alg is refused rather than guessed at", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken({}, { alg: "none" })}` }),
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(wrongMethod.status, "invalid");
  assert.match(wrongMethod.reason, /htm does not match/);

  const wrongUrl = await validateAccessToken(
    request({ authorization: `DPoP ${token}`, dpop: await dpopProof(token, { htu: "https://example.com/api/cart" }) }),
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
    fetcher(),
    NOW,
  );
  assert.equal(result.status, "invalid");
  assert.match(result.reason, /private key material/);
});

// An outage is not a bad token. Reporting one as `invalid_token` tells an agent to throw
// away a token that was fine, so it re-authenticates against the issuer that is already
// struggling. The origin validates too, so the request goes on to it instead.
test("an issuer outage is not an invalid token", async () => {
  const result = await validateAccessToken(
    request({ authorization: `Bearer ${await accessToken()}` }),
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
    { issuer: ISSUER, resource: RESOURCE },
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
  const result = await validateAccessToken(request({ authorization: `Bearer ${token}` }), { issuer: ISSUER, resource: RESOURCE }, rotating, NOW);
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
