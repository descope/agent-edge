// Runs the built package the way a company imports it: by name, in plain Node.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { tokenChallenge, verifyAccessToken } from "@descope/poppy-edge";

const options = {
  issuer: "https://issuer.example/project",
  resourceUrl: "https://shop.example/api",
  resourceMetadataUrl: "https://shop.example/.well-known/oauth-protected-resource/api",
  scopes: ["orders:read"],
};
const issuer = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwksUri = "https://issuer.example/keys";
const documents = {
  [`${options.issuer}/.well-known/oauth-authorization-server`]: { issuer: options.issuer, jwks_uri: jwksUri },
  [jwksUri]: { keys: [{ ...issuer.publicKey.export({ format: "jwk" }), kid: "k1" }] },
};

let fetched = 0;
let down = false;
globalThis.fetch = async (url) => {
  fetched += 1;
  return down ? new Response(null, { status: 500 }) : Response.json(documents[url]);
};

const claims = () => ({
  iss: options.issuer,
  aud: options.resourceUrl,
  exp: Math.floor(Date.now() / 1000) + 300,
  token_type: "access_token",
  sub: "user-1",
  azp: "agent-1",
  scope: "orders:read",
});

function jwt(header, extra) {
  const body = [header, { ...claims(), ...extra }].map((v) => Buffer.from(JSON.stringify(v)).toString("base64url")).join(".");
  return `${body}.${sign("sha256", Buffer.from(body), issuer.privateKey).toString("base64url")}`;
}

const verify = (authorization, over) =>
  verifyAccessToken(
    new Request(`${options.resourceUrl}/orders`, { headers: authorization ? { authorization } : {} }),
    { ...options, ...over },
  );

const token = jwt({ alg: "RS256", kid: "k1" });

test("a good token names the agent, user and scopes, and its keys are cached", async () => {
  const expected = { status: "verified", agent: "agent-1", user: "user-1", scopes: ["orders:read"] };
  assert.deepEqual(await verify(`Bearer ${token}`), expected);
  assert.deepEqual(await verify(`Bearer ${token}`), expected);
  assert.equal(fetched, 2);
});

test("no token is signed out, and the challenge carries no error code", async () => {
  assert.equal((await verify()).status, "signed-out");
  assert.equal((await verify("Basic dXNlcjpwYXNz")).status, "signed-out");
  const response = tokenChallenge(options);
  assert.equal(response.status, 401);
  assert.match(response.headers.get("www-authenticate"), /^Bearer resource_metadata="[^"]+", scope="orders:read", DPoP /);
  assert.doesNotMatch(response.headers.get("www-authenticate"), /error=/);
});

test("a broken credential is refused, not signed out", async () => {
  for (const header of ["Bearer", "DPoP ", "Bearer a b", jwt({ alg: "RS256", kid: "k1", crit: ["x"] })]) {
    const result = await verify(header.includes(".") ? `Bearer ${header}` : header);
    assert.equal(result.status, "refused", header);
    assert.equal(result.response.status, 401, header);
  }
});

test("the DPoP scheme is only for bound tokens", async () => {
  const result = await verify(`DPoP ${token}`);
  assert.equal(result.status, "refused");
  assert.match(result.response.headers.get("www-authenticate"), /^DPoP error="invalid_token".*algs="/);
});

test("keys that cannot be read are a 503, not a bad token", async () => {
  down = true;
  const result = await verify(`Bearer ${token}`, { issuer: "https://down.example/project" });
  assert.equal(result.status, "refused");
  assert.equal(result.response.status, 503);
  down = false;
});

test("a failed refresh keeps known keys, and an unknown kid stays unverifiable", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  t.mock.timers.tick(61_000);
  down = true;
  assert.equal((await verify(`Bearer ${jwt({ alg: "RS256", kid: "rotated" })}`)).response.status, 503);
  assert.equal((await verify(`Bearer ${token}`)).status, "verified");
  down = false;
  assert.equal((await verify(`Bearer ${jwt({ alg: "RS256", kid: "rotated" })}`)).response.status, 503);
});

test("a header that cannot be printed is a bad token, not an outage", async () => {
  const result = await verify(`Bearer ${jwt({ alg: { toString: 1, valueOf: 1 }, kid: "k1" })}`);
  assert.equal(result.response.status, 401);
});

test("a proof's htu is compared normalized, without its query", async () => {
  const proofKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { crv, kty, x, y } = proofKey.publicKey.export({ format: "jwk" });
  const hash = (text) => createHash("sha256").update(text).digest("base64url");
  const bound = jwt({ alg: "RS256", kid: "k1" }, { cnf: { jkt: hash(JSON.stringify({ crv, kty, x, y })) } });
  const body = [
    { typ: "dpop+jwt", alg: "ES256", jwk: { crv, kty, x, y } },
    {
      htm: "GET",
      htu: "https://SHOP.example:443/api/orders?page=2",
      iat: Math.floor(Date.now() / 1000),
      jti: "1",
      ath: hash(bound),
    },
  ].map((v) => Buffer.from(JSON.stringify(v)).toString("base64url")).join(".");
  const signature = sign("sha256", Buffer.from(body), { key: proofKey.privateKey, dsaEncoding: "ieee-p1363" });
  const request = new Request(`${options.resourceUrl}/orders`, {
    headers: { authorization: `DPoP ${bound}`, dpop: `${body}.${signature.toString("base64url")}` },
  });
  assert.equal((await verifyAccessToken(request, options)).status, "verified");
});
