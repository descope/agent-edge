import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { loadConfig } from "../src/config";
import { checkAccessToken } from "../src/token";

const config = loadConfig({
  DESCOPE_ISSUER: "https://issuer.example/project",
  RESOURCE_URL: "https://shop.example/api",
  DESCOPE_JWKS_URL: "https://issuer.example/keys",
});
const target = config.resourceUrl + "/orders";
const issuer = generateKeyPairSync("rsa", { modulusLength: 2048 });
const client = generateKeyPairSync("ec", { namedCurve: "P-256" });
const publicKey = client.publicKey.export({ format: "jwk" });
const { crv, kty, x, y } = publicKey;
const hash = (s: string) => createHash("sha256").update(s).digest("base64url");
const jkt = hash(JSON.stringify({ crv, kty, x, y }));
const now = Math.floor(Date.now() / 1000);
const claims = { iss: config.issuer, aud: [config.resourceUrl], exp: now + 300, token_type: "access_token" };
const issuerHeader = { alg: "RS256", kid: "project" };
const proofHeader = { typ: "dpop+jwt", alg: "ES256", jwk: publicKey };

function jwt(header, payload, key = issuer.privateKey) {
  const body = [header, payload].map(v => Buffer.from(JSON.stringify(v)).toString("base64url")).join(".");
  return body + "." + sign("sha256", Buffer.from(body), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
}

function check(authorization: string, proof?: string) {
  const headers = new Headers({ authorization });
  if (proof) headers.set("dpop", proof);
  return checkAccessToken(new Request(target + "?page=2", { headers }), config, async url => {
    assert.equal(url, config.jwksUrl);
    return { keys: [{ ...issuer.publicKey.export({ format: "jwk" }), kid: "project" }] };
  });
}

test("Bearer verifies the issuer key, issuer, resource, and expiry", async () => {
  assert.equal(await check("Bearer " + jwt(issuerHeader, claims)), null);
  for (const change of [{ iss: target }, { aud: target }, { exp: now }, { exp: undefined }, { nbf: now + 60 }, { token_type: "refresh_token" }, { token_type: undefined }]) {
    assert.equal((await check("Bearer " + jwt(issuerHeader, { ...claims, ...change })))?.status, 401);
  }
  assert.equal((await check("Bearer " + jwt({ ...issuerHeader, kid: "other" }, claims)))?.status, 401);
  const wrong = generateKeyPairSync("rsa", { modulusLength: 2048 });
  assert.equal((await check("Bearer " + jwt(issuerHeader, claims, wrong.privateKey)))?.status, 401);
});

test("bound tokens require a fresh signed proof for the key, token, method and public URL", async () => {
  const token = jwt(issuerHeader, { ...claims, cnf: { jkt } });
  const proof = { jti: "proof-id", iat: now, htm: "GET", htu: target, ath: hash(token) };
  const signed = jwt(proofHeader, proof, client.privateKey);
  assert.equal(await check("DPoP " + token, signed), null);
  assert.equal((await check("Bearer " + token, signed))?.status, 401);
  assert.equal((await check("DPoP " + token))?.status, 401);
  assert.equal((await check("DPoP " + jwt(issuerHeader, claims), signed))?.status, 401);
  const other = jwt(issuerHeader, { ...claims, cnf: { jkt: "different" } });
  assert.equal((await check("DPoP " + other, jwt(proofHeader, { ...proof, ath: hash(other) }, client.privateKey)))?.status, 401);
  for (const change of [{ htu: target + "/2" }, { htm: "POST" }, { ath: "" }, { iat: now - 90 }, { jti: "" }]) {
    const response = await check("DPoP " + token, jwt(proofHeader, { ...proof, ...change }, client.privateKey));
    assert.equal(response?.status, 401);
    assert.match(response.headers.get("www-authenticate")!, /^DPoP .*invalid_dpop_proof/);
  }
});
