import type { JsonFetcher } from "./agentDetection";
import { tokenChallenge } from "./challenge";
import { pathMatches, type Config } from "./config";
import { metadataUrl } from "./discovery";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function requireValid(condition: unknown): asserts condition {
  if (!condition) throw new Error("Invalid credential");
}

function decode(part: string) {
  requireValid(/^[A-Za-z0-9_-]+$/.test(part));
  return Uint8Array.from(atob(part.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
}

function object(value: unknown): Record<string, unknown> {
  requireValid(value && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}

function parse(jwt: string) {
  const parts = jwt.split(".");
  requireValid(parts.length === 3);
  const header = object(JSON.parse(decoder.decode(decode(parts[0]))));
  requireValid(header.crit === undefined && header.b64 === undefined);
  return {
    header,
    claims: object(JSON.parse(decoder.decode(decode(parts[1])))),
    data: encoder.encode(parts[0] + "." + parts[1]),
    signature: decode(parts[2]),
  };
}

async function verify(jwt: ReturnType<typeof parse>, jwk: JsonWebKey) {
  const alg = jwt.header.alg;
  requireValid(!["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some(field => field in jwk));
  requireValid(jwk.alg === undefined || jwk.alg === alg);
  requireValid(jwk.use === undefined || jwk.use === "sig");
  const ec = alg === "ES256" && jwk.kty === "EC" && jwk.crv === "P-256";
  requireValid(ec || (alg === "RS256" && jwk.kty === "RSA"));
  const algorithm = ec ? { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" }
    : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("jwk", jwk, algorithm, false, ["verify"]);
  requireValid(await crypto.subtle.verify(algorithm, key, jwt.signature, jwt.data));
}

async function digest(value: string) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(hash))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function checkProof(request: Request, token: string, thumbprint: unknown, now: number) {
  const proof = parse(request.headers.get("dpop") ?? "");
  requireValid(proof.header.typ === "dpop+jwt");
  const jwk = object(proof.header.jwk) as unknown as JsonWebKey;
  await verify(proof, jwk);
  const { crv, e, kty, n, x, y } = jwk;
  const members = kty === "EC" ? { crv, kty, x, y } : { e, kty, n };
  requireValid(await digest(JSON.stringify(members)) === thumbprint);
  const url = new URL(request.url);
  url.search = "";
  url.hash = "";
  const { ath, htm, htu, iat, jti } = proof.claims;
  requireValid(htm === request.method && htu === url.href && ath === await digest(token));
  requireValid(typeof jti === "string" && jti.length > 0);
  requireValid(typeof iat === "number" && Math.abs(now - iat) <= 60);
}

export function guardsPath(pathname: string, patterns: string[]) {
  const lowered = patterns.map(pattern => pattern.toLowerCase());
  // Origins differ on whether they drop `;params` before or after decoding, so check both.
  return pathMatches(pathname, patterns) ||
    [pathname, pathname.replace(/;[^/]*/g, "")].some(spelling => reaches(spelling, lowered));
}

function reaches(pathname: string, lowered: string[]) {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return true;
  }
  // Some origins read `\` as `/` and drop `;params`, as Tomcat and Spring do.
  const path = decoded.replace(/\\/g, "/").replace(/;[^/]*/g, "").replace(/\/+/g, "/")
    .replace(/(.)\/$/, "$1").toLowerCase();
  if (/\/\.\.?(\/|$)/.test(path)) return true;
  return pathMatches(path, lowered) || pathMatches(path + "/", lowered);
}

export async function checkAccessToken(request: Request, config: Config, fetchJson: JsonFetcher) {
  const metadata = metadataUrl(config);
  const auth = request.headers.get("authorization");
  if (!auth) return tokenChallenge("Bearer", metadata);
  const scheme = /^DPoP\b/i.test(auth) ? "DPoP" : "Bearer";
  try {
    const match = /^(Bearer|DPoP) +([^\s,]+)$/i.exec(auth);
    requireValid(match);
    const token = parse(match[2]);
    const kid = token.header.kid;
    requireValid(typeof kid === "string" && kid.length > 0);
    requireValid(config.jwksUrl && new URL(config.jwksUrl).protocol === "https:");
    let directory: unknown;
    try {
      directory = await fetchJson(config.jwksUrl);
    } catch (error) {
      console.error(JSON.stringify({ event: "jwks_fetch_error", error: String(error) }));
      return new Response(null, { status: 503, headers: { "cache-control": "no-store" } });
    }
    const { keys } = object(directory);
    requireValid(Array.isArray(keys));
    const key = keys.find(key => key?.kid === kid);
    requireValid(key);
    await verify(token, key);
    const now = Math.floor(Date.now() / 1000);
    const { iss, aud, exp, nbf, cnf, token_type } = token.claims;
    requireValid(iss === config.issuer && typeof exp === "number" && Number.isFinite(exp) && exp > now);
    requireValid(nbf === undefined || (typeof nbf === "number" && nbf <= now));
    requireValid(aud === config.resourceUrl || (Array.isArray(aud) && aud.includes(config.resourceUrl)));
    if (cnf !== undefined || scheme === "DPoP" || token_type === "DPoP") {
      if (scheme !== "DPoP") return tokenChallenge("DPoP", metadata, "invalid_token");
      const { jkt } = object(cnf);
      requireValid(typeof jkt === "string");
      try {
        await checkProof(request, match[2], jkt, now);
      } catch {
        return tokenChallenge("DPoP", metadata, "invalid_dpop_proof");
      }
    }
    return null;
  } catch {
    return tokenChallenge(scheme, metadata, "invalid_token");
  }
}
