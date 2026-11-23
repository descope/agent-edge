import { quoted } from "./challenge";
import {
  asNumber,
  asString,
  isAlg,
  isRecord,
  jwkThumbprint,
  parseJwt,
  presentedToken,
  sha256Base64url,
  verifyJwtSignature,
  type JsonFetcher,
  type Jwk,
} from "./jwt";

/** What validation needs to know about the site: who issues tokens, and what they are for. */
export interface TokenAudience {
  issuer: string;
  resource: string;
}

/**
 * Access token validation at the edge.
 *
 * Until now the worker decorated a 401 the origin produced. It could not produce one,
 * which means it could not tell a forged token from a valid one, and could not answer a
 * request itself — so section 7's challenges, and anything that needs to know who is
 * calling before the origin does, were out of reach.
 *
 * The origin still validates. This does not replace that, and must not: an edge that says
 * "trust me, I checked" is only as good as the path between it and the origin.
 */

/**
 * `invalid` is a token this worker checked and refused. `unavailable` is a token it could
 * not check, because the issuer's metadata or keys could not be read. The two must not be
 * confused: answering `invalid_token` to an outage tells a well-behaved agent its token is
 * bad, so it discards a token that was fine and re-authenticates against the issuer that
 * is already failing. A forged token is enough to trigger the fetch, so the confusion is
 * reachable on purpose.
 */
export type TokenStatus = "valid" | "invalid" | "unavailable" | "none";

export interface TokenResult {
  status: TokenStatus;
  /** The token's subject. Only set when the token verified. */
  subject?: string;
  /** The scopes the token carries. Only set when the token verified. */
  scopes?: string[];
  /** The client the token was issued to, when it names one. */
  clientId?: string;
  /** The subject's email, when the token carries one. What CIBA needs as a login_hint. */
  email?: string;
  reason: string;
}

const NO_TOKEN: TokenResult = { status: "none", reason: "no access token" };

/** RFC 9449 section 11.1 suggests a short window for a proof's `iat`. */
const PROOF_WINDOW_SECONDS = 60;

/**
 * Verifies the access token a request presents against the configured issuer and resource.
 *
 * A DPoP-bound token is only ever reported valid with a proof that verifies. Binding that
 * the worker does not check is binding the worker cannot claim — and an unverified
 * identity passed to the origin is worse than no identity at all, because it looks
 * trustworthy.
 *
 * Never throws: a bad token is a refusal with a reason.
 */
export async function validateAccessToken(
  request: Request,
  audience: TokenAudience,
  fetchJson: JsonFetcher,
  now: number = Math.floor(Date.now() / 1000),
): Promise<TokenResult> {
  const presented = presentedToken(request);
  if (!presented) return NO_TOKEN;

  try {
    return await validate(request, audience, fetchJson, presented.token, now);
  } catch (error) {
    // The real error is logged, not returned: the reason travels back to the caller in
    // error_description, and an upstream host, port or stack trace is not the caller's.
    console.error(JSON.stringify({ event: "token_validation_error", error: String(error) }));
    return unavailable("the issuer's keys could not be checked");
  }
}

async function validate(
  request: Request,
  audience: TokenAudience,
  fetchJson: JsonFetcher,
  token: string,
  now: number,
): Promise<TokenResult> {
  const jwt = parseJwt(token);
  if (!jwt) return invalid("access token is not a JWT");

  const alg = jwt.header.alg;
  if (!isAlg(alg)) return invalid(`unsupported alg ${String(alg)}`);

  const key = await issuerKey(audience, fetchJson, asString(jwt.header.kid));
  if ("reason" in key) return key.unavailable ? unavailable(key.reason) : invalid(key.reason);

  if (!(await verifyJwtSignature(jwt, key.jwk, alg))) {
    return invalid("signature does not verify against the issuer's keys");
  }

  if (asString(jwt.claims.iss) !== audience.issuer) {
    return invalid("iss is not this site's issuer");
  }

  // RFC 9068: aud is the resource the token is for, and may be a string or an array.
  const audiences = Array.isArray(jwt.claims.aud)
    ? jwt.claims.aud.filter((value): value is string => typeof value === "string")
    : [asString(jwt.claims.aud)].filter((value): value is string => value !== undefined);
  if (!audiences.includes(audience.resource)) {
    return invalid(`aud does not include ${audience.resource}`);
  }

  const exp = asNumber(jwt.claims.exp);
  if (exp === undefined) return invalid("exp is missing");
  if (exp <= now) return invalid("token has expired");
  const nbf = asNumber(jwt.claims.nbf);
  if (nbf !== undefined && nbf > now) return invalid("token is not valid yet");

  // RFC 9449 section 6.1: a bound token names its key's thumbprint in cnf.jkt. The binding
  // is only worth anything if the proof is checked, so a bound token without one is refused
  // rather than quietly treated as a bearer token.
  const cnf = isRecord(jwt.claims.cnf) ? jwt.claims.cnf : undefined;
  const jkt = cnf ? asString(cnf.jkt) : undefined;
  if (jkt) {
    const proof = await verifyDpopProof(request, token, jkt, now);
    if (proof) return invalid(proof.reason);
  }

  const scope = asString(jwt.claims.scope);
  return {
    status: "valid",
    subject: asString(jwt.claims.sub),
    scopes: scope ? scope.split(" ").filter(Boolean) : [],
    ...(asString(jwt.claims.client_id) === undefined ? {} : { clientId: asString(jwt.claims.client_id)! }),
    ...(asString(jwt.claims.email) === undefined ? {} : { email: asString(jwt.claims.email)! }),
    reason: "access token verified",
  };
}

/** Returns a refusal, or undefined when the proof is good. */
async function verifyDpopProof(
  request: Request,
  token: string,
  jkt: string,
  now: number,
): Promise<{ reason: string } | undefined> {
  const header = request.headers.get("dpop");
  if (!header) return { reason: "token is DPoP-bound but the request carries no proof" };

  const proof = parseJwt(header);
  if (!proof) return { reason: "DPoP proof is not a JWT" };
  if (proof.header.typ !== "dpop+jwt") return { reason: "DPoP proof typ is not dpop+jwt" };

  const alg = proof.header.alg;
  if (!isAlg(alg)) return { reason: `DPoP proof uses unsupported alg ${String(alg)}` };

  const jwk = isRecord(proof.header.jwk) ? (proof.header.jwk as Jwk) : undefined;
  if (!jwk) return { reason: "DPoP proof header carries no jwk" };
  if ("d" in jwk) return { reason: "DPoP proof jwk carries private key material" };

  if (!(await verifyJwtSignature(proof, jwk, alg))) {
    return { reason: "DPoP proof signature does not verify" };
  }

  // The binding itself: the key that signed the proof must be the one the token names.
  if ((await jwkThumbprint(jwk)) !== jkt) {
    return { reason: "DPoP proof key does not match the token's cnf.jkt" };
  }

  const url = new URL(request.url);
  if (asString(proof.claims.htm) !== request.method) return { reason: "DPoP proof htm does not match" };
  if (asString(proof.claims.htu) !== `${url.origin}${url.pathname}`) {
    return { reason: "DPoP proof htu does not match" };
  }

  const iat = asNumber(proof.claims.iat);
  if (iat === undefined) return { reason: "DPoP proof has no iat" };
  if (Math.abs(now - iat) > PROOF_WINDOW_SECONDS) return { reason: "DPoP proof iat is outside the window" };

  // RFC 9449 section 11.1 also asks a resource server to remember the jti for the window
  // above, so a captured proof cannot be played again. That needs storage shared across
  // the edge — the cache here is per-colo, which would catch some replays and quietly miss
  // others, and reads worse than not claiming it. So this checks the jti is present and
  // replay protection is the origin's, within the 60 seconds the window allows, for the
  // one method and URL the proof is bound to. See the README.
  if (!asString(proof.claims.jti)) return { reason: "DPoP proof has no jti" };

  // RFC 9449 section 4.3: on a request carrying a token, the proof covers it.
  const ath = asString(proof.claims.ath);
  if (!ath) return { reason: "DPoP proof has no ath" };
  if (ath !== (await sha256Base64url(token))) return { reason: "DPoP proof ath does not match the token" };

  return undefined;
}

type KeyLookup = { jwk: Jwk } | { reason: string; unavailable?: true };

async function issuerKey(
  audience: TokenAudience,
  fetchJson: JsonFetcher,
  kid: string | undefined,
): Promise<KeyLookup> {
  // Descope serves an inbound app's metadata under the issuer path, which is where RFC 8414
  // readers that append rather than insert will look for it too.
  const metadata = await fetchJson(`${audience.issuer.replace(/\/$/, "")}/.well-known/oauth-authorization-server`);
  // Everything down to the key set describes the issuer, not the token. A document that is
  // missing, truncated or not JSON says the issuer is having a bad day; it says nothing
  // about whoever is holding this token.
  if (!isRecord(metadata)) return { reason: "issuer metadata is not readable", unavailable: true };
  if (asString(metadata.issuer) !== audience.issuer) {
    return { reason: "issuer metadata names a different issuer", unavailable: true };
  }

  const jwksUri = asString(metadata.jwks_uri);
  if (!jwksUri) return { reason: "issuer metadata has no jwks_uri", unavailable: true };
  if (!jwksUri.startsWith("https://")) return { reason: "jwks_uri is not HTTPS", unavailable: true };

  const found = await keyFrom(await fetchJson(jwksUri), kid);
  if ("jwk" in found) return found;

  // A kid the cached set doesn't have is what a key rotation looks like from here, and the
  // cache holds a key set for an hour. Without this, every correctly signed token minted
  // after a rotation is refused until the entry expires — the agent is told a good token is
  // bad and goes off to get another one, which will be signed with the same new key. Ask
  // once for the current set; the fetcher rate-limits this so forged kids cannot drive it.
  if (!kid) return found;
  const refreshed = await keyFrom(await fetchJson(jwksUri, { refresh: true }), kid);
  return refreshed;
}

function keyFrom(keySet: unknown, kid: string | undefined): KeyLookup {
  if (!isRecord(keySet) || !Array.isArray(keySet.keys)) {
    return { reason: "the issuer's key set is not readable", unavailable: true };
  }
  const keys = keySet.keys.filter(isRecord);
  // A key set with one key and a token with no kid is unambiguous; anything else needs one.
  const jwk = kid ? keys.find((key) => key.kid === kid) : keys.length === 1 ? keys[0] : undefined;
  if (!jwk) return { reason: kid ? "no key in the issuer's JWKS matches kid" : "token has no kid" };
  return { jwk };
}

function invalid(reason: string): TokenResult {
  return { status: "invalid", reason };
}

function unavailable(reason: string): TokenResult {
  return { status: "unavailable", reason };
}

/**
 * A token the worker checked and refused. RFC 6750 section 3.1 calls this `invalid_token`
 * with a 401, and section 7 of the Poppy spec adds the resource metadata and the scopes, so
 * an agent can tell "your token is wrong" from "you need more than it carries".
 *
 * The description is the reason, which names the check that failed. That is a deliberate
 * trade: it tells anyone holding a forged token which claim disagreed, and it is the only
 * thing that makes an agent's failure diagnosable at all. The same trade, with the same
 * reasoning, is already made by AGENT_DEBUG_REFUSALS in the Northbound sample. It is only
 * ever a reason this worker wrote, and it is quoted on the way into the header.
 */
export function invalidTokenResponse(token: TokenResult, metadataUrl: string, scopes: string[]): Response {
  const parts = [
    'Bearer error="invalid_token"',
    `error_description="${quoted(token.reason)}"`,
    `resource_metadata="${quoted(metadataUrl)}"`,
  ];
  if (scopes.length > 0) parts.push(`scope="${quoted(scopes.join(" "))}"`);
  return Response.json(
    { error: "invalid_token", error_description: token.reason },
    { status: 401, headers: { "www-authenticate": parts.join(", "), "cache-control": "no-store" } },
  );
}
