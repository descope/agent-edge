import {
  asNumber,
  asString,
  ALG_NAMES,
  isAlg,
  isOtherCredential,
  isRecord,
  jwkThumbprint,
  parseJwt,
  presentedToken,
  sha256Base64url,
  verifyJwtSignature,
  type Jwk,
} from "./jwt.js";
import { fetchJson as defaultFetchJson, type JsonFetcher } from "./fetchJson.js";

export interface Issuer {
  /** Your Descope authorization server, exactly as tokens name it in `iss`. */
  issuer: string;
  /** The resource identifier tokens carry in `aud`. */
  resourceUrl: string;
}

/**
 * Access token validation at the edge.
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
  reason: string;
  /** How to challenge a refused token. */
  scheme?: "Bearer" | "DPoP";
  error?: "invalid_token" | "invalid_dpop_proof";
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
  config: Issuer,
  fetchJson: JsonFetcher,
  now: number = Math.floor(Date.now() / 1000),
): Promise<TokenResult> {
  const presented = presentedToken(request);
  if (!presented) {
    const header = request.headers.get("authorization");
    if (!header || isOtherCredential(header)) return NO_TOKEN;
    return invalid("the Authorization header is not one usable credential");
  }

  try {
    const result = await validate(request, config, fetchJson, presented, now);
    return result.status === "invalid" ? { scheme: presented.scheme, ...result } : result;
  } catch (error) {
    // The real error is logged, not returned: the reason travels back to the caller in
    // error_description, and an upstream host, port or stack trace is not the caller's.
    console.error(JSON.stringify({ event: "token_validation_error", error: String(error) }));
    return unavailable("the issuer's keys could not be checked");
  }
}

async function validate(
  request: Request,
  config: Issuer,
  fetchJson: JsonFetcher,
  { scheme, token }: { scheme: "Bearer" | "DPoP"; token: string },
  now: number,
): Promise<TokenResult> {
  const jwt = parseJwt(token);
  if (!jwt) return invalid("access token is not a JWT");

  const alg = jwt.header.alg;
  if (!isAlg(alg)) return invalid(`unsupported alg ${asString(alg) ?? ""}`);

  const key = await issuerKey(config, fetchJson, asString(jwt.header.kid));
  if ("reason" in key) return key.unavailable ? unavailable(key.reason) : invalid(key.reason);

  if (!(await verifyJwtSignature(jwt, key.jwk, alg))) {
    return invalid("signature does not verify against the issuer's keys");
  }

  if (asString(jwt.claims.iss) !== config.issuer) {
    return invalid("iss is not this site's issuer");
  }

  // RFC 9068: aud is the resource the token is for, and may be a string or an array.
  const audience = Array.isArray(jwt.claims.aud)
    ? jwt.claims.aud.filter((value): value is string => typeof value === "string")
    : [asString(jwt.claims.aud)].filter((value): value is string => value !== undefined);
  if (!audience.includes(config.resourceUrl)) {
    return invalid(`aud does not include ${config.resourceUrl}`);
  }

  // Descope signs ID and refresh tokens with the same keys, and either can name this audience.
  if (jwt.claims.token_type !== "access_token") return invalid("not an access token");

  const exp = asNumber(jwt.claims.exp);
  if (exp === undefined) return invalid("exp is missing");
  if (exp <= now) return invalid("token has expired");
  const nbf = jwt.claims.nbf;
  if (nbf !== undefined && !((asNumber(nbf) ?? Infinity) <= now)) return invalid("token is not valid yet");

  // RFC 9449: a bound token is only accepted under the DPoP scheme with a proof from its
  // key, and the DPoP scheme is only accepted for a bound token.
  if (jwt.claims.cnf !== undefined || scheme === "DPoP") {
    if (scheme !== "DPoP") {
      return { ...invalid("token is DPoP-bound but was sent as Bearer"), scheme: "DPoP" };
    }
    const jkt = isRecord(jwt.claims.cnf) ? asString(jwt.claims.cnf.jkt) : undefined;
    if (!jkt) return invalid("token is not bound to a DPoP key");
    const proof = await verifyDpopProof(request, token, jkt, now);
    if (proof) return { ...invalid(proof.reason), error: "invalid_dpop_proof" };
  }

  const scope = asString(jwt.claims.scope);
  // Device and authorization code tokens name the agent in azp.
  const clientId = asString(jwt.claims.client_id) ?? asString(jwt.claims.azp);
  return {
    status: "valid",
    subject: asString(jwt.claims.sub),
    scopes: scope ? scope.split(" ").filter(Boolean) : [],
    ...(clientId === undefined ? {} : { clientId }),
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
  if (!isAlg(alg)) return { reason: `DPoP proof uses unsupported alg ${asString(alg) ?? ""}` };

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
  // RFC 9449 section 4.3: compare normalized, ignoring query and fragment.
  const htu = asString(proof.claims.htu);
  const target = htu && URL.canParse(htu) ? new URL(htu) : undefined;
  if (!target || `${target.origin}${target.pathname}` !== `${url.origin}${url.pathname}`) {
    return { reason: "DPoP proof htu does not match" };
  }

  const iat = asNumber(proof.claims.iat);
  if (iat === undefined) return { reason: "DPoP proof has no iat" };
  if (Math.abs(now - iat) > PROOF_WINDOW_SECONDS) return { reason: "DPoP proof iat is outside the window" };

  // RFC 9449 section 11.1 also asks a resource server to remember the jti for the window
  // above, so a captured proof cannot be played again. That needs storage shared across
  // the edge — the cache here is per-colo, which would catch some replays and quietly miss
  // others, and reads worse than not claiming it. So this checks the jti is present and
  // replay protection is the origin's, for as long as the window allows (up to two minutes), for the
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
  config: Issuer,
  fetchJson: JsonFetcher,
  kid: string | undefined,
): Promise<KeyLookup> {
  // Descope serves an inbound app's metadata under the issuer path, which is where RFC 8414
  // readers that append rather than insert will look for it too.
  const metadataAt = `${config.issuer.replace(/\/$/, "")}/.well-known/oauth-authorization-server`;
  let metadata = await fetchJson(metadataAt);
  // A bad answer may be cached; read it again before giving up.
  if (!isRecord(metadata) || asString(metadata.issuer) !== config.issuer || !asString(metadata.jwks_uri)) {
    metadata = await fetchJson(metadataAt, { refresh: true });
  }
  // Everything down to the key set describes the issuer, not the token. A document that is
  // missing, truncated or not JSON says the issuer is having a bad day; it says nothing
  // about whoever is holding this token.
  if (!isRecord(metadata)) return { reason: "issuer metadata is not readable", unavailable: true };
  if (asString(metadata.issuer) !== config.issuer) {
    return { reason: "issuer metadata names a different issuer", unavailable: true };
  }

  const jwksUri = asString(metadata.jwks_uri);
  if (!jwksUri) return { reason: "issuer metadata has no jwks_uri", unavailable: true };
  if (!jwksUri.startsWith("https://")) return { reason: "jwks_uri is not HTTPS", unavailable: true };

  const found = await keyFrom(await fetchJson(jwksUri), kid);
  if ("jwk" in found) return found;

  // A kid the cached set doesn't have is what a key rotation looks like from here, and the
  // cache holds a key set for five minutes. Without this, every correctly signed token minted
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
  if (keys.length === 0) return { reason: "the issuer's key set is empty", unavailable: true };
  const jwk = kid ? keys.find((key) => key.kid === kid) : undefined;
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
 * thing that makes an agent's failure diagnosable at all. It is only
 * ever a reason this package wrote, and it is quoted on the way into the header.
 */
export function invalidTokenResponse(token: TokenResult, metadataUrl: string, scopes: string[]): Response {
  const scheme = token.scheme ?? "Bearer";
  const error = token.error ?? "invalid_token";
  const parts = [
    `${scheme} error="${error}"`,
    `error_description="${quoted(token.reason)}"`,
    `resource_metadata="${quoted(metadataUrl)}"`,
  ];
  if (scheme === "DPoP") parts.push(`algs="${ALG_NAMES}"`);
  if (scopes.length > 0) parts.push(`scope="${quoted(scopes.join(" "))}"`);
  return Response.json(
    { error, error_description: token.reason },
    { status: 401, headers: { "www-authenticate": parts.join(", "), "cache-control": "no-store" } },
  );
}

/** The 401 for a request that needs a token and carries none: no error code (section 7). */
export function tokenChallenge(options: { resourceMetadataUrl: string; scopes?: string[] }): Response {
  const scope = options.scopes?.length ? `, scope="${quoted(options.scopes.join(" "))}"` : "";
  const resource = `resource_metadata="${quoted(options.resourceMetadataUrl)}"${scope}`;
  return new Response(null, {
    status: 401,
    headers: { "www-authenticate": `Bearer ${resource}, DPoP ${resource}, algs="${ALG_NAMES}"`, "cache-control": "no-store" },
  });
}

/**
 * A value safe to put between the quotes of an auth-param (RFC 7230 section 3.2.6).
 *
 * Two separate hazards. Anything outside printable ASCII cannot go in a header at all —
 * setting one throws — so it is flattened. And `"` or `\` would end the quoted string
 * early, so that a parser reads the parameters after it as part of this one: a reason that
 * quotes back something the caller chose is enough to swallow `resource_metadata`.
 */
function quoted(value: string): string {
  return value.replace(/[^ -~]+/g, " ").replace(/[\\"]/g, "'");
}

export interface VerifyOptions extends Issuer {
  /** Where this resource's RFC 9728 metadata is served, named in refusals. */
  resourceMetadataUrl: string;
  scopes?: string[];
  /** Reads the issuer's metadata and keys. The default caches in memory. */
  fetchJson?: JsonFetcher;
}

export type Verification =
  | { status: "verified"; agent?: string; user?: string; scopes: string[] }
  | { status: "signed-out" }
  | { status: "refused"; reason: string; response: Response };

/**
 * Checks the access token and DPoP proof on a request. `request.url` must be the public URL
 * the agent called, or a DPoP proof will not match it.
 */
export async function verifyAccessToken(request: Request, options: VerifyOptions): Promise<Verification> {
  const result = await validateAccessToken(request, options, options.fetchJson ?? defaultFetchJson);
  switch (result.status) {
    case "none":
      return { status: "signed-out" };
    case "valid":
      return { status: "verified", agent: result.clientId, user: result.subject, scopes: result.scopes ?? [] };
    case "unavailable": {
      const response = new Response(null, { status: 503, headers: { "cache-control": "no-store" } });
      return { status: "refused", reason: result.reason, response };
    }
    default: {
      const response = invalidTokenResponse(result, options.resourceMetadataUrl, options.scopes ?? []);
      return { status: "refused", reason: result.reason, response };
    }
  }
}
