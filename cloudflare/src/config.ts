export interface Env {
  MODE?: string;
  SITE_NAME?: string;
  DESCOPE_ISSUER: string;
  /** The agent front door. Optional. */
  FRONT_DOOR_URL?: string;
  RESOURCE_URL: string;
  /** The organization's domain in the Poppy document. Defaults to the RESOURCE_URL host. */
  SITE_DOMAIN?: string;
  SCOPES_SUPPORTED?: string;
  /** Scopes the Poppy document asks agents to request in the device flow. Defaults to openid. */
  POPPY_SCOPES?: string;
  POPPY_SCOPE_HINTS?: string;
  /**
   * The APIs the Poppy document advertises, as a JSON array. Each entry needs a url, which may
   * be a path on your own site, and may carry a type (default "openapi") and a description:
   * [{"url": "/openapi.json", "description": "Browse and buy"}]
   */
  POPPY_APIS?: string;
  /**
   * Where agents get the site's task coverage (Poppy section 9): skills, excluded tasks and
   * feedback. A path on your own site, or an absolute https URL: "/poppy/tasks".
   */
  POPPY_TASKS_ENDPOINT?: string;
  SUPPORTED_VERSIONS?: string;
  AUTHORIZATION_DETAILS_TYPES?: string;
  LOGIN_PATHS?: string;
  BLOCKED_AGENT_PATHS?: string;
  AGENT_USER_AGENT_PATTERNS?: string;
  TRUST_CLOUDFLARE_VERIFIED_BOTS?: string;
  CLOUDFLARE_AGENT_BOT_CATEGORIES?: string;
  HINT_SIGNING_SECRET?: string;
  API_PATHS?: string;
  INJECT_LOGIN_HINT?: string;
  /**
   * Validate the access token on API paths and refuse a bad one at the edge, instead of
   * passing it to the origin and decorating whatever comes back. Off unless set to "true".
   */
  VALIDATE_ACCESS_TOKENS?: string;
  /** Local development only: forward to this origin instead of the request's host. */
  UPSTREAM_ORIGIN?: string;
  /** The cookie the front door sets once an agent is signed in. Defaults to DS. */
  AGENT_SESSION_COOKIE?: string;
}

/** The Poppy version this worker's own poppy.json follows. */
export const POPPY_VERSION = "1.0";

/**
 * Versions served beside the preferred one when SUPPORTED_VERSIONS says nothing (3.4).
 *
 * Pre-1.0, two versions are compatible only when major AND minor match, so an agent built
 * against 0.4 does not read a 1.0 document and ignore the parts it doesn't know — it refuses
 * the document and discovery stops. Moving the preferred version to 1.0 would therefore cut
 * those agents off, silently, on deploy. Keeping 0.4 at its own URL and linked from
 * poppy.json is what makes the bump safe, so it is the default rather than a setting someone
 * has to remember. Set SUPPORTED_VERSIONS to an empty string to serve 1.0 alone.
 */
export const PREVIOUS_POPPY_VERSIONS = ["0.4"];

export type Mode = "monitor" | "route";

/** One entry in the Poppy document's `auth.scope_hints` (4.7). */
export interface ScopeHint {
  changes: "none" | "reversible" | "irreversible";
  personal_data: boolean;
}

/** One entry in the Poppy document's `apis` list. */
export interface PoppyApi {
  type: string;
  url: string;
  description?: string;
}

export interface Config {
  mode: Mode;
  siteName: string;
  issuer: string;
  frontDoorUrl?: string;
  resourceUrl: string;
  siteDomain: string;
  scopes: string[];
  scopeDescriptions?: Record<string, string>;
  scopeHints?: Record<string, ScopeHint>;
  apis: PoppyApi[];
  /** The tasks endpoint as configured, a path or URL, resolved per request. */
  tasksEndpoint?: string;
  /** Older protocol versions served alongside the one poppy.json names (3.4). */
  supportedVersions: string[];
  authorizationDetailsTypes: string[];
  loginPaths: string[];
  blockedAgentPaths: string[];
  agentUserAgentPatterns: string[];
  trustCloudflareVerifiedBots: boolean;
  cloudflareAgentBotCategories: string[];
  hintSigningSecret?: string;
  apiPaths: string[];
  injectLoginHint: boolean;
  validateAccessTokens: boolean;
  upstreamOrigin?: string;
  agentSessionCookie: string;
}

function list(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

/**
 * The Poppy `tasks.endpoint`. Same bargain as POPPY_APIS: a value that isn't a URL or a path
 * costs the site that field, logged, and nothing else. Checked with a base here so that
 * resolving it against the requested origin later cannot throw. Section 3.1 requires HTTPS,
 * so an absolute URL on any other scheme is dropped too.
 */
function poppyTasksEndpoint(value: string | undefined): string | undefined {
  const endpoint = value?.trim();
  if (!endpoint) return undefined;
  const resolved = URL.canParse(endpoint, "https://site.invalid")
    ? new URL(endpoint, "https://site.invalid")
    : undefined;
  if (!resolved || resolved.protocol !== "https:") {
    console.error(JSON.stringify({
      event: "config_error",
      error: "POPPY_TASKS_ENDPOINT is not a path or an https URL",
    }));
    return undefined;
  }
  return endpoint;
}

/**
 * The Poppy `apis` list. It is JSON rather than a comma-separated list because each entry
 * carries a type, a URL and a description. A value that doesn't parse costs the site its API
 * advertisement and nothing else: the rest of the document is still worth serving, so the
 * problem is logged and the list is dropped.
 */
function poppyApis(value: string | undefined): PoppyApi[] {
  if (!value?.trim()) return [];
  const giveUp = (reason: string): PoppyApi[] => {
    console.error(JSON.stringify({ event: "config_error", error: `POPPY_APIS ${reason}` }));
    return [];
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return giveUp("is not valid JSON");
  }
  if (!Array.isArray(parsed)) return giveUp("is not a JSON array");
  return parsed.flatMap((entry) => {
    const { type, url, description } = (entry ?? {}) as Record<string, unknown>;
    // Checked here, with a base, so rendering the document later can resolve it without throwing.
    if (typeof url !== "string" || !URL.canParse(url, "https://site.invalid")) {
      giveUp(`entry ${JSON.stringify(entry)} has no usable url`);
      return [];
    }
    return [{
      type: typeof type === "string" && type ? type : "openapi",
      url,
      ...(typeof description === "string" && description ? { description } : {}),
    }];
  });
}

/**
 * A Poppy setting that is a JSON object. Shares POPPY_APIS's bargain: a value that doesn't
 * parse costs the document that one field and nothing else, because the rest of it is still
 * worth serving.
 */
function poppyObject(name: string, value: string | undefined): Record<string, unknown> | undefined {
  if (!value?.trim()) return undefined;
  const giveUp = (reason: string): undefined => {
    console.error(JSON.stringify({ event: "config_error", error: `${name} ${reason}` }));
    return undefined;
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return giveUp("is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return giveUp("is not a JSON object");
  }
  return parsed as Record<string, unknown>;
}

/**
 * `auth.scopes`: each scope mapped to the sentence a customer reads when they approve it
 * (4.7). Prose, so it has to be JSON rather than a comma-separated list.
 */
function poppyScopes(value: string | undefined): Record<string, string> | undefined {
  const parsed = poppyObject("POPPY_SCOPES", value);
  if (!parsed) return undefined;
  const scopes: Record<string, string> = {};
  for (const [scope, description] of Object.entries(parsed)) {
    if (typeof description === "string" && description) scopes[scope] = description;
  }
  return Object.keys(scopes).length ? scopes : undefined;
}

const CHANGES = ["none", "reversible", "irreversible"];

/**
 * `auth.scope_hints`: how consequential each scope is, so an agent can tell before it asks
 * (4.7). An entry missing either field, or naming a `changes` value the protocol doesn't
 * define, is dropped rather than passed through — a hint an agent can't read is worse than
 * no hint, because the whole point of it is to be relied on.
 */
function poppyScopeHints(value: string | undefined): Record<string, ScopeHint> | undefined {
  const parsed = poppyObject("POPPY_SCOPE_HINTS", value);
  if (!parsed) return undefined;
  const hints: Record<string, ScopeHint> = {};
  for (const [scope, hint] of Object.entries(parsed)) {
    const { changes, personal_data: personalData } = (hint ?? {}) as Record<string, unknown>;
    if (typeof changes === "string" && CHANGES.includes(changes) && typeof personalData === "boolean") {
      hints[scope] = { changes: changes as ScopeHint["changes"], personal_data: personalData };
    } else {
      console.error(JSON.stringify({
        event: "config_error",
        error: `POPPY_SCOPE_HINTS entry ${JSON.stringify(scope)} needs changes (${CHANGES.join("/")}) and personal_data`,
      }));
    }
  }
  return Object.keys(hints).length ? hints : undefined;
}

/**
 * Other protocol versions to serve beside the preferred one (3.4).
 *
 * Listing a version here serves it its own document at its own URL, and names it in
 * supported_versions, which is how the protocol lets agents move at their own pace instead
 * of being cut off by a version bump.
 *
 * SUPPORTED_VERSIONS ADDS, IT DOES NOT REPLACE. PREVIOUS_POPPY_VERSIONS is kept whatever
 * this names, so upgrading this worker doesn't drop the agents that were working a moment
 * ago — including on a site that had already listed a version of its own. Only an empty
 * string says "the preferred version only", and it is honoured as one.
 *
 * Entries must be major.minor, and must not repeat the version this worker publishes: a
 * document cannot be an alternative to itself.
 */
function supportedVersions(value: string | undefined, current: string): string[] {
  const out: string[] = [];
  // Added to, not replaced by, SUPPORTED_VERSIONS. Replacing them would put the cut-off
  // back behind the setting meant to prevent it: a site that already listed 0.3 would
  // upgrade and stop serving 0.4 without anyone changing a version anywhere.
  if (value?.trim() !== "") {
    for (const entry of PREVIOUS_POPPY_VERSIONS) {
      if (entry !== current) out.push(entry);
    }
  }
  for (const entry of list(value)) {
    if (!/^\d+\.\d+$/.test(entry) || entry === current) {
      console.error(JSON.stringify({
        event: "config_error",
        error: `SUPPORTED_VERSIONS entry ${JSON.stringify(entry)} is not another major.minor version`,
      }));
      continue;
    }
    if (!out.includes(entry)) out.push(entry);
  }
  return out;
}

function required(name: keyof Env, value: string | undefined): string {
  if (!value || value.includes("YOUR_PROJECT_ID")) {
    throw new Error(`Missing configuration: set ${name} in wrangler.toml`);
  }
  return value.replace(/\/+$/, "");
}

function requiredUrl(name: keyof Env, value: string | undefined): string {
  const url = required(name, value);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`Invalid configuration: ${name} must be an absolute URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Invalid configuration: ${name} must be an http(s) URL`);
  }
  return url;
}

export function loadConfig(env: Env): Config {
  return {
    mode: env.MODE === "route" ? "route" : "monitor",
    siteName: env.SITE_NAME ?? "This site",
    issuer: requiredUrl("DESCOPE_ISSUER", env.DESCOPE_ISSUER),
    frontDoorUrl: env.FRONT_DOOR_URL ? requiredUrl("FRONT_DOOR_URL", env.FRONT_DOOR_URL) : undefined,
    resourceUrl: requiredUrl("RESOURCE_URL", env.RESOURCE_URL),
    siteDomain: env.SITE_DOMAIN?.trim() || new URL(requiredUrl("RESOURCE_URL", env.RESOURCE_URL)).host,
    scopes: list(env.SCOPES_SUPPORTED),
    scopeDescriptions: poppyScopes(env.POPPY_SCOPES),
    scopeHints: poppyScopeHints(env.POPPY_SCOPE_HINTS),
    apis: poppyApis(env.POPPY_APIS),
    tasksEndpoint: poppyTasksEndpoint(env.POPPY_TASKS_ENDPOINT),
    supportedVersions: supportedVersions(env.SUPPORTED_VERSIONS, POPPY_VERSION),
    authorizationDetailsTypes: list(env.AUTHORIZATION_DETAILS_TYPES),
    loginPaths: list(env.LOGIN_PATHS),
    blockedAgentPaths: list(env.BLOCKED_AGENT_PATHS),
    agentUserAgentPatterns: list(env.AGENT_USER_AGENT_PATTERNS),
    trustCloudflareVerifiedBots: env.TRUST_CLOUDFLARE_VERIFIED_BOTS !== "false",
    cloudflareAgentBotCategories: list(env.CLOUDFLARE_AGENT_BOT_CATEGORIES),
    hintSigningSecret: env.HINT_SIGNING_SECRET || undefined,
    apiPaths: list(env.API_PATHS ?? "/api/*"),
    injectLoginHint: env.INJECT_LOGIN_HINT !== "false",
    validateAccessTokens: flag("VALIDATE_ACCESS_TOKENS", env.VALIDATE_ACCESS_TOKENS),
    upstreamOrigin: env.UPSTREAM_ORIGIN ? requiredUrl("UPSTREAM_ORIGIN", env.UPSTREAM_ORIGIN) : undefined,
    agentSessionCookie: env.AGENT_SESSION_COOKIE || "DS",
  };
}

/** True for "true" in any case, or the boolean an unquoted TOML value becomes. Logs what it cannot read. */
function flag(name: string, value: unknown) {
  const read = String(value ?? "").trim().toLowerCase();
  if (!["", "true", "false"].includes(read)) {
    console.error(JSON.stringify({ event: "config_error", error: `${name} is neither true nor false, so it is off` }));
  }
  return read === "true";
}

/** Matches "/login" exactly, or "/account/*" as a prefix. */
export function pathMatches(path: string, patterns: string[]): boolean {
  return patterns.some((pattern) =>
    pattern.endsWith("*") ? path.startsWith(pattern.slice(0, -1)) : path === pattern,
  );
}

/** `pathMatches` for a path that needs a check: also matches the spellings an origin may accept. */
export function guardsPath(pathname: string, patterns: string[]) {
  const lowered = patterns.flatMap(pattern => [pattern.toLowerCase(), decoded(pattern).toLowerCase()]);
  // Origins differ on whether they drop `;params` before or after decoding, so check both.
  return pathMatches(pathname, patterns) ||
    [pathname, pathname.replace(/;[^/]*/g, "")].some(spelling => reaches(spelling, lowered));
}

/** A pattern may be written percent-encoded; one that does not decode is compared as written. */
function decoded(pattern: string) {
  try {
    return decodeURIComponent(pattern);
  } catch {
    return pattern;
  }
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
