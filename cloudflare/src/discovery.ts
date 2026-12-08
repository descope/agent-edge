import { POPPY_VERSION, type Config } from "./config";

const NO_STORE = { "cache-control": "public, max-age=300" };

/** Where the protected resource metadata lives. */
export const RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource";

/** The metadata path itself, and every resource path under it. */
export function isResourceMetadataPath(pathname: string): boolean {
  return pathname === RESOURCE_METADATA_PATH || pathname.startsWith(`${RESOURCE_METADATA_PATH}/`);
}

/**
 * Where the protected resource metadata lives, per RFC 9728: the well-known path
 * goes between the resource's origin and its path, so https://example.com/api
 * maps to https://example.com/.well-known/oauth-protected-resource/api.
 */
export function metadataUrl(config: Config): string {
  const resource = new URL(config.resourceUrl);
  const path = resource.pathname === "/" ? "" : resource.pathname.replace(/\/+$/, "");
  return `${resource.origin}/.well-known/oauth-protected-resource${path}`;
}

/**
 * Reads RFC 9728 section 3.1 backwards: the resource a metadata request is asking about is
 * the request's own URL with the well-known segment taken out again. A trailing slash is
 * dropped so /api/ and /api ask about the same resource, the way `requiredUrl` already
 * normalizes the setting.
 */
export function requestedResource(url: URL): string {
  return `${url.origin}${url.pathname.slice(RESOURCE_METADATA_PATH.length).replace(/\/+$/, "")}`;
}

/**
 * OAuth Protected Resource Metadata (RFC 9728), pointing agents at Descope.
 *
 * ONE DOCUMENT PER RESOURCE. Section 3.3 requires the `resource` returned to be the identifier
 * the client built the request URL from, so this answers for the path it was asked about and
 * not with one document everywhere. Two of them exist, and an agent needs a different one than
 * an API client does:
 *
 *   - the site itself, at the bare path on whichever host served it. Poppy derives this URL
 *     from `organization.domain` (0.4 section 3.2) and checks `resource` against it, so a
 *     document naming the API here is one a Personal Agent refuses, and discovery stops.
 *   - RESOURCE_URL, at the path `metadataUrl` computes. This is what the `WWW-Authenticate`
 *     challenge on a 401 points at, and it is unchanged.
 *
 * Anything else under the prefix is a resource this worker does not speak for, and returns
 * null rather than answering as something it is not. The caller forwards those to the
 * origin, because the site is the only thing that can answer for them: a store that
 * publishes an agent API with its own resource identifier publishes that API's metadata
 * too, at a path derived from it. The worker used to answer those with a 404 itself, which
 * left the site behind it no way to serve its own — and an agent that cannot read an API's
 * metadata falls back to the Company's default token, which is the wrong one the moment
 * that API sits behind a different issuer or expects a different audience.
 *
 * ONLY THE RESOURCE CARRIES THE SCOPES. `authorization_servers` is the same in either document
 * — that identity is what links the domain to the issuer — but the scope lists are not. They
 * say what a token for THIS resource may carry, so they belong to the document that speaks for
 * a resource tokens are actually issued against.
 *
 * This used to put them in both, reasoning that the issuer advertises only its OIDC scopes so
 * the domain's copy was the only place a site's real scopes appeared. That was true when it was
 * written and is not any more: #22 let the site serve metadata for its own API resources, and a
 * store that publishes an agent API publishes that API's scopes with it.
 *
 * What it cost while it was true is worth recording, because the failure is silent at every
 * step until the last. The domain document advertised `scopes_supported` for
 * `https://{domain}`, which the authorization server has no resource registered for — the
 * registered ones are the API's identifiers. An agent read the document, believed the claim,
 * and asked for those scopes against the domain. The server matched no resource, so no scope
 * was valid in that context, and the device authorization failed with every scope rejected
 * including the OIDC ones:
 *
 *     invalid_request: Received invalid scope. valid=[], invalid=[profile, email, phone, ...]
 *
 * An empty `valid` list is the tell. It does not mean these scopes are refused; it means
 * nothing was found to judge them against.
 *
 * SITE_LISTS_SCOPES PUTS THEM BACK, ON PURPOSE. Poppy 1.0 says a Company SHOULD list its
 * scopes in the issuer's metadata or in the domain's (3.2, 4.7), and an agent may ignore the
 * ones only an API's own metadata lists. Muse does: with Descope's issuer listing only OIDC
 * scopes and the domain document listing none, it concluded the site offered no scope it
 * could request, and never signed in. A 1.0 agent leaves `resource` out of sign-in (4.5), so
 * the failure above, which came from asking against the domain, may not recur. The setting
 * copies only `scopes_supported`; authorization details stay the resource's. If agents start
 * failing with `valid=[]` again, turn it off.
 *
 * ABSENT BEATS EMPTY. Both lists are OPTIONAL in RFC 9728 §2, and `"scopes_supported": []`
 * is not the same statement as leaving it out: it claims this resource accepts no scopes at
 * all. A site that hasn't listed its scopes yet has not made that claim, so neither does
 * this document.
 */
export function protectedResourceMetadata(config: Config, url: URL): Response | null {
  const resource = requestedResource(url);
  if (resource !== config.resourceUrl && resource !== url.origin) return null;
  // When RESOURCE_URL is the origin there is one document, not two, and it is the resource's.
  const speaksForTheResource = resource === config.resourceUrl;
  const body = {
    resource,
    resource_name: config.siteName,
    authorization_servers: [config.issuer],
    ...((speaksForTheResource || config.siteListsScopes) && config.scopes.length
      ? { scopes_supported: config.scopes }
      : {}),
    ...(speaksForTheResource && config.authorizationDetailsTypes.length
      ? { authorization_details_types_supported: config.authorizationDetailsTypes }
      : {}),
    bearer_methods_supported: ["header"],
  };
  return Response.json(body, { headers: NO_STORE });
}

/** Where the Poppy discovery document lives. */
export const POPPY_PATH = "/.well-known/poppy.json";

/**
 * Where an older draft's document lives. Its path can be anything, unlike poppy.json's,
 * because poppy.json names it (3.4) — but it must be on the host that served poppy.json,
 * so a file uploaded elsewhere cannot be linked in as if it spoke for this domain.
 */
export function versionedPoppyPath(version: string): string {
  return `/poppy/${version}.json`;
}

/**
 * Sends a subdomain to the domain the document names, instead of answering there.
 *
 * A worker in front of both example.com and www.example.com answers on both, but the
 * document names one domain. Served from the other it fails section 3.1's check that
 * `organization.domain` is the host that served it, and a Personal Agent refuses it —
 * correctly, since that rule is what stops a document being copied somewhere it doesn't
 * speak for. Section 3 allows the redirect and names this exact case.
 *
 * ONLY SUBDOMAINS. An unrelated host keeps serving the document as configured: a worker
 * on a staging domain, or on localhost under `wrangler dev`, should not bounce agents to
 * production. It redirects www.example.com to example.com, and leaves anything that is
 * not under the site domain alone.
 */
export function poppyCanonicalRedirect(config: Config, url: URL): Response | undefined {
  const host = url.host.toLowerCase();
  const domain = config.siteDomain.toLowerCase();
  if (host === domain || !host.endsWith(`.${domain}`)) return undefined;
  return Response.redirect(`https://${config.siteDomain}${POPPY_PATH}`, 301);
}

/**
 * Poppy discovery (1.0): one document that tells an agent who this site is, what it
 * can ask for, and where to sign in, so it can start without being told.
 * https://personalagentprotocol.org/docs/1.0/spec
 *
 * THE VERSION IS LOAD-BEARING. From 1.0 the same major version is enough for compatibility
 * (3.4), so a later minor reads this document and ignores what it doesn't recognize. Before
 * 1.0 the match had to be exact, which cuts the other way: an agent that speaks 0.4 declines
 * a 1.0 document rather than downgrading. That is why 0.4 keeps its own document here, and
 * why dropping it from supported_versions is not a tidy-up — it is a cut-off.
 *
 * `organization.domain` carries the port when it isn't 443 (1.0 section 3.1, which 0.4 did
 * not say). The agent compares the field to the host it fetched from, so a site on another
 * port — staging, or `wrangler dev` — needs it. `URL.host` already includes a non-default
 * port, which is why `siteDomain` is built from it and not from `hostname`.
 *
 * `auth.device` is gone since 0.1. Device Sign-In is advertised by the authorization
 * server's `grant_types_supported`, not here, so the document no longer restates it.
 *
 * `auth.issuer` is optional in 1.0 whenever the protected resource metadata names a single
 * authorization server (3.1), which is exactly what this worker publishes. It is included
 * anyway, from the same DESCOPE_ISSUER that metadata uses, so the two documents cannot
 * point agents at different servers — which is the thing the rule exists to prevent.
 *
 * `apis` is resolved against the origin the document was asked for, so a site reachable at
 * both example.com and www.example.com advertises each visitor's own origin. Agents check
 * that the APIs they fetch are on the site they opened, and a document served on one host
 * naming another would fail that check.
 */
export function poppyDocument(config: Config, url: URL, version: string = POPPY_VERSION): Response {
  // Only the document this worker prefers links the others. An alternate version's document
  // carries the version it is listed under and no supported_versions of its own (3.4).
  const alternates = version === POPPY_VERSION ? config.supportedVersions : [];
  const body = {
    protocol_version: version,
    ...(alternates.length
      ? {
          supported_versions: Object.fromEntries(
            alternates.map((v) => [v, new URL(versionedPoppyPath(v), url.origin).toString()]),
          ),
        }
      : {}),
    organization: {
      name: config.siteName,
      domain: config.siteDomain,
    },
    auth: {
      issuer: config.issuer,
      // Omitted rather than sent empty: a scope map with nothing in it would claim the site
      // describes its scopes and then describe none of them.
      ...(config.scopeDescriptions ? { scopes: config.scopeDescriptions } : {}),
      ...(config.scopeHints ? { scope_hints: config.scopeHints } : {}),
    },
    // The site is a website. 1.0 requires at least one of `agent`, `apis` or `web`, and
    // leaving `browser_session_endpoint` out says agents browse it signed out (section 6),
    // which is true of any site this worker fronts: the front door's cookie is Agent Edge's
    // own mechanism, not the protocol's browser join.
    web: {},
    // Left out entirely when there is nothing to advertise, rather than sent as an empty list.
    ...(config.apis.length
      ? { apis: config.apis.map((api) => ({ ...api, url: new URL(api.url, url.origin).toString() })) }
      : {}),
    // Task coverage (section 9): where an agent reads, before it starts, the skills the site
    // publishes and the tasks it doesn't offer. Resolved against the asked-for origin, as the
    // APIs are, and left out when the site serves none.
    ...(config.tasksEndpoint
      ? { tasks: { endpoint: new URL(config.tasksEndpoint, url.origin).toString() } }
      : {}),
  };
  return Response.json(body, { headers: NO_STORE });
}

/**
 * The /agents page: a visible explanation, plus a button to the front door when there is one.
 * Everything on it is shown to people too, so agents read it as information, not as hidden
 * instructions. connectUrl overrides the button's link, so it can carry a signed agent hint.
 */
export function agentsPage(config: Config, connectUrl?: string): Response {
  const site = escapeHtml(config.siteName);
  const target = connectUrl ?? config.frontDoorUrl;
  const frontDoor = target ? escapeHtml(target) : undefined;
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect an AI assistant to ${site}</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
  body { max-width: 36rem; margin: 4rem auto; padding: 0 1.25rem; line-height: 1.5; }
  a.button { display: inline-block; padding: 0.75rem 1.25rem; border-radius: 0.5rem;
             background: #2563eb; color: #fff; text-decoration: none; font-weight: 600; }
  .small { font-size: 0.85rem; opacity: 0.75; }
</style>
</head>
<body>
<h1>Connect an AI assistant to ${site}</h1>
${frontDoor
  ? `<p>Using an AI assistant to shop or manage your account? Connect it so it gets its own access,
without your password. You approve read-only access with a link on your own device, and approve
each purchase separately.</p>
<p><a class="button" href="${frontDoor}">Connect your agent</a></p>`
  : `<p>Using an AI assistant to shop or manage your account? If it can connect to apps, add ${site}
from your assistant's settings. You'll sign in and approve what it can do, so it never needs your password.</p>`}
<p class="small">OAuth and MCP clients can find the authorization server at /.well-known/oauth-protected-resource.</p>
</body>
</html>`;
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", ...NO_STORE },
  });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
