import { detectAgent, type AgentResult } from "./agentDetection";
import { guardsPath, loadConfig, pathMatches, type Config, type Env } from "./config";
import { checkAccessToken, guardsPath as checkedPath } from "./token";
import { addDiscoveryChallenge } from "./challenge";
import { agentsPage, isResourceMetadataPath, metadataUrl, POPPY_PATH, poppyCanonicalRedirect, poppyDocument, protectedResourceMetadata, versionedPoppyPath } from "./discovery";
import { signAgentHint } from "./hint";
import { cachedJsonFetcher } from "./keyCache";
import { injectLoginHint } from "./loginHint";
import { invalidTokenResponse, validateAccessToken, type TokenResult } from "@descope/poppy-edge";

/** Headers this worker sets for the origin. Incoming copies are always stripped. */
const AGENT_HEADERS = [
  "x-descope-agent",
  "x-descope-agent-origin",
  "x-descope-agent-subject",
  "x-descope-agent-scope",
];

/**
 * Set on every request the worker forwards. If one comes back, the worker is forwarding
 * to itself, which is what happens under `wrangler dev` without UPSTREAM_ORIGIN.
 */
const HOP_HEADER = "x-agent-edge-forwarded";

export default {
  async fetch(request, env, ctx): Promise<Response> {
    if (request.headers.has(HOP_HEADER)) {
      return new Response(
        "agent-edge: this request looped back to the worker. Under `wrangler dev` there is no site behind it, " +
        "so set UPSTREAM_ORIGIN to the site to forward to, for example --var UPSTREAM_ORIGIN:http://localhost:3000\n",
        { status: 508, headers: { "content-type": "text/plain; charset=utf-8" } },
      );
    }

    let config: Config;
    try {
      config = loadConfig(env);
    } catch (error) {
      // Fail open: a configuration mistake should never take the site down.
      console.error(JSON.stringify({ event: "config_error", error: String(error) }));
      if (env.CHECK_ACCESS_TOKENS === "true") return new Response(null, { status: 503 });
      return fetch(withoutAgentHeaders(request));
    }

    const url = new URL(request.url);

    // Discovery files and the agent page, served without touching the origin.
    if (request.method === "GET" || request.method === "HEAD") {
      // Only the two resources this worker speaks for. Anything deeper belongs to a
      // resource the SITE publishes — an agent API with its own identifier, say — so it
      // falls through to the origin, which is the only thing that can answer for it.
      if (isResourceMetadataPath(url.pathname)) {
        const metadata = protectedResourceMetadata(config, url);
        if (metadata) return metadata;
      }
      if (url.pathname === POPPY_PATH) {
        return poppyCanonicalRedirect(config, url) ?? poppyDocument(config, url);
      }
      // An older draft's document, for agents that cannot read the current one. Served
      // only for versions SUPPORTED_VERSIONS lists, so an unlisted path still reaches the
      // site rather than inventing a document for a version this worker never named.
      const older = config.supportedVersions.find((v) => url.pathname === versionedPoppyPath(v));
      if (older !== undefined) {
        return poppyCanonicalRedirect(config, url) ?? poppyDocument(config, url, older);
      }
    }

    const preflight = request.method === "OPTIONS" && request.headers.has("access-control-request-method");
    if (config.checkAccessTokens && !preflight && checkedPath(url.pathname, config.apiPaths)) {
      const rejection = await checkAccessToken(request, config, cachedJsonFetcher(ctx, 300));
      if (rejection) return rejection;
    }

    let agent: AgentResult;
    try {
      agent = await detectAgent(request, config, cachedJsonFetcher(ctx));
    } catch (error) {
      agent = { status: "none", reason: `detection error: ${String(error)}` };
    }

    // A browser carrying the front door's session cookie is an agent acting for a user,
    // even when its user agent looks like an ordinary browser. Treating it as one keeps
    // blocked paths blocked and puts its requests in the agent logs.
    const signedIn = hasCookie(request, config.agentSessionCookie);
    if (agent.status === "none" && signedIn) {
      agent = { status: "unverified", reason: "agent session cookie" };
    }

    // The agent page, served at the edge. A recognized agent's Connect button carries the
    // same signed hint as the login redirect, so the front door knows what was verified here.
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/agents") {
      return agentsPage(config, await connectUrl(agent, config, url));
    }

    const action = decideAction(agent, config, url.pathname, signedIn);

    if (agent.status !== "none") {
      console.log(JSON.stringify({
        event: "agent_detected",
        mode: config.mode,
        action,
        status: agent.status,
        signature_agent: agent.signatureAgent ?? null,
        claimed_signature_agent: agent.claimedSignatureAgent ?? null,
        reason: agent.reason,
        method: request.method,
        path: url.pathname,
      }));
    }

    if (action === "redirect") return redirectToFrontDoor(agent, config, url);
    if (action === "block") return blocked(request, config);

    // The access token, on the paths that take one. A request with no token passes through
    // untouched: an API may well have public operations, and refusing them here would be
    // the worker inventing an authorization rule the origin never asked for.
    let token: TokenResult = { status: "none", reason: "validation off" };
    if (config.validateAccessTokens && guardsPath(url.pathname, config.apiPaths)) {
      token = await validateAccessToken(request, config, cachedJsonFetcher(ctx, 300));
      if (token.status === "invalid") {
        console.log(JSON.stringify({
          event: "access_token_invalid",
          reason: token.reason,
          method: request.method,
          path: url.pathname,
        }));
        return invalidTokenResponse(token, metadataUrl(config), config.scopes);
      }
      // Could not check it, so it says nothing about the token: 503, not invalid_token.
      if (token.status === "unavailable") {
        console.error(JSON.stringify({
          event: "access_token_unchecked",
          reason: token.reason,
          method: request.method,
          path: url.pathname,
        }));
        return new Response(null, { status: 503, headers: { "cache-control": "no-store" } });
      }
    }

    // Forward to the origin with trustworthy agent headers.
    const forwarded = withoutAgentHeaders(request);
    if (agent.status !== "none") {
      forwarded.headers.set("x-descope-agent", agent.status);
      if (agent.signatureAgent) forwarded.headers.set("x-descope-agent-origin", agent.signatureAgent);
    }
    // Only ever set from a token this worker validated. The incoming copies were
    // stripped above, so the origin can trust these the way it trusts x-descope-agent.
    if (token.status === "valid") {
      if (token.subject) forwarded.headers.set("x-descope-agent-subject", token.subject);
      forwarded.headers.set("x-descope-agent-scope", (token.scopes ?? []).join(" "));
    }
    let response = await fetch(new Request(upstreamUrl(url, config), forwarded));

    // Point MCP and OAuth clients at the metadata when the API turns them away, and name
    // the scopes if the origin didn't. Poppy section 7 wants them on both refusals: a 401
    // carrying no scopes leaves an agent nothing to act on, which is how sign-in loops
    // start.
    if ((response.status === 401 || response.status === 403) &&
        pathMatches(url.pathname, config.apiPaths)) {
      response = addDiscoveryChallenge(response, metadataUrl(config), config.scopes);
    }

    // Show browser agents the way to /agents on the human login page.
    if (config.injectLoginHint && request.method === "GET" &&
        pathMatches(url.pathname, config.loginPaths)) {
      response = injectLoginHint(response, config, url.toString());
    }

    return response;
  },
} satisfies ExportedHandler<Env>;

type Action = "pass" | "redirect" | "block";

/** A copy of the request with any client-supplied agent headers removed. */
function withoutAgentHeaders(request: Request): Request {
  const headers = new Headers(request.headers);
  // Some origins read `_` and `-` in a header name as the same character.
  for (const name of [...headers.keys()]) {
    if (AGENT_HEADERS.includes(name.replaceAll("_", "-"))) headers.delete(name);
  }
  headers.set(HOP_HEADER, "1");
  return new Request(request, { headers });
}

/** Normally the request's own URL. UPSTREAM_ORIGIN swaps the origin for local testing. */
function upstreamUrl(url: URL, config: Config): string {
  if (!config.upstreamOrigin) return url.toString();
  return new URL(url.pathname + url.search, config.upstreamOrigin).toString();
}

function decideAction(agent: AgentResult, config: Config, path: string, signedIn: boolean): Action {
  if (agent.status === "none" || config.mode !== "route") return "pass";
  if (pathMatches(path, config.blockedAgentPaths)) return "block";
  // An agent the front door already signed in goes back to the login page as the user,
  // so sending it to the front door again would loop. This only skips a convenience
  // redirect; the site still checks the cookie's token itself.
  if (config.frontDoorUrl && !signedIn && pathMatches(path, config.loginPaths)) return "redirect";
  return "pass";
}

function hasCookie(request: Request, name: string): boolean {
  const header = request.headers.get("cookie") ?? "";
  return header.split(/;\s*/).some((part) => part.startsWith(`${name}=`) && part.length > name.length + 1);
}

async function redirectToFrontDoor(agent: AgentResult, config: Config, url: URL): Promise<Response> {
  const target = new URL(config.frontDoorUrl!);
  target.searchParams.set("return_to", url.toString());
  if (config.hintSigningSecret) {
    target.searchParams.set("agent_hint", await signAgentHint(agent, config.hintSigningSecret));
  }
  return new Response(null, {
    status: 302,
    headers: { location: target.toString(), "cache-control": "no-store" },
  });
}

async function connectUrl(agent: AgentResult, config: Config, url: URL): Promise<string | undefined> {
  if (!config.frontDoorUrl || !config.hintSigningSecret || agent.status === "none") return undefined;
  const target = new URL(config.frontDoorUrl);
  target.searchParams.set("return_to", `${url.origin}/`);
  target.searchParams.set("agent_hint", await signAgentHint(agent, config.hintSigningSecret));
  return target.toString();
}

/**
 * Pages agents may never use, such as payment methods. The customer has to make these changes
 * themselves, so the message says that plainly, and doesn't send the agent anywhere else.
 */
function blocked(request: Request, config: Config): Response {
  const message = `AI agents can't use this page. It's only for the customer: ask them to make this change themselves, signed in to ${config.siteName} on their own device.`;
  const headers = { "cache-control": "no-store" };
  if ((request.headers.get("accept") ?? "").includes("text/html")) {
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Only the customer can do this</title></head>` +
      `<body style="font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1.25rem;line-height:1.5">` +
      `<h1>Only the customer can do this</h1><p>${escapeHtml(message)}</p></body></html>`;
    return new Response(html, { status: 403, headers: { ...headers, "content-type": "text/html; charset=utf-8" } });
  }
  return Response.json({ error: "agent_not_allowed", message }, { status: 403, headers });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
