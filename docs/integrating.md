# Integrating with middleware you already have

This guide is for a site that already runs its own edge middleware and wants to add agent
support to it, rather than deploy the worker in [`cloudflare/`](../cloudflare/) as-is.

Agent support has three integration points, and they sit in different places in your stack:

| Point | Where it runs | What it does |
| --- | --- | --- |
| **Edge** | your middleware | Serves the discovery files, recognizes agents, adds the challenge to your API's 401s |
| **Redirect** | your middleware → a front door | Sends an agent that can't open a browser somewhere the customer can approve it |
| **Backend** | your origin, or an API gateway | Validates the token, enforces what the customer approved |

If your APIs sit behind a gateway, the third point is the gateway rather than each service,
and it can trade the agent's token for one your existing services already accept — see
[API gateways](#api-gateways).

The edge is the smallest piece and the one this repository packages. The backend is where
the authorization actually happens, and it is yours — an agent's token has to mean something
to the code that reads your data.

---

## Edge

[`cloudflare/src/`](../cloudflare/src/) is a set of modules plus a worker that wires them
together. The worker is [`index.ts`](../cloudflare/src/index.ts), about 190 lines, and it is
the only file that assumes it is the whole request handler. Everything it calls takes a
`Request` or a `URL` and returns a `Response`, so it drops into middleware you already have.

Copy `src/` and [`poppy-edge/`](../cloudflare/poppy-edge/) (the token check, imported as
`@descope/poppy-edge`) into your project, with the `paths` entry from
[`tsconfig.json`](../cloudflare/tsconfig.json), and call the parts you want. The one outside
dependency is `web-bot-auth`.

Most of the set needs only `fetch`, the `Request`/`Response`/`URL` types and Web Crypto.
Three things are Cloudflare's, and it is worth knowing which:

| | What it uses | Off Cloudflare |
| --- | --- | --- |
| [`keyCache.ts`](../cloudflare/src/keyCache.ts) | `caches.default`, `ctx.waitUntil` | Injected through `JsonFetcher`, so substitute your own — shown below |
| [`loginHint.ts`](../cloudflare/src/loginHint.ts) | `new HTMLRewriter()` | **Throws.** Not injected. Rewrite it for your runtime, or leave this piece out |
| The verified-bot signal in [`agentDetection.ts`](../cloudflare/src/agentDetection.ts) | `request.cf` | Read behind an optional chain, so it is simply absent rather than broken |

`loginHint.ts` is the one that bites: `HTMLRewriter` is a Workers global, so on Node, Deno or
another edge runtime the first login page you pass to `injectLoginHint` throws a
`ReferenceError` rather than returning a response.

### Configuration

Every function takes a `Config`. Build one with `loadConfig`, which accepts a plain object —
it does not have to be the Cloudflare `env`:

```ts
import { loadConfig } from "./agent-edge/config";

const config = loadConfig({
  DESCOPE_ISSUER: "https://auth.example.com/v1/apps/<app id>",
  RESOURCE_URL: "https://example.com/api",
  // everything else is optional; see cloudflare/README.md
});
```

Two fields are required. The rest have defaults, and the ones that encode your policy —
which paths are login pages, which are APIs, which agents may never use — are listed in
[`cloudflare/README.md`](../cloudflare/README.md).

Build it once per request, or hoist it if your configuration is static.

### Serving the discovery files

An agent reads these before it reads anything else. Serving them is the smallest useful
integration: it costs you nothing at runtime and nothing else has to change.

```ts
import {
  POPPY_PATH,
  isResourceMetadataPath,
  poppyCanonicalRedirect,
  poppyDocument,
  protectedResourceMetadata,
  versionedPoppyPath,
} from "./agent-edge/discovery";

// In your middleware, before it reaches your own routes:
if (request.method === "GET" || request.method === "HEAD") {
  if (isResourceMetadataPath(url.pathname)) {
    const metadata = protectedResourceMetadata(config, url);
    if (metadata) return metadata;
  }
  if (url.pathname === POPPY_PATH) {
    return poppyCanonicalRedirect(config, url) ?? poppyDocument(config, url);
  }
  // The alternates the document above links. Without this they 404 at your origin, and
  // an agent that needs one of them is told the Company serves a version it does not.
  const older = config.supportedVersions.find((v) => url.pathname === versionedPoppyPath(v));
  if (older !== undefined) {
    return poppyCanonicalRedirect(config, url) ?? poppyDocument(config, url, older);
  }
}
```

`protectedResourceMetadata` returns `null` for any resource this configuration does not speak
for, rather than answering as something it is not. Fall through to your origin when it does —
a site that publishes its own agent API publishes that API's metadata too, and the edge
must get out of the way for it.

`poppyCanonicalRedirect` sends a request that arrived on a subdomain to the domain the
document names. An agent checks that the document's domain is the host that served it, so a
site reachable at both `example.com` and `www.example.com` has to serve the document from the
one it names.

### Recognizing agents

```ts
import { detectAgent } from "./agent-edge/agentDetection";
import { cachedJsonFetcher } from "./agent-edge/keyCache";

const agent = await detectAgent(request, config, cachedJsonFetcher(ctx));
// agent.status is "verified" | "unverified" | "none"
```

`verified` has two sources, and `detectAgent` does not distinguish them in the result:

- a valid **Web Bot Auth signature**, which proves which agent platform sent the request and
  sets `signatureAgent` to the origin it proved;
- a **Cloudflare verified-bot category** you listed in `cloudflareAgentBotCategories`, which
  is Cloudflare's judgement rather than a signature, and sets no `signatureAgent`.

`unverified` is a signal that proves nothing by itself: a user agent that matches one of your
patterns, or a Web Bot Auth signature that was offered and *failed* to verify. The second is
worth logging — `claimedSignatureAgent` holds what it claimed to be.

So if your trust policy needs cryptographic proof rather than a reputation signal, branch on
`signatureAgent` being set, not on `status === "verified"` alone.

The third argument fetches and caches agent key directories. `cachedJsonFetcher` uses
`caches.default` and `ctx.waitUntil`, so it needs Cloudflare. It is injected rather than
imported so you can substitute your own cache, or pass a bare `fetch`-based one:

```ts
const agent = await detectAgent(request, config, async (url) =>
  (await fetch(url)).json(),
);
```

Detection does not decide anything. What you do with `agent.status` is your middleware's
call — log it, route on it, or pass it to your origin:

```ts
if (agent.status !== "none") {
  forwarded.headers.set("x-descope-agent", agent.status);
  if (agent.signatureAgent) {
    forwarded.headers.set("x-descope-agent-origin", agent.signatureAgent);
  }
}
```

Strip any inbound copy of those headers before you set them, or a caller can forge the signal
your origin trusts. [`index.ts`](../cloudflare/src/index.ts) does this in
`withoutAgentHeaders`.

### Pointing API clients at the authorization server

When your API refuses an anonymous request, say where tokens come from. A client that has
never seen your site can then find the authorization server from the 401 itself.

```ts
import { addDiscoveryChallenge } from "./agent-edge/challenge";
import { metadataUrl } from "./agent-edge/discovery";
import { pathMatches } from "./agent-edge/config";

let response = await yourOrigin(request);
if (response.status === 401 && pathMatches(url.pathname, config.apiPaths)) {
  response = addDiscoveryChallenge(response, metadataUrl(config));
}
```

`addDiscoveryChallenge` adds `resource_metadata` to an existing `WWW-Authenticate` header
rather than replacing it, so a challenge your API already sends survives.

If your origin sets this header itself, skip this step. It belongs at the edge only because
the edge is what knows the metadata URL when the origin does not.

### What stays yours

| Agent Edge gives you | You decide |
| --- | --- |
| The discovery documents, correct by construction | What is in them: scopes, APIs, your domain |
| Agent detection with a verification result | Whether `unverified` is enough for anything |
| The `resource_metadata` challenge | Which paths are APIs |
| A login-page notice (`loginHint.ts`) | Whether to inject it |

---

## Redirect

An agent that can open a browser does not need this. It finds the authorization server from
your API's 401 and runs the standard authorization code flow. What that API, or an MCP
server beside it, has to publish for any of that to work is [Exposing an API or an MCP
server to agents](apis-and-mcp.md).

An agent that cannot — a computer-use agent in a cloud VM — needs somewhere to send the
customer. That somewhere is a **front door**: a small service that starts a device flow or a
CIBA request against Descope, shows the agent a link or takes the customer's email, polls for
the token, and hands it back.

From your middleware, the redirect is one decision:

```ts
import { signAgentHint } from "./agent-edge/hint";

const hasCookie = (request: Request, name: string) =>
  (request.headers.get("cookie") ?? "")
    .split(/;\s*/)
    .some((part) => part.startsWith(`${name}=`) && part.length > name.length + 1);

const signedIn = hasCookie(request, config.agentSessionCookie);

if (
  agent.status !== "none" &&
  config.mode === "route" &&          // monitor mode changes no traffic
  config.frontDoorUrl &&
  !signedIn &&                        // see below
  pathMatches(url.pathname, config.loginPaths)
) {
  const target = new URL(config.frontDoorUrl);
  target.searchParams.set("return_to", url.toString());
  if (config.hintSigningSecret) {
    target.searchParams.set("agent_hint", await signAgentHint(agent, config.hintSigningSecret));
  }
  return new Response(null, {
    status: 302,
    headers: { location: target.toString(), "cache-control": "no-store" },
  });
}
```

Three of those conditions are not decoration:

- **`mode === "route"`.** `monitor` is the default and exists so you can deploy this and
  change no traffic at all. A redirect that ignored it would make the safe default unsafe.
- **`!signedIn`.** An agent the front door has already signed in comes back to the login page
  carrying the session cookie. Send it to the front door again and it loops. This skips only
  the convenience redirect — your site still checks the cookie's token itself.
- **`frontDoorUrl` set.** There is nowhere to send it otherwise.

The signed `agent_hint` carries what the edge verified, so the front door knows the agent was
verified here rather than taking its word a second time. Both sides need the same secret.

You have two ways to provide what it redirects to.

**Run the reference front door.** [`front-door/`](../front-door/) is a complete one — device
flow, CIBA, client assertions, token polling and refresh, and step-up for a single purchase.
Deploy it on a subdomain of your site and set `COOKIE_DOMAIN` so the session cookie it sets
reaches your pages.

**Or run the flows yourself.** The front door is an OAuth client and nothing more. If you
already have a service that can hold a client secret, it can do the same work against
Descope's token and device authorization endpoints, which the issuer publishes in its
standard authorization server metadata. [`front-door/src/descope.ts`](../front-door/src/descope.ts)
is the reference for what those calls look like.

Either way, `signAgentHint` in [`hint.ts`](../cloudflare/src/hint.ts) is what the snippet
above signs the hint with, and whatever you redirect to has to verify it with the same
secret.

---

## Backend

This is the part that decides what an agent may do, and no edge can do it for you: the edge
sees a request, your origin sees the data.

Your origin receives an ordinary OAuth access token. Validate it as you would any JWT —
signature, issuer, audience, expiry — then read three things from it.

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const discovery = await fetch(discoveryUrl).then((r) => r.json());
const jwks = createRemoteJWKSet(new URL(discovery.jwks_uri));

const { payload } = await jwtVerify(token, jwks, {
  issuer: discovery.issuer,
  audience: yourResourceIdentifier,
});

const customer = payload.sub;
const agent = payload.azp as string | undefined;
// isAgentClient is yours: true for agent client IDs, false for your own apps.
const isAgent = isAgentClient(agent) || payload.act !== undefined;
const scopes =
  typeof payload.scope === "string" ? payload.scope.split(" ").filter(Boolean) : [];
```

- **`sub` is the customer.** The token acts for a person, and that person is who your
  authorization is about.
- **`azp` is the agent.** A token from the device or authorization code flow names the
  agent's client in `azp` and has no `act`. Descope adds `act` only on token exchange, and
  `act.sub` is then the client that did the exchange. Count a token as an agent's when its
  `azp` is an agent client or it carries `act`, and record the agent on writes so support
  can tell the two apart later.
- **`scope` is what the customer approved** — not what the agent asked for.

### Three rules worth getting right

**1. Refuse a missing scope with `403` and name it.** An agent that is told only "no" retries
the same way. An agent told which scope it lacks can go and ask for it.

```ts
// Flattens to printable ASCII and caps the length — rule 2 explains why. Then escapes
// the two characters that survive that and would still end the quoted string early.
const headerSafe = (reason: string) =>
  reason.replace(/[^ -~]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 200);

const quoted = (value: string) => `"${headerSafe(value).replace(/[\\"]/g, (c) => `\\${c}`)}"`;

function challenge(
  status: number,
  error: string,
  description: string,
  scope?: string,
  scheme: "Bearer" | "DPoP" = "Bearer",
) {
  const params = [
    `error=${quoted(error)}`,
    `error_description=${quoted(description)}`,
    scope ? `scope=${quoted(scope)}` : undefined,
    // RFC 9449 section 7.1: a DPoP challenge names the algorithms you will verify a proof
    // with, so a client whose key is the wrong kind learns it here rather than by retrying.
    scheme === "DPoP" ? `algs=${quoted("ES256")}` : undefined,
    `resource_metadata=${quoted(resourceMetadataUrl)}`,
  ].filter(Boolean);

  return Response.json(
    { error, error_description: description },
    {
      status,
      headers: {
        "www-authenticate": `${scheme} ${params.join(", ")}`,
        "cache-control": "no-store",
      },
    },
  );
}
```

Use `401 invalid_token` for a token you will not accept, and `403 insufficient_scope` with
`scope` for a real token that was never approved for this. An anonymous caller gets `401`
carrying `resource_metadata`, which is how it learns where to get a token at all.

Pass `"DPoP"` when the request carried a DPoP-bound token — see
[Sender-constrained tokens](#sender-constrained-tokens). Answering such a client with a
`Bearer` challenge tells it to retry as a bearer, which you then have to reject.

**2. Keep `error_description` header-safe.** This is why `headerSafe` and `quoted` exist
above, and why nothing reaches a parameter without going through them.

The description ends up in `WWW-Authenticate`, where a newline is header injection and
anything above U+00FF throws, because a header value is a ByteString. An unflattened
description turns a 401 into a 500 and the agent learns nothing at all.

Flattening to printable ASCII is not sufficient on its own, though: `"` and `\` are both
printable ASCII, so they survive it. A description quoting a value that contains a double
quote would end the quoted string early and let the rest be read as further auth-params —
which is why `quoted` escapes them as well.

Descriptions quote real data — the email on a token, a failed query — so neither case is
exotic.

**3. Decide what no scope covers.** Some actions should be refused to any token an agent
holds, whatever it was approved for — changing a saved payment method, for example. That is a
decision, not an oversight, and it belongs next to the data:

```ts
if (isAgent) {
  return { error: "An AI assistant cannot change your account details." };
}
```

If you would rather allow it, issue a scope for it and describe it in your discovery document
so a customer is asked before an agent holds it. What you must not do is let an action no
scope covers through because nothing checked.

### Asking for more

When an agent needs something its token does not allow, it should be able to get it without
starting over.

For an API, `403 insufficient_scope` naming the scope is the whole protocol — the agent asks
the authorization server for that scope and comes back.

For a browser agent already signed in, a one-off approval is friendlier than a new sign-in:
the front door's step-up asks the customer to approve that single action, and the agent
returns with a token that allows it. See
[Step-up for purchases](../front-door/README.md#step-up-for-purchases).

---

## API gateways

If your APIs already sit behind a gateway that validates JWTs, that is where the backend work
above belongs. Do it once there rather than in every service, and do not also do it at the
edge — two places that decide the same thing drift, and the gateway is the one that knows
which service a request is routed to.

The edge still has a job the gateway cannot do: it is the only component that sees the
request before anything else and can tell an agent from a person, with a Web Bot Auth
signature as proof of which agent platform sent it. Pass that forward as a header your
gateway trusts, and strip any inbound copy of it first.

### Sender-constrained tokens

An agent's token may be DPoP-bound: the token response says `token_type: DPoP` and the token
carries `cnf.jkt`, the thumbprint of the key it belongs to. When one arrives, your gateway is
the resource server for it, and reading the JWT is not enough —
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) §7.2 is explicit that a protected resource
MUST reject a DPoP-bound access token received as a bearer token. A gateway that validates
the signature and waves the request through is not merely lenient; it has thrown away the
binding that makes the token worth more than a password.

Verifying the proof is the whole of the work, and RFC 9449 §4.3 lists more of it than is
obvious. On the proof JWT itself:

- Its header has `typ: dpop+jwt` and an **asymmetric** `alg` you accept. Reject `none` and
  any MAC algorithm.
- Its signature verifies **against the `jwk` in its own header**.
- The RFC 7638 thumbprint of that `jwk` equals the `cnf.jkt` of the **verified** access
  token — never a `cnf` read before the token itself was checked.

Then on its claims: `htm` and `htu` against the request, `iat` within a short window, and
`ath` equal to the hash of the access token presented with it.

The first three are a unit. Comparing `cnf.jkt` to the `jwk` the proof *claims*, without
verifying the signature against that key, accepts a proof anyone can write — the token's
`cnf.jkt` is not secret. Equally, verifying the signature without comparing the thumbprint
accepts a well-formed proof made with some *other* key.

Track `jti`, or issue a server nonce, so a proof captured inside the `iat` window cannot be
replayed.

`htu` is the one that bites at a gateway specifically. The agent signs the URL it actually
called, so verify against the public origin and path — not an internal hostname, and not a
path your gateway has already rewritten. Verify before you rewrite, or keep the original
around to verify against.

Refuse with the `DPoP` scheme, not `Bearer` — pass `"DPoP"` to the `challenge` helper above.

### Exchanging for a token your services already accept

Downstream services usually predate any of this. They accept your ordinary OIDC tokens and
know nothing about `act` claims or agent scopes. You do not have to teach them: the gateway
can trade the agent's token for one they already understand, using
[token exchange](https://docs.descope.com/identity-federation/inbound-apps/token-exchange)
(RFC 8693).

```
POST <token endpoint>
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<the agent's token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
resource=<the downstream service>
```

The gateway authenticates as its own confidential client and gets back a token whose audience
is that service. The agent never holds it, and the service behind the gateway carries on
unchanged.

Three things decide whether this fits:

- **It has to run somewhere that can hold a credential.** Token exchange always requires
  client authentication — client secret, private key JWT, or workload identity federation —
  so only a confidential client can do it. That rules out doing it in a browser or a CLI, and
  it is the main argument against doing it at the edge: a worker running in every point of
  presence holding a credential that can mint tokens for any resource is a much wider surface
  than one gateway. The exchange is also a round trip to the authorization server, so it
  wants a cache next to it rather than one per edge location.
- **The exchanged token's actor is the gateway, not the agent.** An exchange sets `act.sub` to
  the client that performed it. If a downstream service needs to know which agent is behind a
  request — for audit, for rate limits, for a support question later — the exchanged token
  will not tell it. Keep that attribution at the gateway, in its logs, or carry the agent
  forward in a header you trust. This is usually the point of the pattern rather than a
  problem with it: downstream stops caring, and one place keeps the record.
- **Scopes come from policy, not from the subject token.** The exchanged token carries what
  the policy for the exchanging client allows, so the mapping from what the customer approved
  to what downstream sees is a decision you make explicitly.

A credential for a third-party service the customer has connected is a sibling case with a
different endpoint — see
[fetching a connection credential](https://docs.descope.com/identity-federation/inbound-apps/token-exchange#fetching-a-connection-credential).

### Keeping the gateway's refusals useful

Whatever the gateway exchanges into, its refusals still go back to the agent, so the rules in
[Backend](#backend) apply there: `403 insufficient_scope` naming the scope, a header-safe
`error_description`, and `resource_metadata` on a `401` so a client that has never seen your
site can find the authorization server.

With one change. The `challenge` helper there defaults to the `Bearer` scheme, and a request
that arrived with `Authorization: DPoP` must be refused with `DPoP` (RFC 9449 §7.1), carrying
the `algs` you accept. A `Bearer` challenge tells that client to come back as a bearer, which
§7.2 then requires you to reject — so it retries into a refusal it cannot get out of.

---

## Where to start

1. **Serve the discovery files.** Nothing else changes, and agents can find you.
2. **Detect, and log.** Run detection without acting on it, and read what arrives.
3. **Validate tokens** at your origin, or at your gateway if you have one, and enforce one
   scope on one route.
4. **Then redirect**, once there is a front door to redirect to.

Steps 1 and 2 are additive and reversible: every request still reaches your site unchanged.
