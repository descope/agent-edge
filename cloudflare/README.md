# Agent Edge for Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/descope/agent-edge/tree/main/cloudflare)

A Cloudflare Worker that sits in front of your site and lets customers' AI agents in, with Descope as the authorization server. Your site's login doesn't change.

## What it does

```mermaid
flowchart LR
  req[Request] --> disc{Discovery<br/>path?}
  disc -- yes --> served[Worker answers]
  disc -- no --> agent{Agent?}
  agent -- no --> site[Your site]
  agent -- yes --> page{Route mode:<br/>which page?}
  page -- login --> door[Front door]
  page -- blocked --> blocked[403]
  page -- "other, or monitor mode" --> site
```

- **Finds agents** by Web Bot Auth signature, the front door's session cookie, Cloudflare's verified bots, or their user agent.
- **Shows them the way in:** an `/agents` page, the protected resource metadata for your site and for your API, the Poppy discovery document at `/.well-known/poppy.json`, a visible box on your login pages, and a `resource_metadata` challenge on your API's 401s.
- **Routes them,** in route mode: agents on your login page go to the [front door](../front-door/), and pages such as payment methods return a 403.
- **Tells your site** with `x-descope-agent` headers. Trust them only if your site is reachable only through Cloudflare.

It identifies agents. What they can do comes from the Descope token, which your site checks. It starts in monitor mode, which only logs, and if anything breaks, requests go to your site unchanged.

## Install it

You need a site proxied through Cloudflare, a Descope project, and Node.js 22 or newer.
(`.nvmrc` pins the version CI builds and tests on, which is newer than the minimum.)

1. **Get the code.**

   ```sh
   git clone https://github.com/descope/agent-edge.git
   cd agent-edge/cloudflare
   npm install
   ```

2. **Set the basics in `wrangler.toml`.**

   ```toml
   SITE_NAME = "Northbound"
   DESCOPE_ISSUER = "https://api.descope.com/v1/apps/<your project ID>"
   RESOURCE_URL = "https://example.com/api"
   LOGIN_PATHS = "/login"
   BLOCKED_AGENT_PATHS = "/account/password,/account/payment-methods*"
   ```

3. **Add your route.** Uncomment `routes` and use your zone:

   ```toml
   routes = [{ pattern = "example.com/*", zone_name = "example.com" }]
   ```

4. **Deploy in monitor mode** and watch for `agent_detected` with `npx wrangler tail`.

   ```sh
   npm run deploy
   ```

5. **Connect the front door.** Deploy the [front door](../front-door/) on a subdomain, set `FRONT_DOOR_URL`, and give both the same hint secret:

   ```sh
   npx wrangler secret put HINT_SIGNING_SECRET
   ```

6. **Switch to route mode** with `MODE = "route"` and deploy again.

An agent sent to your site reads the Poppy document before it reads anything else, and checks
that `organization.domain` is the domain it was asked to open — so if `RESOURCE_URL` is on `www`
or on an API host of its own, set `SITE_DOMAIN` to the bare domain people actually name.
`POPPY_APIS` is what tells an agent which APIs you have:

```toml
SITE_DOMAIN = "example.com"
POPPY_APIS = """[{"url": "/openapi.json", "description": "Browse the catalog and place orders"}]"""
```

The worker answers `/agents` and its `/.well-known` discovery paths itself. Everything else under
`/.well-known`, and every other path, goes to your site as it is, so a site that serves its own files
there keeps serving them.

Two protected resource documents are published, because an agent and an API client ask about different
resources. RFC 9728 §3.3 makes each document declare the resource the request was built from, so:

| Path | `resource` |
| --- | --- |
| `/.well-known/oauth-protected-resource` | the host that served it — what a Personal Agent derives from your Poppy `organization.domain` and checks |
| the path `RESOURCE_URL` maps to, such as `/.well-known/oauth-protected-resource/api` | `RESOURCE_URL`, which is what the 401 challenge points at |

Both name the same `authorization_servers`: that is the link from your domain to your issuer, and it
is why the first document exists. Only the `RESOURCE_URL` document carries `scopes_supported` and
`authorization_details_types_supported`, because those say what a token **for that resource** may
carry. Your domain is not a resource tokens are issued against unless you have made it one — if you
set `RESOURCE_URL` to your origin there is one document, not two, and it carries them.

Claiming scopes on the domain document tells an agent to ask your authorization server for them
against an identifier it has nothing registered for, and every scope comes back invalid, the OIDC
ones included. Any other path under the prefix is a resource this worker does not speak for, so it
goes to your site unchanged rather than being answered with a document naming something else. That is
what lets you publish an agent API with its own resource identifier — say `https://example.com/api/agent/v1`,
whose metadata belongs at `/.well-known/oauth-protected-resource/api/agent/v1` — and serve that
document yourself, which only your site can do.

Then have your site accept the tokens. See [Accepting the tokens in your backend](../README.md#accepting-the-tokens-in-your-backend).

## Settings

| Setting | What it does |
| --- | --- |
| `MODE` | `monitor` (default) logs only. `route` also redirects and blocks. |
| `SITE_NAME` | Your site's name, shown to agents and customers |
| `DESCOPE_ISSUER` | Your Descope authorization server. Required. |
| `RESOURCE_URL` | The API identifier agents request tokens for. Required. |
| `FRONT_DOOR_URL` | Where agents go to connect |
| `HINT_SIGNING_SECRET` | Shared with the front door, to pass on what the Worker verified |
| `LOGIN_PATHS`, `BLOCKED_AGENT_PATHS`, `API_PATHS` | Comma-separated paths. A trailing `*` matches a prefix. |
| `AGENT_USER_AGENT_PATTERNS` | User agents to treat as unverified agents |
| `TRUST_CLOUDFLARE_VERIFIED_BOTS`, `CLOUDFLARE_AGENT_BOT_CATEGORIES` | Treat these Cloudflare-verified bots as verified agents |
| `INJECT_LOGIN_HINT` | Adds a visible "Using an AI assistant?" box, linking to the front door, to login pages. On by default. |
| `SCOPES_SUPPORTED`, `AUTHORIZATION_DETAILS_TYPES` | Listed in the protected resource metadata. Set them to what your site actually accepts — an agent asks for what this list names, and on a hosted issuer this is where it can find your scopes at all. Left unset, each is omitted rather than published empty. |
| `SITE_DOMAIN` | The domain people name when they send an agent to you, written into the Poppy document. Defaults to the `RESOURCE_URL` host; set it when that host is not that domain, such as `www.example.com`. A request for the document on a subdomain of it redirects there, so a worker in front of both `example.com` and `www.example.com` serves the document from the one it names. |
| `POPPY_SCOPES`, `POPPY_SCOPE_HINTS` | What each scope lets an agent do, and how consequential it is, written into the Poppy document as JSON |
| `SUPPORTED_VERSIONS` | Further protocol versions to serve beside the preferred one (`1.0`), comma separated. Each gets its own document at `/poppy/<version>.json`, named in `supported_versions`. **This adds to `0.4`, it does not replace it:** `0.4` is served whatever you set here, so agents built against that draft keep working — before 1.0 an agent refuses a document whose `major.minor` it does not implement, so it cannot read the 1.0 one. Set it to `""` to serve `1.0` alone. |
| `POPPY_APIS` | APIs the Poppy document advertises, as JSON. Paths are resolved against the host it was asked for. |
| `VALIDATE_ACCESS_TOKENS` | `true` verifies the access token on `API_PATHS` against your issuer — signature, `iss`, `aud`, expiry, `token_type: access_token` (so ID and refresh tokens are refused), and the DPoP proof when the token is bound (a bound token must use the DPoP scheme) — and refuses a bad one with `401 invalid_token` instead of passing it to your origin. One well-formed (RFC 9110) credential of another scheme, such as `Basic`, passes (AWS signatures and `id:secret` keys are not well-formed and are refused); a bare token, more than one credential or a broken Bearer or DPoP value is refused. A valid one is forwarded as `x-descope-agent-subject` and `x-descope-agent-scope`. It also checks encoded, cased and double-slash spellings of those paths, and answers `503` when the issuer's keys cannot be read. Requests with no token pass through, since an API may have public operations. Off by default. Your origin should still validate: this is a filter, not a substitute — see [what it does not check](#what-the-edge-does-not-check). |
| `AGENT_SESSION_COOKIE` | The front door's session cookie. Defaults to `DS`. |
| `UPSTREAM_ORIGIN` | Local testing only: the site to forward to |

The token check is in `poppy-edge/`, the rest in `src/`: `index.ts` handles each request, `agentDetection.ts` finds agents, `discovery.ts` serves `/agents`, the metadata and the Poppy document, and `loginHint.ts` writes the login-page box. If your site already serves `/agents`, remove that route from `index.ts`.

## What the edge does not check

Two things are deliberately left to your origin, because the edge cannot do them honestly.

**Replaying a DPoP proof.** A proof is checked for signature, for the key matching the
token's `cnf.jkt`, for `htm`, `htu` and `ath`, and for an `iat` inside a 60-second window.
It is not checked against proofs already seen. RFC 9449 section 11.1 asks a resource server
to remember each `jti` for that window, which needs storage shared across every edge
location; the cache here is per-location, so it would stop some replays and silently miss
others. For up to two minutes (`iat` may be 60 seconds either side), a captured request can be sent again to the same method
and URL — which matters for anything that is not idempotent. Your origin holds the `jti`,
or treats the write as one it can be asked to do twice.

**Whether the token was revoked.** The edge does not ask the issuer about each token. A token
withdrawn before it expires still verifies here.

The worker also has a third answer besides valid and invalid: when the issuer's metadata or
keys cannot be read, it answers `503` and logs `access_token_unchecked`. An outage at the issuer
is not evidence against a token, and answering `401 invalid_token` to one would have every agent
throw away a working token and queue up to get another.

## Test it

```sh
npm test           # unit tests
npm run test:e2e   # the Worker in workerd, in front of a fake site
```

To run it locally, point it at a site. Without `UPSTREAM_ORIGIN` it returns a `508` rather than forwarding to itself.

```sh
npx wrangler dev --var UPSTREAM_ORIGIN:http://localhost:3000
```

### Require access tokens on API paths

Set `CHECK_ACCESS_TOKENS = "true"` to require an Authorization header on every
request matching `API_PATHS` (default `/api/*`), including in monitor mode.
Leave public endpoints outside those patterns. The check defaults to off.
Set `DESCOPE_JWKS_URL` to the HTTPS `jwks_uri` in your Descope project's
discovery document. The worker checks the token signature (ES256 or RS256),
`DESCOPE_ISSUER`, `RESOURCE_URL` as audience, and expiry before forwarding.
Your API still enforces scopes and permissions.

For a DPoP-bound token the client must use the DPoP authorization scheme and
send a DPoP proof signed by the bound key. Proofs bind the method, public URL
without query or fragment, and access token. The worker accepts proofs within
60 seconds of its clock. The worker is stateless and does not store proof IDs, so a
captured proof can be replayed until its window ends. Have your API track `jti` if that matters.
The path check also matches decoded, lowercased and double-slash spellings, so `/%61pi/x` is guarded.
CORS preflight requests carry no token, so the worker passes them to your site to answer.
The worker caches the JWKS for 5 minutes, so a rotated signing key is accepted after that. A failed JWKS fetch returns `503`, and a missing or non-HTTPS `DESCOPE_JWKS_URL` returns `503` for every request.
