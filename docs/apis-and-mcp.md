# Exposing an API or an MCP server to agents

Your Poppy document names your issuer, lists the scopes you accept, and tells an agent how
a customer signs in. Then, unless you have filled in `apis`, it lists nothing the agent is
allowed to call.

That is a complete and useless integration. An agent sent to do something arrives, reads the
document, signs the customer in, gets a token — and then has no URL it can spend it at. A
website-only site is a real thing to be, and agents will browse it. But if you have an API,
or an MCP server, this is how you say so.

The discovery and sign-in half is [Integrating with middleware you already
have](integrating.md) and the [worker's README](../cloudflare/README.md). This is the other
half: what you point agents at, and what those endpoints owe them.

## Two kinds of API, and no third

Poppy 1.0 §7 defines exactly two values for an entry's `type`:

| `type` | What it means |
| --- | --- |
| `openapi` | An OpenAPI 3.0 or 3.1 description of the API |
| `mcp` | A remote MCP server on the Streamable HTTP transport, MCP 2025-06-18 or later |

An entry carries that `type`, a `url`, and a short `description`. The description is not
decoration — §3.1 says it is what helps an agent pick the right one when you list several.

Agents are told to skip types they don't recognise (§7), so a later version of the protocol
can add types without breaking anything you publish today. The same rule means an agent
built against an older draft will quietly ignore an entry it has never heard of rather than
refusing your document.

In the worker, the list is `POPPY_APIS`:

```toml
POPPY_APIS = """[
  {"url": "/openapi.json", "description": "Browse the catalog and place orders"},
  {"type": "mcp", "url": "/mcp", "description": "Product search and checkout"}
]"""
```

`type` defaults to `openapi` when you leave it out. A `url` may be a path, and is resolved
against the host the document was asked for, so a site reachable on two hostnames advertises
each visitor's own origin rather than hard-coding one.

## Scopes are yours, not each API's

This surprises people, so it is worth saying early: **scopes are company-wide.** There is no
scope field on an `apis` entry, and §4.7 leaves each company to define its own set. One
vocabulary covers your whole site — the website, the API, and the MCP server all draw on it.

Where you *describe* those scopes is the part with a choice in it. A description can live in
the `scopes` of an OAuth 2.0 security scheme inside an OpenAPI description you list, or in
`auth.scopes` in the Poppy document. When both describe the same scope, §4.7 says the agent
uses the one in `auth.scopes`.

That makes `auth.scopes` the override, which is the right default for anything a customer
reads. The sentence in your OpenAPI file was written for a developer; the one a customer
approves on a consent screen is a different sentence, and this is where you put it.

```toml
POPPY_SCOPES = """{"orders:read": "See your orders", "orders:write": "Place an order with your saved address and card"}"""
POPPY_SCOPE_HINTS = """{"orders:read": {"changes": "none", "personal_data": true}, "orders:write": {"changes": "irreversible", "personal_data": true}}"""
```

The hints say how consequential a scope is before an agent asks for it. They apply wherever
the scope is described, so you write them once.

## An OpenAPI description

The `url` points at the description itself, not at the API. An agent fetches it to learn
what you offer and which operation to call.

Two obligations come with listing one, both from §7:

- **Every listed API must accept the Session header** (§5.2). That is how an agent identifies
  itself and its user on a request that carries no access token.
- When you offer account access, it must accept your access tokens (§4.5) **and enforce
  their scopes.**

The second half of that is the one that gets skipped. Advertising `orders:write` and then
not checking it means every token is a full-privilege token, and the consent screen the
customer read was fiction.

Both land on the API itself. An edge in front of it can check a header and pass on what it
found, but only the API knows whether *this* operation is covered by what the customer
approved. The protocol leaves each API's schema to that API (§7) — there is no Poppy-shaped
REST API to conform to.

### Does it need its own metadata document?

Usually not. Poppy does not require protected resource metadata for every listed API, and
§4.5 is explicit that the domain's own metadata exists to find the issuer and does not make
any individual service need its own tokens. Left alone, the default token works at your API.

You need a document of its own only when the API accepts **only** tokens issued specifically
for it. Then it says so in its own metadata, an agent reads that before its first signed-in
call, and asks for a token naming that resource.

If you go that way, RFC 9728 §3.1 puts the well-known segment between the origin and the
path, so an API identified as `https://example.com/api/agent/v1` publishes at:

```
/.well-known/oauth-protected-resource/api/agent/v1
```

The worker answers for exactly two resources — your site's origin, and `RESOURCE_URL` — and
forwards every deeper path under that prefix to your origin untouched. So that document is
one **you** serve. That is deliberate: the worker will not answer for a resource it knows
nothing about with a document naming something else.

A service handed a token that was not issued for it answers `401` with `invalid_token` and
`resource_metadata` in the challenge (§4.5), which is how the agent discovers where to go
and get the right one.

## An MCP server

An MCP server listed in `apis` is doing two jobs at once. It is a Poppy API, so §7 applies.
It is also an OAuth 2.1 resource server under MCP's own authorization spec, with its own
MUSTs. Most of the work is satisfying both without noticing they are different documents.

### The rule where the two specs meet

Poppy §7 is short and absolute about this: the `resource` in the server's protected resource
metadata must equal the `url` you listed.

Get this wrong and nothing works, in a way that is hard to debug — the agent fetches the
metadata, finds a `resource` that disagrees with the URL it derived the metadata from, and
per §4.5 treats the metadata as absent. It then falls back to the default token, which your
server rejects, and the failure surfaces as an authorization problem rather than a typo.

So for a server at `https://example.com/mcp`:

```jsonc
// GET /.well-known/oauth-protected-resource/mcp  — served by YOUR origin, not the worker
{
  "resource": "https://example.com/mcp",
  "authorization_servers": ["https://api.descope.com/v1/apps/<your project ID>"],
  "scopes_supported": ["orders:read", "orders:write"],
  "bearer_methods_supported": ["header"]
}
```

`authorization_servers` with at least one entry is the only field MCP requires. Poppy §7 adds
that an MCP server offering account access must include your issuer there — the same issuer
your Poppy document names, so an agent that found you either way ends up at one place.

MCP's canonical-URI rules are worth reading once: no fragment, prefer no trailing slash, a
path is fine when you need one to identify the server. Whatever form you choose, the `url`
in `apis` and the `resource` in the metadata have to be the same string.

### Refusing a request

MCP requires a `401` for an invalid or expired token, with `WWW-Authenticate` pointing at
the metadata. The 2026-07-28 revision also describes a `403` with `error="insufficient_scope"`
carrying `scope` and `resource_metadata` when the token is real but doesn't cover the tool
being called.

Poppy §7 wants the same two shapes, and is specific about naming scopes in both: a `401`
with no error code when there is no token at all, with `scope` saying what is needed, and a
`403` with `insufficient_scope` and `scope` when the token falls short.

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp", scope="orders:read"
```

```
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="orders:write", resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp"
```

A `401` carrying no scope is the difference between an agent that goes and asks the customer
for the right permission and one that retries, fails, and falls back to asking them to sign
in again. The second reads as a broken integration.

Watch the quoting. `error_description` is somewhere a message of yours ends up inside a
header, and a `"` or `\` in it ends the quoted string early, so a parser swallows
`resource_metadata` into the description. [Integrating with middleware you already
have](integrating.md) has a helper that handles it.

### Validate the audience, and do not pass the token on

Two MCP requirements that are easy to read past, and expensive to get wrong:

**Check the token was issued for you.** An MCP server must only accept tokens that name it
as the audience, and must reject the rest. A token your customer approved for some other
service is not a token for yours, however valid its signature.

**Do not forward the token you were given.** MCP says plainly that a server must not pass
through the token it received from the client. If your MCP server calls an upstream API, it
acts as an OAuth client to that API and uses a separate token, issued by that API's
authorization server.

This is the one place where the obvious design is the wrong one. Forwarding the inbound
token is a single line of code and it collapses the audience check everywhere downstream:
every service behind you now accepts a token minted for your MCP server, and the confused
deputy it creates is exactly what the audience rule exists to prevent.

The supported way to get a downstream token is an exchange — RFC 8693 — against your
authorization server, which gives you a token with the right audience and the delegation
chain intact. The API gateway section of [Integrating with middleware you already
have](integrating.md#api-gateways) covers how that fits in front of services that already
check JWTs.

### Sender-constrained tokens

MCP's authorization spec does not mention DPoP, sender-constrained tokens, or mTLS binding.
Poppy does: §7 says access token errors follow RFC 6750, or RFC 9449 for a DPoP-bound token,
with a challenge for each scheme you accept.

So if you accept bound tokens on your MCP server, that is a Poppy obligation, not an MCP one,
and the challenge you send back is a `DPoP` challenge naming the algorithms you verify —
not a `Bearer` one. Refusing a DPoP-bound request with a `Bearer` challenge tells the client
to retry in a way that cannot work.

## What the edge does, and what stays yours

| | Worker | Your origin |
| --- | --- | --- |
| The Poppy document, including the `apis` list | yes | |
| Metadata for your site's origin and `RESOURCE_URL` | yes | |
| Metadata for an API or MCP server with its own identifier | | yes |
| `resource_metadata` added to a `401` your origin produced | yes | |
| The Session header on a listed API | | yes |
| Access token validation inside the MCP server | | yes |
| Audience checks and downstream token exchange | | yes |

The worker's job is discovery: it makes you findable and it decorates refusals so an agent
knows where to go. Deciding what a given token may do is the origin's, and keeping it there
is what makes the edge safe to deploy in front of a site it does not fully understand.

## Checklist

1. **List what you have.** Fill in `POPPY_APIS`. Without it the rest of the document is an
   invitation to nowhere.
2. **Describe your scopes once,** in `POPPY_SCOPES`, with `POPPY_SCOPE_HINTS` for how
   consequential each one is.
3. **Accept the Session header** on every listed API.
4. **Enforce the scopes** you advertised, rather than treating any valid token as full access.
5. **For an MCP server,** publish its protected resource metadata from your own origin, with
   `resource` exactly equal to the `url` you listed and your issuer in
   `authorization_servers`.
6. **Check the audience** on every token, and exchange for a new one before calling anything
   downstream.
7. **Name the scopes in your refusals,** on both the `401` and the `403`.
