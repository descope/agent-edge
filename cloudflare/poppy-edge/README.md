# @descope/poppy-edge

The company side of [Poppy](https://personalagentprotocol.org/docs/1.0/spec), for your own middleware. It uses
only `Request`, `Response`, `fetch` and `crypto.subtle`. Tested on Node; the Worker one folder up uses the
same source. Fastly Compute is untested, and so is the default key cache on Workers (the Worker here passes its own). Not on npm yet: run `npm pack` here and install the tarball.

```ts
import { tokenChallenge, verifyAccessToken } from "@descope/poppy-edge";

const options = {
  issuer: "https://api.descope.com/v1/apps/YOUR_PROJECT_ID",
  resourceUrl: "https://shop.example.com/api",
  resourceMetadataUrl: "https://shop.example.com/.well-known/oauth-protected-resource/api",
  scopes: ["orders:read"],
};

const result = await verifyAccessToken(request, options);
if (result.status === "refused") return result.response;
if (result.status === "signed-out") return tokenChallenge(options); // or serve your public route
// result.agent, result.user, result.scopes
```

| Result | Meaning |
| --- | --- |
| `verified` | Signature, `iss`, `aud`, expiry, `token_type: access_token` and, for a bound token, the DPoP proof all check out. |
| `signed-out` | No `Authorization` header, or one well-formed (RFC 9110) credential of another scheme, such as `Basic`. Forms outside that syntax, such as AWS signatures or `id:secret` keys, are `refused`. A bare token, more than one credential, or a Bearer or DPoP value that does not parse is `refused`. |
| `refused` | Send `response`: `401` for a bad token or proof, `503` when the issuer's keys cannot be read. |

Only OAuth access tokens are accepted: ID tokens, refresh tokens, session tokens and access key tokens are refused.

- `request.url` must be the public URL the agent called, or a DPoP proof will not match it. Check this if a proxy
  terminates TLS in front of you.
- Keys are cached in memory for five minutes. Pass `fetchJson` to cache them elsewhere or to route through a backend.
- A DPoP proof can be replayed for up to two minutes (`iat` may be 60 seconds either side). Record `jti` in your own store if that matters.
- Not included: enforcing scopes, the Poppy Session check, Web Bot Auth and the discovery files. Your API still
  authorizes each request.
