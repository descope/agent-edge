/**
 * Adds resource_metadata to a 401's WWW-Authenticate header (RFC 9728 section 5.1),
 * so MCP and OAuth clients can discover the authorization server on their own.
 *
 * - No header: returns a new Bearer challenge.
 * - A Bearer challenge without resource_metadata: appends the parameter.
 * - Already has resource_metadata: returns the header unchanged.
 * - Another scheme, such as Basic: adds a Bearer challenge after it.
 */
export function withResourceMetadata(existing: string | null, metadataUrl: string): string {
  const param = `resource_metadata="${metadataUrl}"`;
  if (!existing || existing.trim() === "") return `Bearer ${param}`;
  if (/resource_metadata\s*=/i.test(existing)) return existing;
  if (/^\s*Bearer\s*$/i.test(existing)) return `Bearer ${param}`;
  if (/^\s*Bearer\s+/i.test(existing)) return `${existing.trim()}, ${param}`;
  return `${existing.trim()}, Bearer ${param}`;
}

/**
 * Adds the scopes a refusal needs, when the challenge does not already name them.
 *
 * Poppy section 7 asks for them in both refusals, and is specific about the 401: a request
 * with no token gets 401 "with no error code", and "the challenge's `scope` attribute names
 * the scopes needed [...] The Personal Agent handles it as `insufficient_scope`."
 *
 * A bare 401 is the difference between an agent that goes and asks the person for the right
 * scope and one that retries, fails again, and falls back to asking them to sign in — which
 * reads as a broken integration rather than a missing attribute.
 *
 * An existing `scope` is left alone: the origin knows which scopes *this* operation needs,
 * and the configured list is only the resource's whole vocabulary.
 */
export function withScope(existing: string, scopes: string[]): string {
  if (scopes.length === 0) return existing;
  // Only a real auth-param counts. `scope=` inside a quoted value is prose — an origin that
  // writes error_description="needs scope=orders:write" has named no scope the agent can
  // parse, and leaving the challenge alone there is exactly the case this function is for.
  const bare = existing.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  if (/[,\s]scope\s*=/i.test(bare) || /^\s*\w+\s+scope\s*=/i.test(bare)) return existing;
  return `${existing.trim()}, scope="${scopes.join(" ")}"`;
}

/**
 * A value safe to put between the quotes of an auth-param (RFC 7230 section 3.2.6).
 *
 * Two separate hazards. Anything outside printable ASCII cannot go in a header at all —
 * setting one throws — so it is flattened. And `"` or `\` would end the quoted string
 * early, so that a parser reads the parameters after it as part of this one: a reason that
 * quotes back something the caller chose is enough to swallow `resource_metadata`.
 */
export function quoted(value: string): string {
  return value.replace(/[^ -~]+/g, " ").replace(/[\\"]/g, "'");
}

/**
 * Returns a copy of a refusal with the discovery challenge added, and the resource's scopes
 * when the origin named none.
 */
export function addDiscoveryChallenge(response: Response, metadataUrl: string, scopes: string[] = []): Response {
  const updated = new Response(response.body, response);
  updated.headers.set(
    "www-authenticate",
    withScope(withResourceMetadata(response.headers.get("www-authenticate"), metadataUrl), scopes),
  );
  return updated;
}
