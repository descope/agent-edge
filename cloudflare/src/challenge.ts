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
  return addToBearer(existing.trim(), param);
}

/** Adds an auth-param to the Bearer challenge, which is not always the last one in the header. */
function addToBearer(header: string, param: string): string {
  // Blank out quoted values, keeping their length, so nothing inside one reads as a challenge.
  const bare = header.replace(/"(?:[^"\\]|\\.)*"/g, (quoted) => "_".repeat(quoted.length));
  const bearer = /(?:^|,)\s*Bearer(?![^\s,]|\s*=)/i.exec(bare);
  if (!bearer) return `${header}, Bearer ${param}`;
  const after = bearer.index + bearer[0].length;
  // The next challenge starts with a comma and a token that no `=` follows.
  const next = /,\s*[!#$%&'*+.^`|~\w-]+(?![!#$%&'*+.^`|~\w-]|\s*=)/.exec(bare.slice(after));
  const end = next ? after + next.index : header.length;
  const challenge = header.slice(0, end).trimEnd();
  return challenge + (/Bearer$/i.test(challenge) ? " " : ", ") + param + header.slice(end);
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
  return addToBearer(existing.trim(), `scope="${scopes.join(" ").replace(/["\\]/g, "")}"`);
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
