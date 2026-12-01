import type { JsonFetcher } from "./agentDetection";

const MAX_DIRECTORY_BYTES = 64_000;

/**
 * How long a refresh of one URL holds off the next (seconds).
 *
 * A refresh is asked for when a token names a key the cached set doesn't have, which is
 * what a rotation looks like from here. But anyone can mint a token naming a made-up key,
 * so without this a stream of forged tokens would mean a fetch per request. One rotation
 * costs one fetch; a flood costs one fetch too, and is answered from the cached set.
 */
const REFRESH_COOLDOWN_SECONDS = 60;

/** Fetches agent key directories and caches them at the edge. */
export function cachedJsonFetcher(ctx: ExecutionContext, ttlSeconds = 3600): JsonFetcher {
  return async (url: string, options?: { refresh?: boolean }) => {
    const cache = caches.default;
    const cacheKey = new Request(url, { method: "GET" });

    if (!(options?.refresh && (await claimRefresh(cache, ctx, url)))) {
      const cached = await cache.match(cacheKey);
      if (cached) return JSON.parse(await cached.text());
    }

    // The URL comes from the request, so don't follow redirects past the https check.
    const upstream = await fetch(url, {
      headers: { accept: "application/http-message-signatures-directory+json, application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(3000),
    });
    if (!upstream.ok) throw new Error(`key directory fetch failed (${upstream.status})`);

    const body = await readCapped(upstream, MAX_DIRECTORY_BYTES);
    const parsed = JSON.parse(body);

    const toCache = new Response(body, {
      headers: { "content-type": "application/json", "cache-control": `public, max-age=${ttlSeconds}` },
    });
    ctx.waitUntil(cache.put(cacheKey, toCache));
    return parsed;
  };
}

/**
 * True when this refresh may go to the network. The claim is a cache entry of its own, so
 * it is shared by every request in the colo and needs no state in the isolate, which lives
 * only as long as the requests that happen to land on it.
 */
async function claimRefresh(cache: Cache, ctx: ExecutionContext, url: string): Promise<boolean> {
  const marker = new Request(`https://refresh-cooldown.invalid/${encodeURIComponent(url)}`, { method: "GET" });
  if (await cache.match(marker)) return false;
  ctx.waitUntil(
    cache.put(
      marker,
      new Response("", { headers: { "cache-control": `public, max-age=${REFRESH_COOLDOWN_SECONDS}` } }),
    ),
  );
  return true;
}

/** Reads a response body as text, stopping as soon as it passes maxBytes. */
async function readCapped(response: Response, maxBytes: number): Promise<string> {
  const declared = Number(response.headers.get("content-length"));
  if (declared > maxBytes) {
    await response.body?.cancel();
    throw new Error("key directory too large");
  }
  if (!response.body) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("key directory too large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}
