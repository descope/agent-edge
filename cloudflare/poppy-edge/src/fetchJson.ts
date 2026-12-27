/**
 * Fetches and parses JSON. `refresh` asks for a cached answer to be read again, which a
 * fetcher may decline.
 */
export type JsonFetcher = (url: string, options?: { refresh?: boolean }) => Promise<unknown>;

const TTL_MS = 300_000;
const REFRESH_COOLDOWN_MS = 60_000;
// Only finished results are shared: Workers ties a pending fetch to the request that started it.
const cache = new Map<string, { at: number; value: unknown }>();
const refreshes = new Map<string, { at: number; ok: boolean }>();

/** In memory, so one copy per process or isolate. Only ever asked for the issuer's URLs. */
export const fetchJson: JsonFetcher = async (url, options) => {
  const hit = cache.get(url);
  if (!options?.refresh) return hit && Date.now() - hit.at < TTL_MS ? hit.value : load(url);
  // A forged kid asks for a refresh, so they are rate-limited. While one is pending or has
  // failed, an unknown kid is unverifiable, not invalid.
  const last = refreshes.get(url);
  if (last && Date.now() - last.at < REFRESH_COOLDOWN_MS) {
    if (last.ok && hit) return hit.value;
    throw new Error("key refresh unavailable");
  }
  const attempt = { at: Date.now(), ok: false };
  refreshes.set(url, attempt);
  const value = await load(url);
  attempt.ok = true;
  return value;
};

async function load(url: string): Promise<unknown> {
  const value = await read(url);
  cache.set(url, { at: Date.now(), value });
  return value;
}

async function read(url: string): Promise<unknown> {
  const response = await fetch(url, {
    headers: { accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(3000),
  });
  if (!response.ok) throw new Error(`fetch failed (${response.status})`);
  return response.json();
}
