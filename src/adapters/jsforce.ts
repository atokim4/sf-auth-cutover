/**
 * jsforce 3 glue. Typed structurally so jsforce stays the caller's dependency.
 *
 * Why it exists: a jsforce Connection that has oauth2.clientId gets jsforce's default OAuth refresh,
 * which needs a refresh token. Client credentials and JWT bearer never return one, so the first
 * expired session ends in "Unable to refresh session due to: No refresh token found in the connection".
 * Passing refreshFn backed by a shared TokenCache fixes that and keeps re-auth to one request.
 */
import type { TokenCache } from './token-cache.js';

type RefreshCallback = (err?: Error, accessToken?: string, res?: unknown) => void;
type RefreshFn = (conn: { accessToken?: string | null }, callback: RefreshCallback) => void;

export function jsforceRefreshFn(cache: TokenCache): RefreshFn {
  return (conn, callback) => {
    cache.invalidate(conn.accessToken ?? '').then(
      (t) => callback(undefined, t.accessToken, { access_token: t.accessToken, instance_url: t.instanceUrl }),
      (err: unknown) => callback(err instanceof Error ? err : new Error(String(err))),
    );
  };
}

export interface JsforceConnectionCtor<C> {
  new (config: {
    instanceUrl: string;
    accessToken: string;
    version?: string;
    refreshFn: RefreshFn;
    [k: string]: unknown;
  }): C;
}

/** Build a jsforce Connection from the shared cache. Safe to call once per worker/request. */
export async function connectJsforce<C>(
  Connection: JsforceConnectionCtor<C>,
  cache: TokenCache,
  extra: { version?: string; [k: string]: unknown } = {},
): Promise<C> {
  const t = await cache.get();
  return new Connection({ ...extra, instanceUrl: t.instanceUrl, accessToken: t.accessToken, refreshFn: jsforceRefreshFn(cache) });
}
