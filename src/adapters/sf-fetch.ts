/** fetch() for Salesforce REST that re-auths once through a shared TokenCache on 401 INVALID_SESSION_ID. */
import type { TokenCache } from './token-cache.js';

export interface SfFetchOptions {
  fetch?: typeof fetch;
}

export function createSfFetch(cache: TokenCache, opts: SfFetchOptions = {}) {
  const f = opts.fetch ?? fetch;
  return async function sfFetch(path: string, init: RequestInit = {}): Promise<Response> {
    let token = await cache.get();
    for (let attempt = 0; ; attempt++) {
      const headers = new Headers(init.headers);
      headers.set('authorization', `Bearer ${token.accessToken}`);
      const res = await f(new URL(path, token.instanceUrl), { ...init, headers });
      if (res.status !== 401 || attempt > 0) return res;
      const body = await res.clone().text();
      if (!body.includes('INVALID_SESSION_ID')) return res;
      await res.body?.cancel();
      token = await cache.invalidate(token.accessToken);
    }
  };
}
