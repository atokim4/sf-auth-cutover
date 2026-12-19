/**
 * Single-flight token cache for flows that have no refresh token (client credentials, JWT bearer).
 *
 * The bug it prevents: N workers share one integration user, the session times out, all N get
 * 401 INVALID_SESSION_ID at once, and all N run the token request. With this cache they share one
 * request, and a worker holding an already-replaced token gets the new one without asking again.
 */
export interface SalesforceToken {
  accessToken: string;
  instanceUrl: string;
  /** ms epoch when we got it */
  obtainedAt: number;
}

export type TokenFetcher = () => Promise<SalesforceToken>;

export interface TokenCacheOptions {
  /**
   * Proactively re-auth after this age. Salesforce token responses carry no expires_in, so the
   * default is 0 (never): rely on the 401 path. Set it a bit under the org's session timeout to
   * avoid the first failed call.
   */
  maxAgeMs?: number;
  now?: () => number;
}

export class TokenCache {
  private current: SalesforceToken | undefined;
  private inflight: Promise<SalesforceToken> | undefined;
  private fetches = 0;
  private readonly maxAgeMs: number;
  private readonly now: () => number;

  constructor(
    private readonly fetchToken: TokenFetcher,
    opts: TokenCacheOptions = {},
  ) {
    this.maxAgeMs = opts.maxAgeMs ?? 0;
    this.now = opts.now ?? Date.now;
  }

  /** How many token requests this cache has made. */
  get fetchCount(): number {
    return this.fetches;
  }

  /** Current token, fetching one (once, shared) if there is none or it is too old. */
  async get(): Promise<SalesforceToken> {
    const t = this.current;
    if (t && !(this.maxAgeMs > 0 && this.now() - t.obtainedAt >= this.maxAgeMs)) return t;
    return this.refresh();
  }

  /**
   * Call after a 401 with the token that failed. Re-auths only if that token is still the current
   * one; if another caller already replaced it, returns the replacement.
   */
  async invalidate(staleAccessToken: string): Promise<SalesforceToken> {
    if (this.inflight) return this.inflight;
    const t = this.current;
    if (t && t.accessToken !== staleAccessToken) return t;
    return this.refresh();
  }

  /** Forget the token (for example after rotating the client secret). */
  clear(): void {
    this.current = undefined;
  }

  private refresh(): Promise<SalesforceToken> {
    if (this.inflight) return this.inflight;
    this.fetches++;
    const p = this.fetchToken().then(
      (tok) => {
        this.current = tok;
        return tok;
      },
      (err: unknown) => {
        // never cache a failure: the next caller tries again
        this.current = undefined;
        throw err;
      },
    );
    this.inflight = p;
    const done = () => {
      if (this.inflight === p) this.inflight = undefined;
    };
    p.then(done, done);
    return p;
  }
}
