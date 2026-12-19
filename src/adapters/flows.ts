/** Token fetchers for the two server-to-server flows Salesforce keeps: client credentials and JWT bearer. */
import { createSign } from 'node:crypto';
import { readTokenError } from './errors.js';
import type { SalesforceToken, TokenFetcher } from './token-cache.js';

const GENERIC_LOGIN_HOSTS = new Set(['login.salesforce.com', 'test.salesforce.com']);

type FetchLike = typeof fetch;

interface TokenResponse {
  access_token?: string;
  instance_url?: string;
}

function normaliseBase(url: string): URL {
  const u = new URL(url);
  if (u.pathname !== '/' && u.pathname !== '') u.pathname = '/';
  return u;
}

async function postToken(f: FetchLike, base: URL, form: Record<string, string>, headers: Record<string, string> = {}): Promise<SalesforceToken> {
  const res = await f(new URL('/services/oauth2/token', base), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...headers },
    body: new URLSearchParams(form).toString(),
  });
  if (!res.ok) throw await readTokenError(res);
  const j = (await res.json()) as TokenResponse;
  if (!j.access_token || !j.instance_url) throw new Error('token response missing access_token or instance_url');
  return { accessToken: j.access_token, instanceUrl: j.instance_url, obtainedAt: Date.now() };
}

export interface ClientCredentialsConfig {
  /** https://<yourdomain>.my.salesforce.com (login.salesforce.com does not take this flow) */
  myDomainUrl: string;
  clientId: string;
  clientSecret: string;
  /** send credentials as HTTP Basic instead of form fields */
  basicAuth?: boolean;
  fetch?: FetchLike;
}

export function clientCredentials(cfg: ClientCredentialsConfig): TokenFetcher {
  const base = normaliseBase(cfg.myDomainUrl);
  if (GENERIC_LOGIN_HOSTS.has(base.hostname)) {
    throw new Error(
      `client credentials needs your My Domain URL (https://<domain>.my.salesforce.com), not ${base.hostname}`,
    );
  }
  if (!cfg.clientId || !cfg.clientSecret) throw new Error('clientId and clientSecret are required');
  const f = cfg.fetch ?? fetch;
  return () =>
    cfg.basicAuth
      ? postToken(f, base, { grant_type: 'client_credentials' }, {
          authorization: `Basic ${Buffer.from(`${cfg.clientId}:${cfg.clientSecret}`).toString('base64')}`,
        })
      : postToken(f, base, { grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret });
}

export interface JwtBearerConfig {
  /** Where to POST the assertion: My Domain, or login/test.salesforce.com */
  tokenUrl: string;
  /** aud claim. Defaults to https://login.salesforce.com (use https://test.salesforce.com for sandboxes). */
  audience?: string;
  clientId: string;
  /** the integration user's username (sub claim) */
  username: string;
  /** PEM private key matching the certificate uploaded to the app */
  privateKeyPem: string;
  /** assertion lifetime in seconds; Salesforce wants a few minutes at most */
  lifetimeSeconds?: number;
  fetch?: FetchLike;
  now?: () => number;
}

export function signJwtAssertion(cfg: Omit<JwtBearerConfig, 'tokenUrl' | 'fetch'> & { audience: string }): string {
  const nowS = Math.floor((cfg.now ?? Date.now)() / 1000);
  const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const head = enc({ alg: 'RS256' });
  const body = enc({ iss: cfg.clientId, sub: cfg.username, aud: cfg.audience, exp: nowS + (cfg.lifetimeSeconds ?? 180) });
  const sig = createSign('RSA-SHA256').update(`${head}.${body}`).sign(cfg.privateKeyPem).toString('base64url');
  return `${head}.${body}.${sig}`;
}

export function jwtBearer(cfg: JwtBearerConfig): TokenFetcher {
  const base = normaliseBase(cfg.tokenUrl);
  const audience = cfg.audience ?? 'https://login.salesforce.com';
  const f = cfg.fetch ?? fetch;
  return () =>
    postToken(f, base, {
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: signJwtAssertion({ ...cfg, audience }),
    });
}
