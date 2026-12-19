/**
 * A local stand-in for the parts of Salesforce that an integration touches while it logs in:
 * the OAuth token endpoint, SOAP login(), and REST calls that fail with INVALID_SESSION_ID once a
 * session expires. Error bodies are the documented ones where Salesforce publishes them; the rest
 * are marked "reported" or "invented" next to the code (see SOURCES.md).
 */
import { createPublicKey, verify, randomBytes, type KeyObject } from 'node:crypto';
import { Hono, type Context } from 'hono';

export type GrantType = 'password' | 'client_credentials' | 'jwt_bearer' | 'refresh_token' | 'soap_login' | 'other';

export interface StubClient {
  secret: string;
  /** Client credentials "Run As" user. Without it the flow is refused. */
  runAsUser?: string;
  /** PEM public key or certificate used to verify JWT bearer assertions for this client. */
  jwtPublicKeyPem?: string;
  /** Users pre-authorised for the JWT bearer flow (admin-approved). */
  jwtPreAuthorizedUsers?: string[];
}

export interface StubUser {
  password: string;
  securityToken?: string;
  userId: string;
}

export interface StubOptions {
  /** Host (with port in tests) that plays the org's My Domain. */
  myDomainHost: string;
  /** Generic login hosts. Client credentials is refused on these. */
  loginHosts?: string[];
  /** Before 2027-02-20 an org may still allow the username-password flow; after, it is blocked. */
  passwordFlow?: 'allowed' | 'blocked';
  /** SOAP login() retires with Summer '27. */
  soapLogin?: 'allowed' | 'retired';
  clients: Record<string, StubClient>;
  users: Record<string, StubUser>;
  /** Session lifetime. Salesforce does not return expires_in; sessions just stop working. */
  sessionTtlMs?: number;
  orgId?: string;
  /** Base URL returned as instance_url. Defaults to http(s)://myDomainHost of the request. */
  instanceUrl?: string;
  now?: () => number;
  /** Expose /__stub/* control routes (expire sessions, switch modes, read counters). Off by default. */
  control?: boolean;
}

export interface LoginHistoryEntry {
  at: number;
  loginSubType: string;
  status: string;
  application: string;
}

export interface StubState {
  tokenRequests: Record<GrantType, number>;
  restCalls: number;
  rest401: number;
  loginHistory: LoginHistoryEntry[];
  sessions: Map<string, { user: string; expiresAt: number }>;
}

const DEFAULT_LOGIN_HOSTS = ['login.salesforce.com', 'test.salesforce.com'];
const JWT_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
/** Salesforce accepts a JWT bearer assertion whose exp is at most a few minutes ahead. */
const JWT_MAX_LIFETIME_S = 5 * 60;

export interface Stub {
  app: Hono;
  state: StubState;
  options: Required<Omit<StubOptions, 'instanceUrl'>> & { instanceUrl?: string };
  /** Make every live session expire now (what an org session timeout does). */
  expireAllSessions(): void;
  setPasswordFlow(mode: 'allowed' | 'blocked'): void;
  setSoapLogin(mode: 'allowed' | 'retired'): void;
  resetCounters(): void;
}

function emptyCounters(): Record<GrantType, number> {
  return { password: 0, client_credentials: 0, jwt_bearer: 0, refresh_token: 0, soap_login: 0, other: 0 };
}

function oauthError(c: Context, status: 400 | 401, error: string, description: string) {
  return c.json({ error, error_description: description }, status);
}

function hostOf(c: Context): string {
  return (c.req.header('host') ?? new URL(c.req.url).host).toLowerCase();
}

function b64urlJson(part: string): unknown {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

function xmlEscape(s: string): string {
  return s.replace(/[<>&'"]/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

function xmlUnescape(s: string): string {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCharCode(Number(d)))
    .replace(/&amp;/g, '&');
}

function soapFault(code: string, message: string): string {
  return (
    '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"' +
    ' xmlns:sf="urn:fault.partner.soap.sforce.com"><soapenv:Body><soapenv:Fault>' +
    `<faultcode>sf:${code}</faultcode><faultstring>${xmlEscape(`${code}: ${message}`)}</faultstring>` +
    '</soapenv:Fault></soapenv:Body></soapenv:Envelope>'
  );
}

export function createStub(input: StubOptions): Stub {
  const options = {
    loginHosts: DEFAULT_LOGIN_HOSTS,
    passwordFlow: 'allowed' as const,
    soapLogin: 'allowed' as const,
    sessionTtlMs: 2 * 60 * 60 * 1000,
    orgId: '00D000000000001EAA',
    now: () => Date.now(),
    control: false,
    ...input,
  };
  options.myDomainHost = options.myDomainHost.toLowerCase();
  options.loginHosts = options.loginHosts.map((h) => h.toLowerCase());

  const state: StubState = {
    tokenRequests: emptyCounters(),
    restCalls: 0,
    rest401: 0,
    loginHistory: [],
    sessions: new Map(),
  };

  const jwtKeys = new Map<string, KeyObject>();
  for (const [id, client] of Object.entries(options.clients)) {
    if (client.jwtPublicKeyPem) jwtKeys.set(id, createPublicKey(client.jwtPublicKeyPem));
  }

  const instanceUrlFor = (c: Context): string => {
    if (options.instanceUrl) return options.instanceUrl.replace(/\/$/, '');
    const proto = new URL(c.req.url).protocol;
    return `${proto}//${options.myDomainHost}`;
  };

  const issue = (c: Context, username: string, application: string, loginSubType: string) => {
    const user = options.users[username];
    if (!user) throw new Error(`stub: unknown user ${username}`);
    const token = `${options.orgId}!${randomBytes(24).toString('base64url')}`;
    const now = options.now();
    state.sessions.set(token, { user: username, expiresAt: now + options.sessionTtlMs });
    state.loginHistory.push({ at: now, loginSubType, status: 'Success', application });
    const instanceUrl = instanceUrlFor(c);
    return {
      access_token: token,
      instance_url: instanceUrl,
      id: `${instanceUrl}/id/${options.orgId}/${user.userId}`,
      token_type: 'Bearer',
      issued_at: String(now),
      signature: randomBytes(32).toString('base64'),
      scope: 'api',
    };
  };

  const fail = (application: string, loginSubType: string, status: string) => {
    state.loginHistory.push({ at: options.now(), loginSubType, status, application });
  };

  const app = new Hono();

  app.post('/services/oauth2/token', async (c) => {
    const body = await c.req.parseBody();
    const field = (k: string): string | undefined => {
      const v = body[k];
      return typeof v === 'string' ? v : undefined;
    };
    const grant = field('grant_type');

    // client auth: body params or HTTP Basic (simple-salesforce uses Basic for client credentials)
    let clientId = field('client_id');
    let clientSecret = field('client_secret');
    const basic = c.req.header('authorization');
    if (basic?.startsWith('Basic ')) {
      const decoded = Buffer.from(basic.slice(6), 'base64').toString('utf8');
      const i = decoded.indexOf(':');
      if (i > 0) {
        clientId = decoded.slice(0, i);
        clientSecret = decoded.slice(i + 1);
      }
    }

    if (grant === 'password') {
      state.tokenRequests.password++;
      const app = clientId ?? '(none)';
      if (options.passwordFlow === 'blocked') {
        // Documented post-enforcement behaviour (help.salesforce.com 005461279).
        fail(app, 'OAuth Username-Password', 'OAuth Username-Password Flow Disabled');
        return oauthError(c, 400, 'invalid_grant', 'authentication failure');
      }
      const client = clientId ? options.clients[clientId] : undefined;
      if (!client) return oauthError(c, 400, 'invalid_client_id', 'client identifier invalid');
      if (client.secret !== clientSecret) return oauthError(c, 400, 'invalid_client', 'invalid client credentials');
      const username = field('username') ?? '';
      const user = options.users[username];
      const password = field('password') ?? '';
      const ok = user && (password === user.password || password === user.password + (user.securityToken ?? ''));
      if (!ok) {
        fail(app, 'OAuth Username-Password', 'Invalid Password');
        return oauthError(c, 400, 'invalid_grant', 'authentication failure');
      }
      return c.json(issue(c, username, app, 'OAuth Username-Password'));
    }

    if (grant === 'client_credentials') {
      state.tokenRequests.client_credentials++;
      const host = hostOf(c);
      if (host !== options.myDomainHost) {
        // Reported by integrators (not on a Salesforce page): the flow only works on the My Domain host.
        return oauthError(c, 400, 'invalid_grant', 'request not supported on this domain');
      }
      const client = clientId ? options.clients[clientId] : undefined;
      if (!client) return oauthError(c, 400, 'invalid_client_id', 'client identifier invalid');
      if (client.secret !== clientSecret) return oauthError(c, 400, 'invalid_client', 'invalid client credentials');
      if (!client.runAsUser) {
        // Reported message when no Run As user is selected.
        return oauthError(c, 400, 'invalid_grant', 'no client credentials user enabled');
      }
      // No refresh_token: client credentials never returns one.
      return c.json(issue(c, client.runAsUser, clientId!, 'OAuth Client Credentials'));
    }

    if (grant === JWT_GRANT) {
      state.tokenRequests.jwt_bearer++;
      const assertion = field('assertion') ?? '';
      const parts = assertion.split('.');
      if (parts.length !== 3) return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      const [h, p, s] = parts as [string, string, string];
      let header: { alg?: string };
      let claims: { iss?: string; sub?: string; aud?: string | string[]; exp?: number | string };
      try {
        header = b64urlJson(h) as typeof header;
        claims = b64urlJson(p) as typeof claims;
      } catch {
        return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      }
      if (header.alg !== 'RS256') return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      const key = claims.iss ? jwtKeys.get(claims.iss) : undefined;
      if (!key) return oauthError(c, 400, 'invalid_client_id', 'client identifier invalid');
      const sigOk = verify('RSA-SHA256', Buffer.from(`${h}.${p}`), key, Buffer.from(s, 'base64url'));
      if (!sigOk) return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      const allowedAud = new Set([
        ...options.loginHosts.map((x) => `https://${x}`),
        `https://${options.myDomainHost}`,
      ]);
      const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud ?? ''];
      if (!auds.some((a) => allowedAud.has(a.replace(/\/$/, '')))) {
        return oauthError(c, 400, 'invalid_grant', 'audience is invalid');
      }
      const nowS = Math.floor(options.now() / 1000);
      const exp = Number(claims.exp);
      if (!Number.isFinite(exp) || exp <= nowS) return oauthError(c, 400, 'invalid_grant', 'expired authorization code');
      if (exp > nowS + JWT_MAX_LIFETIME_S) return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      const sub = claims.sub ?? '';
      const client = options.clients[claims.iss!]!;
      if (!options.users[sub]) return oauthError(c, 400, 'invalid_grant', 'invalid assertion');
      if (!client.jwtPreAuthorizedUsers?.includes(sub)) {
        return oauthError(c, 400, 'invalid_grant', "user hasn't approved this consumer");
      }
      return c.json(issue(c, sub, claims.iss!, 'OAuth JWT Bearer'));
    }

    if (grant === 'refresh_token') {
      state.tokenRequests.refresh_token++;
      return oauthError(c, 400, 'invalid_grant', 'expired access/refresh token');
    }

    state.tokenRequests.other++;
    return oauthError(c, 400, 'unsupported_grant_type', 'grant type not supported');
  });

  app.post('/services/Soap/u/:version', async (c) => {
    state.tokenRequests.soap_login++;
    const xml = await c.req.text();
    if (!/<(?:\w+:)?login[\s>]/.test(xml)) {
      return c.body(soapFault('INVALID_OPERATION', 'stub only implements login()'), 500, { 'content-type': 'text/xml' });
    }
    if (options.soapLogin === 'retired') {
      // Invented: Salesforce has not published the post-Summer '27 fault body.
      fail('SOAP', 'SOAP Partner', 'Failed: API login() retired');
      return c.body(soapFault('INVALID_OPERATION', 'login() is not available in this API version'), 500, {
        'content-type': 'text/xml',
      });
    }
    const pick = (tag: string) => {
      const m = new RegExp(`<(?:\\w+:)?${tag}>([^<]*)</(?:\\w+:)?${tag}>`).exec(xml);
      return m ? xmlUnescape(m[1]!) : '';
    };
    const username = pick('username');
    const password = pick('password');
    const user = options.users[username];
    const ok = user && (password === user.password || password === user.password + (user.securityToken ?? ''));
    if (!ok) {
      fail('SOAP', 'SOAP Partner', 'Invalid Password');
      return c.body(
        soapFault('INVALID_LOGIN', 'Invalid username, password, security token; or user locked out.'),
        500,
        { 'content-type': 'text/xml' },
      );
    }
    const t = issue(c, username, 'SOAP', 'SOAP Partner');
    const version = c.req.param('version');
    const resp =
      '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"' +
      ' xmlns="urn:partner.soap.sforce.com"><soapenv:Body><loginResponse><result>' +
      `<metadataServerUrl>${t.instance_url}/services/Soap/m/${version}/${options.orgId}</metadataServerUrl>` +
      '<passwordExpired>false</passwordExpired><sandbox>false</sandbox>' +
      `<serverUrl>${t.instance_url}/services/Soap/u/${version}/${options.orgId}</serverUrl>` +
      `<sessionId>${t.access_token}</sessionId><userId>${user.userId}</userId>` +
      `<userInfo><organizationId>${options.orgId}</organizationId><userName>${xmlEscape(username)}</userName></userInfo>` +
      `<organizationId>${options.orgId}</organizationId>` +
      '</result></loginResponse></soapenv:Body></soapenv:Envelope>';
    return c.body(resp, 200, { 'content-type': 'text/xml' });
  });

  app.all('/services/data/*', (c) => {
    state.restCalls++;
    const auth = c.req.header('authorization') ?? '';
    const m = /^(?:Bearer|OAuth)\s+(.+)$/i.exec(auth);
    const session = m ? state.sessions.get(m[1]!) : undefined;
    if (!session || session.expiresAt <= options.now()) {
      state.rest401++;
      return c.json([{ message: 'Session expired or invalid', errorCode: 'INVALID_SESSION_ID' }], 401);
    }
    const path = new URL(c.req.url).pathname;
    if (/\/query\/?$/.test(path)) {
      return c.json({ totalSize: 1, done: true, records: [{ attributes: { type: 'Account' }, Id: '001000000000001AAA', Name: 'Stub Account' }] });
    }
    if (/\/limits\/?$/.test(path)) {
      return c.json({ DailyApiRequests: { Max: 15000, Remaining: 15000 - state.restCalls } });
    }
    return c.json({ ok: true, path, user: session.user });
  });

  if (options.control) {
    app.post('/__stub/expire', (c) => {
      const now = options.now();
      for (const s of state.sessions.values()) s.expiresAt = now - 1;
      return c.json({ expired: state.sessions.size });
    });
    app.post('/__stub/reset', (c) => {
      state.tokenRequests = emptyCounters();
      state.restCalls = 0;
      state.rest401 = 0;
      return c.json({ ok: true });
    });
    app.post('/__stub/mode', async (c) => {
      const b = (await c.req.json()) as { passwordFlow?: 'allowed' | 'blocked'; soapLogin?: 'allowed' | 'retired' };
      if (b.passwordFlow === 'allowed' || b.passwordFlow === 'blocked') options.passwordFlow = b.passwordFlow;
      if (b.soapLogin === 'allowed' || b.soapLogin === 'retired') options.soapLogin = b.soapLogin;
      return c.json({ passwordFlow: options.passwordFlow, soapLogin: options.soapLogin });
    });
    app.get('/__stub/state', (c) =>
      c.json({ tokenRequests: state.tokenRequests, restCalls: state.restCalls, rest401: state.rest401, loginHistory: state.loginHistory }),
    );
  }

  app.get('/id/:org/:user', (c) => c.json({ organization_id: c.req.param('org'), user_id: c.req.param('user') }));

  return {
    app,
    state,
    options,
    expireAllSessions() {
      const now = options.now();
      for (const s of state.sessions.values()) s.expiresAt = now - 1;
    },
    setPasswordFlow(mode) {
      options.passwordFlow = mode;
    },
    setSoapLogin(mode) {
      options.soapLogin = mode;
    },
    resetCounters() {
      state.tokenRequests = emptyCounters();
      state.restCalls = 0;
      state.rest401 = 0;
    },
  };
}
