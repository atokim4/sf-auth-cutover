import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { RunningStub } from '../src/stub/listen.js';
import { TokenCache, type SalesforceToken } from '../src/adapters/token-cache.js';
import { clientCredentials, jwtBearer } from '../src/adapters/flows.js';
import { createSfFetch } from '../src/adapters/sf-fetch.js';
import { SalesforceAuthError } from '../src/adapters/errors.js';
import { CLIENT_ID, CLIENT_SECRET, USER, keys, startStub } from './helpers.js';

const tok = (n: number): SalesforceToken => ({ accessToken: `t${n}`, instanceUrl: 'http://x', obtainedAt: n });

describe('TokenCache unit', () => {
  it('shares one in-flight fetch between concurrent callers', async () => {
    let calls = 0;
    const cache = new TokenCache(async () => {
      calls++;
      await new Promise((r) => setTimeout(r, 10));
      return tok(calls);
    });
    const got = await Promise.all(Array.from({ length: 10 }, () => cache.get()));
    expect(calls).toBe(1);
    expect(new Set(got.map((g) => g.accessToken)).size).toBe(1);
  });

  it('invalidate with an already-replaced token does not fetch again', async () => {
    let calls = 0;
    const cache = new TokenCache(async () => tok(++calls));
    const first = await cache.get();
    const second = await cache.invalidate(first.accessToken);
    expect(second.accessToken).toBe('t2');
    const third = await cache.invalidate(first.accessToken); // stale holder arrives late
    expect(third.accessToken).toBe('t2');
    expect(calls).toBe(2);
  });

  it('does not cache failures', async () => {
    let calls = 0;
    const cache = new TokenCache(async () => {
      calls++;
      if (calls === 1) throw new Error('boom');
      return tok(calls);
    });
    await expect(cache.get()).rejects.toThrow('boom');
    expect((await cache.get()).accessToken).toBe('t2');
  });

  it('maxAgeMs refreshes proactively', async () => {
    let now = 0;
    let calls = 0;
    const cache = new TokenCache(async () => ({ ...tok(++calls), obtainedAt: now }), { maxAgeMs: 100, now: () => now });
    await cache.get();
    now = 99;
    await cache.get();
    now = 100;
    await cache.get();
    expect(calls).toBe(2);
  });
});

describe('flows + sfFetch against the stub', () => {
  let stub: RunningStub;
  beforeEach(async () => (stub = await startStub()));
  afterEach(async () => stub.close());

  it('refuses a generic login host for client credentials before any request', () => {
    expect(() => clientCredentials({ myDomainUrl: 'https://login.salesforce.com', clientId: 'a', clientSecret: 'b' })).toThrow(/My Domain/);
  });

  it('surfaces Salesforce errors as SalesforceAuthError', async () => {
    const f = clientCredentials({ myDomainUrl: stub.myDomainUrl, clientId: CLIENT_ID, clientSecret: 'wrong' });
    const err = await f().catch((e) => e);
    expect(err).toBeInstanceOf(SalesforceAuthError);
    expect(err.error).toBe('invalid_client');
  });

  it('JWT bearer fetcher gets a token', async () => {
    const f = jwtBearer({ tokenUrl: stub.loginUrl, audience: `https://${stub.options.loginHosts[0]}`, clientId: CLIENT_ID, username: USER, privateKeyPem: keys.privateKey });
    expect((await f()).instanceUrl).toBe(stub.myDomainUrl);
  });

  it('client credentials over HTTP Basic works too', async () => {
    const f = clientCredentials({ myDomainUrl: stub.myDomainUrl, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, basicAuth: true });
    expect((await f()).accessToken).toMatch(/!/);
  });

  it.each([2, 4, 8, 16])('N=%i raw fetch workers after a timeout: naive = N token requests, cache = 1', async (n) => {
    const fetcher = clientCredentials({ myDomainUrl: stub.myDomainUrl, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
    // naive: shared variable, every worker that sees 401 re-auths
    let shared = await fetcher();
    const naiveCall = async () => {
      const call = (t: SalesforceToken) => fetch(`${t.instanceUrl}/services/data/v62.0/limits`, { headers: { authorization: `Bearer ${t.accessToken}` } });
      let res = await call(shared);
      if (res.status === 401) {
        shared = await fetcher();
        res = await call(shared);
      }
      return res.status;
    };
    stub.expireAllSessions();
    stub.resetCounters();
    expect(await Promise.all(Array.from({ length: n }, naiveCall))).toEqual(Array(n).fill(200));
    expect(stub.state.tokenRequests.client_credentials).toBe(n);

    const cache = new TokenCache(fetcher);
    const sfFetch = createSfFetch(cache);
    await sfFetch('/services/data/v62.0/limits');
    stub.expireAllSessions();
    stub.resetCounters();
    const statuses = await Promise.all(Array.from({ length: n }, () => sfFetch('/services/data/v62.0/limits').then((r) => r.status)));
    expect(statuses).toEqual(Array(n).fill(200));
    expect(stub.state.tokenRequests.client_credentials).toBe(1);
  });
});
