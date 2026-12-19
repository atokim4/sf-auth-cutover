import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import jsforce from 'jsforce';
import type { RunningStub } from '../src/stub/listen.js';
import { TokenCache } from '../src/adapters/token-cache.js';
import { clientCredentials } from '../src/adapters/flows.js';
import { connectJsforce } from '../src/adapters/jsforce.js';
import { CLIENT_ID, CLIENT_SECRET, PASSWORD, SEC_TOKEN, USER, startStub } from './helpers.js';

const { Connection } = jsforce;
let stub: RunningStub;
beforeEach(async () => (stub = await startStub()));
afterEach(async () => stub.close());

const SOQL = 'SELECT Id, Name FROM Account';

describe('jsforce 3.13.4 against the stub', () => {
  it('conn.login with an oauth2 client = password grant, broken after Feb 20 2027', async () => {
    const conn = new Connection({ oauth2: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, loginUrl: stub.loginUrl } });
    await conn.login(USER, PASSWORD + SEC_TOKEN);
    expect(stub.state.tokenRequests.password).toBe(1);
    stub.setPasswordFlow('blocked');
    const again = new Connection({ oauth2: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, loginUrl: stub.loginUrl } });
    await expect(again.login(USER, PASSWORD + SEC_TOKEN)).rejects.toThrow(/authentication failure/);
  });

  it('conn.login without an oauth2 client = SOAP login(), broken after Summer 27', async () => {
    const conn = new Connection({ loginUrl: stub.loginUrl, logLevel: 'FATAL' });
    await conn.login(USER, PASSWORD + SEC_TOKEN);
    expect(stub.state.tokenRequests.soap_login).toBe(1);
    stub.setSoapLogin('retired');
    await expect(new Connection({ loginUrl: stub.loginUrl, logLevel: 'FATAL' }).login(USER, PASSWORD + SEC_TOKEN)).rejects.toThrow(/INVALID_OPERATION/);
  });

  it('the obvious migration (authorize client_credentials) dies at the first session timeout', async () => {
    const conn = new Connection({ oauth2: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, loginUrl: stub.myDomainUrl } });
    await conn.authorize({ grant_type: 'client_credentials' });
    expect((await conn.query(SOQL)).totalSize).toBe(1);
    stub.expireAllSessions();
    await expect(conn.query(SOQL)).rejects.toThrow(/No refresh token found in the connection/);
  });

  it('connectJsforce + TokenCache survives the timeout with one re-auth', async () => {
    const cache = new TokenCache(clientCredentials({ myDomainUrl: stub.myDomainUrl, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }));
    const conn = await connectJsforce(Connection, cache);
    expect((await conn.query(SOQL)).totalSize).toBe(1);
    stub.expireAllSessions();
    expect((await conn.query(SOQL)).totalSize).toBe(1);
    expect(stub.state.tokenRequests.client_credentials).toBe(2);
  });

  it.each([2, 4, 8, 16])('N=%i connections after a timeout: per-connection re-auth = N requests, shared cache = 1', async (n) => {
    // baseline: each worker has its own connection with its own client-credentials refreshFn
    const naiveRefresh = (conn: any, cb: (e?: Error, t?: string) => void) => {
      const o = new Connection({ oauth2: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, loginUrl: stub.myDomainUrl } });
      o.authorize({ grant_type: 'client_credentials' }).then(() => cb(undefined, o.accessToken!), cb);
    };
    const seed = new Connection({ oauth2: { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, loginUrl: stub.myDomainUrl } });
    await seed.authorize({ grant_type: 'client_credentials' });
    const naive = Array.from({ length: n }, () => new Connection({ instanceUrl: seed.instanceUrl, accessToken: seed.accessToken!, refreshFn: naiveRefresh }));
    stub.expireAllSessions();
    stub.resetCounters();
    await Promise.all(naive.map((c) => c.query(SOQL)));
    expect(stub.state.tokenRequests.client_credentials).toBe(n);

    const cache = new TokenCache(clientCredentials({ myDomainUrl: stub.myDomainUrl, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }));
    const shared = await Promise.all(Array.from({ length: n }, () => connectJsforce(Connection, cache)));
    stub.expireAllSessions();
    stub.resetCounters();
    await Promise.all(shared.map((c) => c.query(SOQL)));
    expect(stub.state.tokenRequests.client_credentials).toBe(1);
  });
});
