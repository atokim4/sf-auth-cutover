import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { RunningStub } from '../src/stub/listen.js';
import { signJwtAssertion } from '../src/adapters/flows.js';
import { CLIENT_ID, CLIENT_SECRET, PASSWORD, SEC_TOKEN, USER, keys, startStub } from './helpers.js';

let stub: RunningStub;
beforeEach(async () => (stub = await startStub()));
afterEach(async () => stub.close());

const token = (base: string, form: Record<string, string>) =>
  fetch(`${base}/services/oauth2/token`, { method: 'POST', body: new URLSearchParams(form) });

describe('stub token endpoint', () => {
  it('password grant works before enforcement and fails with the documented body after', async () => {
    const form = { grant_type: 'password', client_id: CLIENT_ID, client_secret: CLIENT_SECRET, username: USER, password: PASSWORD + SEC_TOKEN };
    expect((await token(stub.loginUrl, form)).status).toBe(200);
    stub.setPasswordFlow('blocked');
    const res = await token(stub.loginUrl, form);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_grant', error_description: 'authentication failure' });
    expect(stub.state.loginHistory.at(-1)?.status).toBe('OAuth Username-Password Flow Disabled');
  });

  it('client credentials: refused on the login host, works on My Domain, no refresh token', async () => {
    const form = { grant_type: 'client_credentials', client_id: CLIENT_ID, client_secret: CLIENT_SECRET };
    const onLogin = await token(stub.loginUrl, form);
    expect(onLogin.status).toBe(400);
    expect((await onLogin.json()).error_description).toBe('request not supported on this domain');
    const ok = await token(stub.myDomainUrl, form);
    expect(ok.status).toBe(200);
    const j = await ok.json();
    expect(j.refresh_token).toBeUndefined();
    expect(j.instance_url).toBe(stub.myDomainUrl);
  });

  it('client credentials without a Run As user is refused', async () => {
    stub.options.clients[CLIENT_ID]!.runAsUser = undefined;
    const res = await token(stub.myDomainUrl, { grant_type: 'client_credentials', client_id: CLIENT_ID, client_secret: CLIENT_SECRET });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_grant');
  });

  it('JWT bearer verifies RS256, audience and expiry', async () => {
    const good = signJwtAssertion({ clientId: CLIENT_ID, username: USER, privateKeyPem: keys.privateKey, audience: 'https://' + stub.options.loginHosts[0] });
    const grant = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    expect((await token(stub.loginUrl, { grant_type: grant, assertion: good })).status).toBe(200);

    const tampered = good.slice(0, -4) + (good.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    expect((await (await token(stub.loginUrl, { grant_type: grant, assertion: tampered })).json()).error_description).toBe('invalid assertion');

    const badAud = signJwtAssertion({ clientId: CLIENT_ID, username: USER, privateKeyPem: keys.privateKey, audience: 'https://evil.example' });
    expect((await (await token(stub.loginUrl, { grant_type: grant, assertion: badAud })).json()).error_description).toBe('audience is invalid');

    const expired = signJwtAssertion({ clientId: CLIENT_ID, username: USER, privateKeyPem: keys.privateKey, audience: 'https://' + stub.options.loginHosts[0], now: () => Date.now() - 600_000 });
    expect((await (await token(stub.loginUrl, { grant_type: grant, assertion: expired })).json()).error_description).toBe('expired authorization code');
  });

  it('REST returns 401 INVALID_SESSION_ID after the session expires', async () => {
    const j = await (await token(stub.myDomainUrl, { grant_type: 'client_credentials', client_id: CLIENT_ID, client_secret: CLIENT_SECRET })).json();
    const q = () => fetch(`${j.instance_url}/services/data/v62.0/query?q=SELECT+Id+FROM+Account`, { headers: { authorization: `Bearer ${j.access_token}` } });
    expect((await q()).status).toBe(200);
    stub.expireAllSessions();
    const res = await q();
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual([{ message: 'Session expired or invalid', errorCode: 'INVALID_SESSION_ID' }]);
  });

  it('SOAP login() works until retired', async () => {
    const env = `<se:Envelope xmlns:se="http://schemas.xmlsoap.org/soap/envelope/"><se:Body><login xmlns="urn:partner.soap.sforce.com"><username>${USER}</username><password>${PASSWORD}${SEC_TOKEN}</password></login></se:Body></se:Envelope>`;
    const soap = () => fetch(`${stub.loginUrl}/services/Soap/u/62.0`, { method: 'POST', body: env, headers: { 'content-type': 'text/xml', soapaction: '""' } });
    const ok = await soap();
    expect(ok.status).toBe(200);
    expect(await ok.text()).toContain('<sessionId>');
    stub.setSoapLogin('retired');
    const gone = await soap();
    expect(gone.status).toBe(500);
    expect(await gone.text()).toContain('INVALID_OPERATION');
  });
});
