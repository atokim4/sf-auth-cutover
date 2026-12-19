import jsforce from 'jsforce';

const oauth = new jsforce.OAuth2({ clientId: 'id', clientSecret: 'secret' });
export const a = (u: string, p: string) => oauth.authenticate(u, p); // @expect oauth-password
export const b = (c: jsforce.Connection, u: string, p: string) => c.loginBySoap(u, p); // @expect soap-login
export const d = (c: jsforce.Connection, u: string, p: string) => c.loginByOAuth2(u, p); // @expect oauth-password
