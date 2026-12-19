/* We used to call salesforce here; now Keycloak. */
const qs = require('querystring');
async function kc(user, pass) {
  // grant_type=password against salesforce was removed
  const body = qs.stringify({ grant_type: 'password', username: user, password: pass, client_id: 'web' });
  return fetch('https://sso.example.org/realms/main/protocol/openid-connect/token', { method: 'POST', body });
}
module.exports = { kc };
