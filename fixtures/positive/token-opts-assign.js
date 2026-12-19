// grant options built by property assignment before POSTing to the Salesforce token endpoint
const LOGIN_URI = 'https://login.salesforce.com/services/oauth2/token';

function tokenOptions(opts) {
  const body = { client_id: opts.clientId, client_secret: opts.clientSecret };
  if (opts.username && opts.password) {
    body.grant_type = 'password'; // @expect oauth-password
    body.username = opts.username;
    body.password = opts.password + (opts.securityToken || '');
  } else {
    body['grant_type'] = 'client_credentials'; // @expect client-credentials
  }
  return { uri: LOGIN_URI, form: body };
}

module.exports = { tokenOptions };
