// nforce8: createConnection + authenticate with a username and password = OAuth password grant
const nforce = require('nforce8');

const org = nforce.createConnection({
  clientId: process.env.SF_CLIENT_ID,
  clientSecret: process.env.SF_CLIENT_SECRET,
  redirectUri: 'http://localhost:3000/oauth/_callback',
  mode: 'single',
});

async function connect() {
  await org.authenticate({ username: process.env.SF_USERNAME, password: process.env.SF_PASSWORD }); // @expect oauth-password
  return org;
}

module.exports = { connect };
