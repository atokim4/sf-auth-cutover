const axios = require('axios');

async function auth(id, secret, user, pass) {
  const { data } = await axios.post(
    'https://login.salesforce.com/services/oauth2/token',
    `grant_type=password&client_id=${id}&client_secret=${secret}&username=${user}&password=${pass}`, // @expect oauth-password
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
  );
  return data.access_token;
}
module.exports = { auth };
