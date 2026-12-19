import jsforce from 'jsforce';

const conn = new jsforce.Connection({
  oauth2: {
    clientId: process.env.SF_CLIENT_ID,
    clientSecret: process.env.SF_CLIENT_SECRET,
    loginUrl: 'https://login.salesforce.com',
  },
});

export async function connect() {
  await conn.login(process.env.SF_USERNAME!, process.env.SF_PASSWORD! + process.env.SF_TOKEN!); // @expect oauth-password
  return conn;
}
