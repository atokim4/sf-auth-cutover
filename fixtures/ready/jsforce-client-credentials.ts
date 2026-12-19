import { Connection } from 'jsforce';

export async function connect() {
  const conn = new Connection({
    oauth2: { clientId: process.env.SF_CLIENT_ID!, clientSecret: process.env.SF_CLIENT_SECRET!, loginUrl: process.env.SF_MY_DOMAIN_URL! },
  });
  await conn.authorize({ grant_type: 'client_credentials' }); // @expect client-credentials
  return conn;
}
