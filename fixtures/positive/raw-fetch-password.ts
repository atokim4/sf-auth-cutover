const SF_LOGIN = process.env.SF_LOGIN_URL ?? 'https://login.salesforce.com';

export async function getToken() {
  const body = new URLSearchParams({
    grant_type: 'password', // @expect oauth-password
    client_id: process.env.SF_CLIENT_ID!,
    client_secret: process.env.SF_CLIENT_SECRET!,
    username: process.env.SF_USERNAME!,
    password: process.env.SF_PASSWORD! + process.env.SF_SECURITY_TOKEN!,
  });
  const res = await fetch(`${SF_LOGIN}/services/oauth2/token`, { method: 'POST', body });
  return res.json();
}
