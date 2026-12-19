// Same shape as the Salesforce flow, different provider. Salesforce is not involved here.
export async function auth0Token(user: string, pass: string) {
  const res = await fetch('https://tenant.eu.auth0.com/oauth/token', {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'password', username: user, password: pass, client_id: 'x' }),
  });
  return res.json();
}
