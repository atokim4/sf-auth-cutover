// Look-alike: a Supabase (GoTrue) password sign-in in a handler that also runs a Salesforce OAuth callback.
const missing = ['SUPABASE_URL', 'SUPABASE_ANON_KEY'].filter((k) => !process.env[k]);
const authRequest = (path, body) =>
  fetch(`${process.env.SUPABASE_URL}/auth/v1/${path}`, { method: 'POST', body: JSON.stringify(body) }).then((r) => r.json());

export async function login(email, password) {
  return authRequest('token?grant_type=password', { email, password });
}

export async function sfCallback(config, code, verifier) {
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: config.clientId });
  return fetch(`${config.url}/services/oauth2/token`, { method: 'POST', body });
}
