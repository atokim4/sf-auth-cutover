export async function exchange(assertion: string, base: string) {
  const res = await fetch(`${base}/services/oauth2/token`, {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }), // @expect jwt-bearer
  });
  return res.json();
}
