export function form(user: string, pass: string) {
  const p = new URLSearchParams();
  p.append('grant_type', 'password'); // @expect oauth-password
  p.append('username', user);
  p.append('password', pass);
  return { url: 'https://test.salesforce.com/services/oauth2/token', p };
}
