import jsforce from 'jsforce';

// Session handed in by the platform; this file only manages user passwords.
export async function resetPassword(instanceUrl: string, accessToken: string, userId: string, newPassword: string) {
  const conn = new jsforce.Connection({ instanceUrl, accessToken });
  await conn.soap.setPassword(userId, newPassword);
  return conn.requestPost(`/services/data/v62.0/sobjects/User/${userId}/password`, { NewPassword: newPassword });
}
