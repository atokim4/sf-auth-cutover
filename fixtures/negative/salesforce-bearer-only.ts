export async function accounts(instanceUrl: string, token: string) {
  const res = await fetch(`${instanceUrl}/services/data/v62.0/query?q=SELECT+Id+FROM+Account`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  return res.json();
}
