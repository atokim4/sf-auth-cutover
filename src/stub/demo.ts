import { listenStub } from './listen.js';

/** `sf-auth-cutover stub`: a local fake org with demo credentials and /__stub control routes. */
export async function startDemoStub(port: number) {
  const stub = await listenStub(
    {
      clients: { 'demo-client-id': { secret: 'demo-client-secret', runAsUser: 'integration@example.com' } },
      users: { 'integration@example.com': { password: 'demo-password', securityToken: 'DEMOTOKEN', userId: '005000000000001AAA' } },
      sessionTtlMs: 15 * 60 * 1000,
      control: true,
    },
    port,
  );
  console.log(`stub listening
  My Domain (client credentials works here):  ${stub.myDomainUrl}
  generic login host (client credentials refused): ${stub.loginUrl}
  client_id=demo-client-id client_secret=demo-client-secret
  user=integration@example.com password=demo-password security token=DEMOTOKEN
  control: POST /__stub/mode {"passwordFlow":"blocked","soapLogin":"retired"}, POST /__stub/expire, GET /__stub/state`);
}
