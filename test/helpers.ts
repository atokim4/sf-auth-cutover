import { generateKeyPairSync } from 'node:crypto';
import { listenStub, type RunningStub } from '../src/stub/listen.js';
import type { StubOptions } from '../src/stub/server.js';

export const keys = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

export const CLIENT_ID = '3MVG9stubClientId';
export const CLIENT_SECRET = 'stub-secret';
export const USER = 'integration@example.com';
export const PASSWORD = 'pw-1';
export const SEC_TOKEN = 'TOKEN123';

export function startStub(over: Partial<StubOptions> = {}): Promise<RunningStub> {
  return listenStub({
    clients: {
      [CLIENT_ID]: {
        secret: CLIENT_SECRET,
        runAsUser: USER,
        jwtPublicKeyPem: keys.publicKey,
        jwtPreAuthorizedUsers: [USER],
      },
    },
    users: { [USER]: { password: PASSWORD, securityToken: SEC_TOKEN, userId: '005000000000001AAA' } },
    ...over,
  });
}
