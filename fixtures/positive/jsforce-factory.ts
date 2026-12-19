import { Connection as SfConnection } from '@jsforce/jsforce-node';
import type { ConnectionOptions } from '@jsforce/jsforce-node';

function make(cfg: ConnectionOptions) {
  return new SfConnection(cfg);
}

export async function login(cfg: ConnectionOptions, username: string, password: string) {
  const c = make(cfg);
  await c.login(username, password); // @expect username-password
  return c;
}
