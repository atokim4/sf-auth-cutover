import { serve } from '@hono/node-server';
import type { AddressInfo } from 'node:net';
import { createStub, type Stub, type StubOptions } from './server.js';

export interface RunningStub extends Stub {
  /** My Domain base URL, e.g. http://127.0.0.1:41234 */
  myDomainUrl: string;
  /** Same server reached through a "generic login host" name, e.g. http://localhost:41234 */
  loginUrl: string;
  close(): Promise<void>;
}

/**
 * Start the stub on a random local port. 127.0.0.1:<port> plays the org's My Domain and
 * localhost:<port> plays login.salesforce.com, so host checks behave like the real thing.
 */
export async function listenStub(
  opts: Omit<StubOptions, 'myDomainHost'> & { myDomainHost?: string },
  port = 0,
): Promise<RunningStub> {
  const keepHosts = opts.myDomainHost !== undefined;
  const stub = createStub({ ...opts, myDomainHost: opts.myDomainHost ?? 'pending' });
  const server = await new Promise<ReturnType<typeof serve>>((resolve) => {
    const s = serve({ fetch: stub.app.fetch, port, hostname: '127.0.0.1' }, () => resolve(s));
  });
  const bound = (server.address() as AddressInfo).port;
  if (!keepHosts) {
    stub.options.myDomainHost = `127.0.0.1:${bound}`;
    stub.options.loginHosts = [`localhost:${bound}`];
  }
  return {
    ...stub,
    myDomainUrl: `http://127.0.0.1:${bound}`,
    loginUrl: `http://localhost:${bound}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        // drop keep-alive sockets so tests exit promptly
        (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
