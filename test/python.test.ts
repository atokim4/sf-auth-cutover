import { execFile, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { RunningStub } from '../src/stub/listen.js';
import { CLIENT_ID, CLIENT_SECRET, PASSWORD, SEC_TOKEN, USER, startStub } from './helpers.js';

const PY = join(process.cwd(), '.venv/bin/python');
const hasPy = existsSync(PY) && spawnSync(PY, ['-c', 'import simple_salesforce']).status === 0;

describe.skipIf(!hasPy)('simple-salesforce 1.12.11 (python, against the stub)', () => {
  let stub: RunningStub;
  beforeAll(async () => {
    stub = await startStub({
      myDomainHost: 'acme.my.salesforce.com',
      loginHosts: ['login.salesforce.com', 'test.salesforce.com'],
      instanceUrl: 'https://acme.my.salesforce.com',
      control: true,
    });
  });
  afterAll(async () => stub.close());

  it('unittest suite passes', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sfc-py-'));
    const out = join(dir, 'results.json');
    // async: the stub runs in this process, so a sync spawn would deadlock it
    const r = await new Promise<{ status: number; stderr: string }>((resolve) => {
      execFile(
        PY,
        ['python/tests/test_simple_salesforce.py'],
        {
          env: { ...process.env, STUB_BASE: stub.myDomainUrl, CLIENT_ID, CLIENT_SECRET, SF_USER: USER, SF_PW: PASSWORD, SF_TOKEN: SEC_TOKEN, RESULTS_OUT: out },
          timeout: 60_000,
        },
        (err, _stdout, stderr) => resolve({ status: err ? Number((err as { code?: number }).code ?? 1) : 0, stderr }),
      );
    });
    if (r.status !== 0) console.error(r.stderr);
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Ran 10 tests/);
    const res = JSON.parse(readFileSync(out, 'utf8'));
    expect(res.python_stampede.map((x: { cached: number }) => x.cached)).toEqual([1, 1, 1, 1]);
    rmSync(dir, { recursive: true, force: true });
  }, 60_000);
});
