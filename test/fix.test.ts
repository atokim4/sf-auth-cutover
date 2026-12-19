import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scanPath } from '../src/detector/index.js';
import { planFixes, applyFixes } from '../src/fix/index.js';
import { unifiedDiff } from '../src/fix/diff.js';
import type { RunningStub } from '../src/stub/listen.js';
import { CLIENT_ID, CLIENT_SECRET, PASSWORD, SEC_TOKEN, USER, startStub } from './helpers.js';

const ROOT = process.cwd();
const TMP = join(ROOT, 'test', '.tmp-fix');
const PY = join(ROOT, '.venv/bin/python');

function run(cmd: string, args: string[], env: Record<string, string> = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { env: { ...process.env, ...env }, timeout: 60_000 }, (err, stdout, stderr) =>
      resolve({ code: err ? Number((err as { code?: number }).code ?? 1) : 0, stdout, stderr }),
    );
  });
}

async function patched(rel: string): Promise<{ before: string; after: string }> {
  const r = await scanPath(join(ROOT, 'fixtures', rel));
  const plan = await planFixes(r);
  expect(plan.patches).toHaveLength(1);
  return { before: plan.patches[0]!.before, after: plan.patches[0]!.after };
}

beforeAll(async () => mkdir(TMP, { recursive: true }));
afterAll(async () => rm(TMP, { recursive: true, force: true }));

describe('unifiedDiff', () => {
  it('produces a hunk with - before +', () => {
    const d = unifiedDiff('x', 'a\nb\nc\n', 'a\nB\nc\n');
    expect(d).toContain('@@ -1,4 +1,4 @@');
    expect(d.indexOf('-b')).toBeLessThan(d.indexOf('+B'));
  });
  it('is empty for identical text', () => expect(unifiedDiff('x', 'a', 'a')).toBe(''));
});

describe('jsforce patch, run against the stub', () => {
  let stub: RunningStub;
  beforeAll(async () => (stub = await startStub()));
  afterAll(async () => stub.close());

  it('original breaks once the password flow is blocked; patched code works and survives a session timeout', async () => {
    const { before, after } = await patched('positive/jsforce-oauth-login.ts');
    const env = { SF_CLIENT_ID: CLIENT_ID, SF_CLIENT_SECRET: CLIENT_SECRET, SF_USERNAME: USER, SF_PASSWORD: PASSWORD, SF_TOKEN: SEC_TOKEN, SF_MY_DOMAIN_URL: stub.myDomainUrl };
    Object.assign(process.env, env);

    const orig = join(TMP, 'orig.ts');
    await writeFile(orig, before.replace("'https://login.salesforce.com'", JSON.stringify(stub.loginUrl)));
    const fixed = join(TMP, 'fixed.ts');
    await writeFile(fixed, after);
    expect(after).not.toContain('login.salesforce.com');

    stub.setPasswordFlow('allowed');
    const o1 = await import(orig + '?a');
    await expect(o1.connect()).resolves.toBeTruthy();
    stub.setPasswordFlow('blocked');
    const o2 = await import(orig + '?b');
    await expect(o2.connect()).rejects.toThrow(/authentication failure/);

    stub.resetCounters();
    const f = await import(fixed);
    const conn = await f.connect();
    expect((await conn.query('SELECT Id FROM Account')).totalSize).toBe(1);
    stub.expireAllSessions();
    expect((await conn.query('SELECT Id FROM Account')).totalSize).toBe(1);
    expect(stub.state.tokenRequests).toMatchObject({ password: 0, client_credentials: 2 });
  });

  it('patched TypeScript type-checks against jsforce 3 types', async () => {
    const { after } = await patched('positive/jsforce-oauth-login.ts');
    const file = join(TMP, 'typed.ts');
    await writeFile(file, after);
    const r = await run(join(ROOT, 'node_modules/.bin/tsc'), ['--noEmit', '--strict', '--module', 'nodenext', '--moduleResolution', 'nodenext', '--skipLibCheck', '--types', 'node', file]);
    expect(r.stdout + r.stderr).toBe('');
    expect(r.code).toBe(0);
  }, 60_000);

  it('leaves the file untouched (recipe only) when oauth2 is built elsewhere or the callback is inline', async () => {
    const src = join(TMP, 'half');
    await mkdir(src, { recursive: true });
    const cases = {
      'shared.ts': "import jsforce from 'jsforce';\nimport { oauth } from './cfg';\nconst conn = new jsforce.Connection({ oauth2: oauth });\nexport const p = conn.login('u', 'p');\n",
      'inline.ts': "import jsforce from 'jsforce';\nconst conn = new jsforce.Connection({});\nconn.login('u', 'p', (err) => { if (err) throw err; });\n",
    };
    for (const [name, text] of Object.entries(cases)) await writeFile(join(src, name), text);
    const plan = await planFixes(await scanPath(src));
    expect(plan.patches).toEqual([]);
    for (const name of Object.keys(cases)) expect(plan.recipes.some((r) => r.file.endsWith(name))).toBe(true);
  });

  it('applyFixes refuses to write over a file that changed after the scan', async () => {
    const src = join(TMP, 'w');
    await mkdir(src, { recursive: true });
    const file = join(src, 'a.ts');
    await writeFile(file, "import jsforce from 'jsforce';\nconst conn = new jsforce.Connection({});\nexport const p = conn.login('u', 'p');\n");
    const plan = await planFixes(await scanPath(src));
    await writeFile(file, '// edited\n');
    await expect(applyFixes(plan)).rejects.toThrow(/changed since the scan/);
  });
});

const hasPy = existsSync(PY);
describe.skipIf(!hasPy)('simple-salesforce patch, run against the stub', () => {
  let stub: RunningStub;
  beforeAll(async () => {
    stub = await startStub({ myDomainHost: 'acme.my.salesforce.com', loginHosts: ['login.salesforce.com', 'test.salesforce.com'], instanceUrl: 'https://acme.my.salesforce.com', control: true });
  });
  afterAll(async () => stub.close());

  it.each(['positive/ss_security_token.py', 'positive/ss_half_migrated.py', 'positive/ss_password_grant.py'])(
    '%s: original fails after retirement, patched works across a session timeout',
    async (rel) => {
      const { before, after } = await patched(rel);
      const name = rel.split('/')[1]!;
      const orig = join(TMP, `orig_${name}`);
      const fixed = join(TMP, `fixed_${name}`);
      // the function-style fixture builds the client inside client(cfg); call it at module level
      const call = rel.endsWith('ss_password_grant.py')
        ? '\nimport types as _t\nsf = client(_t.SimpleNamespace(user=os.environ["SF_USER"], password=os.environ["SF_PASSWORD"], key=os.environ["SF_CONSUMER_KEY"], secret=os.environ["SF_CONSUMER_SECRET"]))\n'
        : '';
      const prelude = 'import os\n';
      await writeFile(orig, prelude + before.replace(/username="u", password="p", security_token="t", consumer_key="k", consumer_secret="s"/, 'username=os.environ["SF_USER"], password=os.environ["SF_PASSWORD"], security_token="", consumer_key="k", consumer_secret="s"') + call);
      await writeFile(fixed, prelude + after + call);
      const env = {
        STUB_BASE: stub.myDomainUrl, SF_USER: USER, SF_PASSWORD: PASSWORD + SEC_TOKEN, SF_TOKEN: '',
        SF_CONSUMER_KEY: CLIENT_ID, SF_CONSUMER_SECRET: CLIENT_SECRET, SF_CLIENT_ID: CLIENT_ID, SF_CLIENT_SECRET: CLIENT_SECRET, SF_MY_DOMAIN: 'acme.my',
      };
      const script = join(ROOT, 'python/tests/run_with_stub.py');

      stub.setPasswordFlow('allowed');
      stub.setSoapLogin('allowed');
      const okBefore = JSON.parse((await run(PY, [script, orig, 'sf'], env)).stdout);
      expect(okBefore.ok).toBe(true);

      stub.setPasswordFlow('blocked');
      stub.setSoapLogin('retired');
      const broken = JSON.parse((await run(PY, [script, orig, 'sf'], env)).stdout);
      expect(broken.ok).toBe(false);

      stub.resetCounters();
      const fixedRun = JSON.parse((await run(PY, [script, fixed, 'sf'], env)).stdout);
      expect(fixedRun).toMatchObject({ ok: true, first: 1, after_expiry: 1 });
      expect(stub.state.tokenRequests).toMatchObject({ password: 0, soap_login: 0, client_credentials: 2 });
    },
    60_000,
  );
});

describe('fix CLI is a dry run by default', () => {
  it('does not touch files', async () => {
    const f = join(ROOT, 'fixtures/positive/ss_security_token.py');
    const before = await readFile(f, 'utf8');
    const r = await run(process.execPath, ['--experimental-strip-types', '--no-warnings', join(ROOT, 'dist/cli.js'), 'fix', f, '--dry-run']);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('+sf = Salesforce(consumer_key=');
    expect(await readFile(f, 'utf8')).toBe(before);
  });
});
