// Download each candidate at a pinned commit, scan it, delete it. Resumable.
// Usage: node census/run.mjs [--in a.jsonl,b.jsonl] [--out census/results.jsonl] [--seed 20261219]
//        [--stop-at 100] [--jobs 3] [--pinned]
// Candidates are deduped, then visited in a seeded shuffle, so stopping early is still a random sample.
// --stop-at N stops once N salesforce-group repos log in to Salesforce (at-risk, soap-only or ready);
// the control group is always scanned in full.
// Rows that carry a sha are fetched at that commit, so `--in census/results.jsonl --out other.jsonl`
// reproduces a published census; --pinned is shorthand for that (writes results.pinned.jsonl).
import { execFile } from 'node:child_process';
import { createWriteStream } from 'node:fs';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { mkdtemp, readFile, rm, appendFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { parseArgs } from 'node:util';
import { scanPath, readiness } from '../dist/detector/index.js';

const run = promisify(execFile);
const { values } = parseArgs({
  options: {
    in: { type: 'string', default: 'census/candidates.jsonl,census/dependents.jsonl' },
    seed: { type: 'string', default: '20261219' },
    'stop-at': { type: 'string', default: '100' },
    jobs: { type: 'string', default: '3' },
    out: { type: 'string', default: 'census/results.jsonl' },
    pinned: { type: 'boolean', default: false },
    limit: { type: 'string', default: '100000' },
    shard: { type: 'string', default: '0/1' }, // i/n: run n processes side by side (parsing is CPU-bound), then cat the outputs
  },
});

const readJsonl = async (p) =>
  (await readFile(p, 'utf8').catch(() => '')).split('\n').filter(Boolean).map((l) => JSON.parse(l));


// git clone gets throttled after a few hundred anonymous clones, so: resolve HEAD from the smart-HTTP ref
// advertisement, then download the tarball of that exact commit (codeload) and unpack it.
const UA = { 'user-agent': 'sf-auth-cutover-census' };

async function headSha(repo) {
  const res = await fetch(`https://github.com/${repo}.git/info/refs?service=git-upload-pack`, { headers: UA });
  if (!res.ok) throw new Error(`refs ${res.status}`);
  const text = await res.text();
  const m = /([0-9a-f]{40}) HEAD\0/.exec(text);
  if (!m) throw new Error('no HEAD in ref advertisement (empty repo?)');
  return m[1];
}

const MAX_TARBALL = 400 * 1024 * 1024;

/** stream to disk with a size cap: a few dependents are huge monorepos */
async function download(res, path) {
  let bytes = 0;
  const cap = new Transform({
    transform(chunk, _enc, cb) {
      bytes += chunk.length;
      cb(bytes > MAX_TARBALL ? new Error('tarball over 400 MB, skipped') : null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(res.body), cap, createWriteStream(path));
}

async function clone(repo, sha, dir) {
  const commit = sha ?? (await headSha(repo));
  const tgz = join(dir, '..', `${dir.split('/').pop()}.tgz`);
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`https://codeload.github.com/${repo}/tar.gz/${commit}`, { headers: UA, signal: AbortSignal.timeout(300_000) });
    if (res.ok) {
      try {
        await download(res, tgz);
      } catch (e) {
        await rm(tgz, { force: true });
        throw e;
      }
      break;
    }
    if (attempt >= 3 || res.status === 404) throw new Error(`tarball ${res.status}`);
    await res.body?.cancel();
    await new Promise((r) => setTimeout(r, 15_000 * (attempt + 1)));
  }
  try {
    await run('tar', ['-xzf', tgz, '-C', dir, '--strip-components=1', '--no-same-owner',
      '--exclude=node_modules', '--exclude=.git', '--exclude=vendor', '--exclude=*.zip', '--exclude=*.png', '--exclude=*.jpg'], { timeout: 180_000 });
  } finally {
    await rm(tgz, { force: true });
  }
  return commit;
}

// mulberry32: small seeded PRNG so the visit order is reproducible
function shuffle(rows, seed) {
  let a = seed >>> 0;
  const rnd = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const out = [...rows];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// tests, docs, examples and fixtures are not the code that logs in at runtime
export const NON_PROD = /(?:^|\/)(?:tests?|__tests__|spec|specs|e2e|docs?|examples?|samples?|fixtures?|mocks?|testdata)\/|(?:^|\/)(?:test_[^/]*\.py|[^/]*_test\.(?:go|py)|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?|[^/]*Tests?\.(?:java|cs|kt))$/i;

export const LOGS_IN = new Set(['at-risk', 'soap-only', 'ready']);

const summarize = (f) => ({ prod: !NON_PROD.test(f.file), file: f.file, line: f.line, rule: f.rule, flow: f.flow, confidence: f.confidence, library: f.library ?? null });

async function scanOne(c) {
  const dir = await mkdtemp(join(tmpdir(), 'sfc-'));
  const row = { repo: c.repo, group: c.group, query: c.query, language: c.language, pushed_at: c.pushed_at };
  try {
    row.sha = await clone(c.repo, c.sha ?? null, dir); // rows that carry a sha are fetched at that commit
    const res = await scanPath(dir);
    row.readiness_all = res.readiness; // including tests/docs/examples
    row.readiness = readiness(res.findings.filter((f) => !NON_PROD.test(f.file)));
    row.files = res.filesScanned;
    row.findings = res.findings.map(summarize);
    row.errors = res.errors.length;
  } catch (e) {
    row.readiness = 'error';
    row.error = String(e.message ?? e).split('\n')[0].slice(0, 200);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  return row;
}

async function main() {
  let todo;
  if (values.pinned) todo = await readJsonl(values.out);
  else {
    const seen = new Map();
    for (const f of values.in.split(',')) for (const r of await readJsonl(f)) if (!seen.has(r.repo)) seen.set(r.repo, r);
    const all = [...seen.values()];
    // control group first (always complete), then the salesforce group in seeded order
    todo = [...all.filter((r) => r.group === 'control'), ...shuffle(all.filter((r) => r.group !== 'control'), Number(values.seed))];
  }
  const [si, sn] = values.shard.split('/').map(Number);
  if (sn > 1) todo = todo.filter((_, i) => i % sn === si);
  let outFile = values.pinned ? values.out.replace(/\.jsonl$/, '.pinned.jsonl') : values.out;
  if (sn > 1) outFile = outFile.replace(/\.jsonl$/, `.shard${si}.jsonl`);
  const prior = await readJsonl(outFile);
  const done = new Set(prior.map((r) => r.repo));
  let hits = values.pinned ? 0 : prior.filter((r) => r.group !== 'control' && LOGS_IN.has(r.readiness)).length;
  const stopAt = values.pinned ? Infinity : Number(values['stop-at']);
  const queue = todo.filter((c) => !done.has(c.repo)).slice(0, Number(values.limit));
  let n = 0;
  const worker = async () => {
    while (queue.length) {
      const next = queue[0];
      if (next.group !== 'control' && hits >= stopAt) return;
      queue.shift();
      const row = await scanOne(next);
      if (row.group !== 'control' && LOGS_IN.has(row.readiness)) hits++;
      await appendFile(outFile, JSON.stringify(row) + '\n');
      console.error(`${++n} ${row.repo} ${row.readiness} ${row.findings?.length ?? ''} (hits ${hits})`);
    }
  };
  await Promise.all(Array.from({ length: Number(values.jobs) }, worker));
}
await main();
