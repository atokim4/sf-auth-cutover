// Repos that GitHub's dependency graph lists as dependents of jsforce / simple-salesforce
// (public HTML pages, newest first). Then one batched repository search per 6 repos for
// fork/archived/pushed_at/size, because the dependents page cannot tell a fork from its upstream.
// Usage: node census/dependents.mjs [--pages 25] [--since 2026-08-01] [--out census/dependents.jsonl]
import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

const { values } = parseArgs({
  options: {
    pages: { type: 'string', default: '25' },
    since: { type: 'string', default: '2026-08-01' },
    out: { type: 'string', default: 'census/dependents.jsonl' },
  },
});
const LIBS = { 'jsforce/jsforce': 'jsforce', 'simple-salesforce/simple-salesforce': 'simple-salesforce' };
const UA = { 'user-agent': 'Mozilla/5.0 (sf-auth-cutover census)' };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function dependents(lib) {
  const names = [];
  let url = `https://github.com/${lib}/network/dependents?dependent_type=REPOSITORY`;
  for (let p = 0; p < Number(values.pages) && url; p++) {
    const res = await fetch(url, { headers: UA });
    if (res.status === 429) { await sleep(60_000); p--; continue; }
    if (!res.ok) throw new Error(`${res.status} ${url}`);
    const html = await res.text();
    for (const m of html.matchAll(/data-hovercard-type="repository"[^>]*href="\/([^"/]+\/[^"/]+)"/g)) names.push(m[1]);
    const next = html.match(/href="(https:\/\/github\.com\/[^"]+dependents_after=[^"]+)"/);
    url = next ? next[1].replace(/&amp;/g, '&') : null;
    await sleep(2500);
  }
  return [...new Set(names)];
}

async function meta(batch) {
  const q = batch.map((r) => `repo:${r}`).join(' ') + ' fork:true';
  const u = new URL('https://api.github.com/search/repositories');
  u.searchParams.set('q', q);
  u.searchParams.set('per_page', '100');
  for (;;) {
    const res = await fetch(u, { headers: { ...UA, accept: 'application/vnd.github+json' } });
    if (res.status === 403 || res.status === 429) {
      const reset = Number(res.headers.get('x-ratelimit-reset') ?? 0) * 1000;
      await sleep(Math.max(reset - Date.now(), 0) + 2000);
      continue;
    }
    if (res.status === 422) return []; // a renamed/deleted repo in the batch
    if (!res.ok) throw new Error(`${res.status} meta`);
    return (await res.json()).items ?? [];
  }
}

const rows = [];
const counts = {};
for (const [lib, label] of Object.entries(LIBS)) {
  const names = await dependents(lib);
  counts[label] = { listed: names.length, fork: 0, stale: 0, archived: 0, kept: 0 };
  for (let i = 0; i < names.length; i += 6) {
    const items = await meta(names.slice(i, i + 6));
    await sleep(6500);
    for (const r of items) {
      const c = counts[label];
      if (r.fork) { c.fork++; continue; }
      if (r.archived) { c.archived++; continue; }
      if (r.pushed_at < values.since) { c.stale++; continue; }
      c.kept++;
      rows.push({ repo: r.full_name, group: 'salesforce', query: `dependents:${label}`, language: r.language, pushed_at: r.pushed_at, size_kb: r.size, stars: r.stargazers_count });
    }
  }
  console.error(label, JSON.stringify(counts[label]));
}
await writeFile(values.out, rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
await writeFile(values.out.replace(/\.jsonl$/, '.counts.json'), JSON.stringify(counts, null, 2) + '\n');
console.error(`wrote ${rows.length} rows to ${values.out}`);
