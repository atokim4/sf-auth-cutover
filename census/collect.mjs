// Candidate repos for the census, from the GitHub repository search API (no token: 10 searches/min).
// Repository search matches name, description, topics and README, not code; the scan decides what counts.
// Usage: node census/collect.mjs [--since 2026-08-01] [--out census/candidates.jsonl]
import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

const { values } = parseArgs({
  options: {
    since: { type: 'string', default: '2026-08-01' },
    out: { type: 'string', default: 'census/candidates.jsonl' },
    pages: { type: 'string', default: '3' },
    groups: { type: 'string', default: 'salesforce,control' },
  },
});

export const SF_QUERIES = [
  'jsforce', 'simple-salesforce', 'simple_salesforce', 'salesforce api', 'salesforce oauth', 'salesforce rest api',
  'salesforce integration', 'salesforce sync', 'salesforce connector', 'salesforce mcp', 'salesforce etl',
  'salesforce python', 'salesforce node', 'salesforce php', 'salesforce java', 'salesforce go', 'salesforce lambda',
  'salesforce webhook', 'sfdc api', 'salesforce crm', 'salesforce bot', 'salesforce agent',
];
// control group: repos about other providers' password grants (expect zero Salesforce findings)
export const CONTROL_QUERIES = [
  'keycloak password grant', 'auth0 resource owner password', 'oauth2 password grant', 'keycloak direct access grant',
  'resource owner password credentials', 'okta password grant', 'laravel passport password grant', 'password reset api',
];

// the client libraries themselves and SF's own sample orgs are not "services that log in"
const EXCLUDE = new Set(['jsforce/jsforce', 'simple-salesforce/simple-salesforce', 'jsforce/jsforce-ajax-proxy']);
const SKIP_LANG = new Set(['Apex', 'HTML', 'CSS', null]);
const MAX_KB = 150_000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function search(q, page) {
  const url = new URL('https://api.github.com/search/repositories');
  url.searchParams.set('q', `${q} pushed:>=${values.since} fork:false archived:false`);
  url.searchParams.set('sort', 'updated');
  url.searchParams.set('per_page', '100');
  url.searchParams.set('page', String(page));
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch(url, { headers: { accept: 'application/vnd.github+json', 'user-agent': 'sf-auth-cutover-census' } });
    if (res.status === 403 || res.status === 429) {
      const reset = Number(res.headers.get('x-ratelimit-reset') ?? 0) * 1000;
      await sleep(Math.max(reset - Date.now(), 0) + 2000);
      continue;
    }
    if (!res.ok) throw new Error(`${res.status} for ${q} p${page}`);
    return res.json();
  }
  throw new Error(`rate limited: ${q}`);
}

async function collect(queries, group) {
  const out = new Map();
  for (const q of queries) {
    for (let page = 1; page <= Number(values.pages); page++) {
      const data = await search(q, page);
      await sleep(6500);
      for (const r of data.items ?? []) {
        if (EXCLUDE.has(r.full_name) || r.fork || r.archived || r.size > MAX_KB || SKIP_LANG.has(r.language)) continue;
        if (!out.has(r.full_name))
          out.set(r.full_name, { repo: r.full_name, group, query: q, description: r.description, language: r.language, pushed_at: r.pushed_at, size_kb: r.size, stars: r.stargazers_count });
      }
      if ((data.items ?? []).length < 100) break;
    }
    console.error(`${group} ${q}: ${out.size} so far`);
  }
  return out;
}

const groups = new Set(values.groups.split(','));
const sf = groups.has('salesforce') ? await collect(SF_QUERIES, 'salesforce') : new Map();
const control = groups.has('control') ? await collect(CONTROL_QUERIES, 'control') : new Map();
for (const k of sf.keys()) control.delete(k);
// control repos must not be about Salesforce at all
for (const [k, r] of control) if (/salesforce|sfdc|jsforce/i.test(k + ' ' + (r.description ?? ''))) control.delete(k);
const rows = [...sf.values(), ...control.values()];
await writeFile(values.out, rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
console.error(`wrote ${rows.length} candidates (${sf.size} salesforce, ${control.size} control) to ${values.out}`);
