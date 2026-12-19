import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanPath, readiness, type Finding } from '../src/detector/index.js';

const FIX = join(process.cwd(), 'fixtures');
const sidecar = JSON.parse(readFileSync(join(FIX, 'labels.json'), 'utf8')) as Record<string, [number, string][]>;

function expected(rel: string): Set<string> {
  const out = new Set<string>();
  readFileSync(join(FIX, rel), 'utf8')
    .split('\n')
    .forEach((l, i) => {
      const m = /@expect ([\w-]+)/.exec(l);
      if (m) out.add(`${i + 1}:${m[1]}`);
    });
  for (const [line, flow] of sidecar[rel] ?? []) out.add(`${line}:${flow}`);
  return out;
}

describe('detector on the hand-labelled fixture set', async () => {
  const result = await scanPath(FIX);
  const byFile = new Map<string, Finding[]>();
  // grant literals with Salesforce only far away in the file are low hints, below the CLI default threshold
  const counted = result.findings.filter((f) => !(f.confidence === 'low' && /^SF-(?:TX|JS|PY)-(?:PASSWORD-GRANT|CLIENT-CREDENTIALS|JWT-BEARER)$/.test(f.rule)));
  for (const f of counted) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  const files = ['positive', 'negative', 'ready'].flatMap((d) => readdirSync(join(FIX, d)).map((f) => `${d}/${f}`));

  it('parses every file without errors', () => {
    expect(result.errors).toEqual([]);
  });

  it.each(files)('%s', (rel) => {
    const got = new Set((byFile.get(rel) ?? []).map((f) => `${f.line}:${f.flow}`));
    expect([...got].sort()).toEqual([...expected(rel)].sort());
  });

  it('totals: zero false positives, zero misses', () => {
    let tp = 0, fp = 0, fn = 0;
    for (const rel of files) {
      const exp = expected(rel);
      const got = new Set((byFile.get(rel) ?? []).map((f) => `${f.line}:${f.flow}`));
      for (const g of got) (exp.has(g) ? tp++ : fp++);
      for (const e of exp) if (!got.has(e)) fn++;
    }
    expect({ fp, fn }).toEqual({ fp: 0, fn: 0 });
    expect(tp).toBeGreaterThan(30);
  });
});

describe('readiness', () => {
  const f = (flow: Finding['flow'], confidence: Finding['confidence'] = 'high'): Finding => ({ rule: 'x', flow, file: 'a', line: 1, column: 1, confidence, message: '', snippet: '' });
  it('classifies', () => {
    expect(readiness([f('oauth-password'), f('client-credentials')])).toBe('at-risk');
    expect(readiness([f('soap-login')])).toBe('soap-only');
    expect(readiness([f('username-password', 'low')])).toBe('needs-review');
    expect(readiness([f('config-hint', 'low'), f('jwt-bearer')])).toBe('needs-review');
    expect(readiness([f('jwt-bearer')])).toBe('ready');
    expect(readiness([])).toBe('clean');
  });
});
