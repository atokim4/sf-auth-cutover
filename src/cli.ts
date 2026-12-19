#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { scanPath, RETIRING, type Confidence } from './detector/index.js';
import { formatText, toJson, toSarif } from './report.js';
import { planFixes, applyFixes } from './fix/index.js';

const HELP = `sf-auth-cutover: find Salesforce username-password logins before they stop working

Usage:
  sf-auth-cutover scan <path> [--json | --sarif] [--min-confidence low|medium|high] [--no-fail]
  sf-auth-cutover fix <path> [--dry-run | --write]
  sf-auth-cutover stub [--port 8787]

scan   exits 1 when it finds a retiring login flow (OAuth username-password: 2027-02-20,
       SOAP login(): Summer '27) at or above --min-confidence (default medium).
fix    prints a unified diff for the findings it can rewrite mechanically, and a recipe
       for the rest. --write applies the diff. Nothing runs or is installed.
stub   starts a local fake of the Salesforce token endpoint, SOAP login() and REST,
       to try a migration without a real org.`;

const RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      json: { type: 'boolean', default: false },
      sarif: { type: 'boolean', default: false },
      'min-confidence': { type: 'string', default: 'medium' },
      'no-fail': { type: 'boolean', default: false },
      'dry-run': { type: 'boolean', default: false },
      write: { type: 'boolean', default: false },
      port: { type: 'string', default: '8787' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [cmd, target] = positionals;
  if (values.help || !cmd) {
    console.log(HELP);
    return cmd ? 0 : 2;
  }

  if (cmd === 'scan') {
    if (!target) throw new UsageError('scan needs a path');
    const min = values['min-confidence'] as Confidence;
    if (!(min in RANK)) throw new UsageError('--min-confidence must be low, medium or high');
    const result = await scanPath(target);
    result.findings = result.findings.filter((f) => RANK[f.confidence] >= RANK[min] || !RETIRING.has(f.flow));
    if (values.sarif) console.log(JSON.stringify(toSarif(result), null, 2));
    else if (values.json) console.log(JSON.stringify(toJson(result), null, 2));
    else console.log(formatText(result, process.stdout.isTTY));
    const failing = result.findings.some((f) => RETIRING.has(f.flow) && RANK[f.confidence] >= RANK[min]);
    return failing && !values['no-fail'] ? 1 : 0;
  }

  if (cmd === 'fix') {
    if (!target) throw new UsageError('fix needs a path');
    if (values.write && values['dry-run']) throw new UsageError('pick one of --dry-run and --write');
    const result = await scanPath(target);
    const plan = await planFixes(result);
    for (const p of plan.patches) process.stdout.write(p.diff);
    for (const r of plan.recipes) console.error(`recipe  ${r.file}:${r.line}  ${r.text}`);
    if (values.write) {
      const n = await applyFixes(plan);
      console.error(`wrote ${n} file(s)`);
    } else {
      console.error(`${plan.patches.length} patch(es), ${plan.recipes.length} recipe(s). Dry run: nothing written.`);
    }
    return 0;
  }

  if (cmd === 'stub') {
    const { startDemoStub } = await import('./stub/demo.js');
    await startDemoStub(Number(values.port));
    return await new Promise<number>(() => {});
  }

  throw new UsageError(`unknown command: ${cmd}`);
}

class UsageError extends Error {}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err: unknown) => {
    console.error(err instanceof UsageError ? `${err.message}\n\n${HELP}` : err);
    process.exit(2);
  },
);
