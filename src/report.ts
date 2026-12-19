import { deadline, READY, RETIRING, type Finding } from './detector/types.js';
import type { ScanResult } from './detector/index.js';

const VERSION = '0.1.0';

const FLOW_LABEL: Record<Finding['flow'], string> = {
  'oauth-password': 'OAuth username-password',
  'soap-login': 'SOAP login()',
  'username-password': 'username-password (OAuth or SOAP)',
  'client-credentials': 'client credentials',
  'jwt-bearer': 'JWT bearer',
  'config-hint': 'config hint',
};

export function formatText(r: ScanResult, color = false): string {
  const c = (code: string, s: string) => (color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const out: string[] = [];
  const byFile = new Map<string, Finding[]>();
  for (const f of r.findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  for (const [file, fs] of byFile) {
    out.push(c('1', file));
    for (const f of fs) {
      const d = deadline(f.flow);
      const tag = RETIRING.has(f.flow) ? c('31', `breaks ${d}`) : READY.has(f.flow) ? c('32', 'ok') : c('33', 'check');
      out.push(`  ${String(f.line).padStart(4)}  ${tag.padEnd(color ? 25 : 16)} ${FLOW_LABEL[f.flow]} [${f.confidence}]  ${f.message}`);
      if (f.snippet) out.push(c('2', `        ${f.snippet}`));
    }
  }
  const count = (pred: (f: Finding) => boolean) => r.findings.filter(pred).length;
  out.push('');
  out.push(
    `${r.filesScanned} files scanned: ${count((f) => f.flow === 'oauth-password' || f.flow === 'username-password')} username-password, ` +
      `${count((f) => f.flow === 'soap-login')} SOAP login(), ${count((f) => READY.has(f.flow))} already on client credentials/JWT, ` +
      `${count((f) => f.flow === 'config-hint')} config hints. Verdict: ${r.readiness}`,
  );
  if (r.errors.length) out.push(c('33', `${r.errors.length} file(s) could not be parsed (see --json)`));
  return out.join('\n');
}

export function toJson(r: ScanResult) {
  return { tool: 'sf-auth-cutover', version: VERSION, ...r };
}

export function toSarif(r: ScanResult) {
  const rules = new Map<string, Finding>();
  for (const f of r.findings) if (!rules.has(f.rule)) rules.set(f.rule, f);
  const level = (f: Finding) =>
    RETIRING.has(f.flow) ? (f.confidence === 'high' ? 'error' : f.confidence === 'medium' ? 'warning' : 'note') : 'note';
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sf-auth-cutover',
            version: VERSION,
            informationUri: 'https://github.com/atokim4/sf-auth-cutover',
            rules: [...rules.entries()].map(([id, f]) => ({
              id,
              shortDescription: { text: f.message },
              properties: { flow: f.flow, deadline: deadline(f.flow) },
            })),
          },
        },
        results: r.findings.map((f) => ({
          ruleId: f.rule,
          level: level(f),
          message: { text: `${f.message}${deadline(f.flow) ? ` (stops working ${deadline(f.flow)})` : ''}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: Math.max(1, f.column) } } }],
          properties: { confidence: f.confidence, flow: f.flow },
        })),
      },
    ],
  };
}
