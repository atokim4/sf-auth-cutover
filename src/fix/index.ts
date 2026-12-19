/**
 * Patch generator. Rewrites only what it can rewrite mechanically and safely; everything else
 * becomes a recipe line. Patches move code to the client credentials flow with three env vars:
 * SF_CLIENT_ID, SF_CLIENT_SECRET and the My Domain (SF_MY_DOMAIN_URL for JS, SF_MY_DOMAIN for simple-salesforce).
 */
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Node, Project, SyntaxKind, type ObjectLiteralExpression, type SourceFile } from 'ts-morph';
import { RETIRING, type Finding, type PyFix } from '../detector/types.js';
import type { ScanResult } from '../detector/index.js';
import { unifiedDiff } from './diff.js';

export interface Patch {
  file: string;
  abs: string;
  before: string;
  after: string;
  diff: string;
}
export interface Recipe {
  file: string;
  line: number;
  text: string;
}
export interface FixPlan {
  patches: Patch[];
  recipes: Recipe[];
}

const RECIPE: Record<string, string> = {
  'soap-login': 'move to an External Client App with client credentials (server-to-server) or JWT bearer, then build the session from that token',
  'oauth-password': 'switch grant_type to client_credentials on your My Domain host (https://<domain>.my.salesforce.com) and drop username/password',
  'username-password': 'find where this connection is configured and move it to client credentials or JWT bearer',
};

/** client credentials returns no refresh token, so jsforce's default refresh throws; re-run the grant instead */
const refreshFn = (ind: string) =>
  [
    'refreshFn: (c, cb) => {',
    `${ind}  // client credentials has no refresh token: ask for a new access token`,
    `${ind}  c.authorize({ grant_type: 'client_credentials' }).then(() => cb(null, c.accessToken ?? undefined), cb);`,
    `${ind}}`,
  ].join('\n');

const project = new Project({ useInMemoryFileSystem: true, compilerOptions: { allowJs: true } });
let n = 0;

function propNamed(obj: ObjectLiteralExpression, name: string) {
  return obj.getProperties().find((p) => (Node.isPropertyAssignment(p) || Node.isShorthandPropertyAssignment(p)) && p.getName() === name);
}

function lastName(n: Node): string | undefined {
  if (Node.isIdentifier(n)) return n.getText();
  if (Node.isPropertyAccessExpression(n)) return n.getName();
  return undefined;
}

/** Returns true if the call at `line` was rewritten. */
function fixJsforceLogin(sf: SourceFile, line: number): boolean {
  const call = sf
    .getDescendantsOfKind(SyntaxKind.CallExpression)
    .find((c) => c.getStartLineNumber() === line && Node.isPropertyAccessExpression(c.getExpression()) && (c.getExpression() as any).getName() === 'login');
  if (!call) return false;
  const callee = call.getExpressionIfKindOrThrow(SyntaxKind.PropertyAccessExpression);
  const recv = lastName(callee.getExpression());
  if (!recv) return false;
  const ctor = sf.getDescendantsOfKind(SyntaxKind.NewExpression).find((ne) => {
    const t = ne.getExpression().getText();
    if (!/(^|\.)Connection$/.test(t) && !/Connection$/.test(t)) return false;
    let p = ne.getParent();
    while (p && (Node.isParenthesizedExpression(p) || Node.isAsExpression(p))) p = p.getParent();
    if (!p) return false;
    if (Node.isVariableDeclaration(p)) return p.getName() === recv;
    if (Node.isBinaryExpression(p)) return lastName(p.getLeft()) === recv;
    return false;
  });
  if (!ctor) return false;
  const args = ctor.getArguments();
  if (args.length > 1) return false;
  const arg = args[0];
  if (arg && !Node.isObjectLiteralExpression(arg)) return false;
  // every give-up check runs before the first edit, so a refusal never leaves half a patch behind
  const oauth2 = arg?.getProperty('oauth2');
  if (oauth2 && !(Node.isPropertyAssignment(oauth2) && Node.isObjectLiteralExpression(oauth2.getInitializer()))) return false; // oauth2 built elsewhere: recipe
  const cargs = call.getArguments();
  if (cargs.length === 3 && !Node.isIdentifier(cargs[2]!)) return false;

  // rewrite the call first (positions shift after ctor edits otherwise)
  const recvText = callee.getExpression().getText();
  const authorize = `${recvText}.authorize({ grant_type: 'client_credentials' })`;
  if (cargs.length === 3) call.replaceWithText(`${authorize}.then((info) => ${cargs[2]!.getText()}(null, info), ${cargs[2]!.getText()})`);
  else call.replaceWithText(authorize);

  // ts-morph re-indents multi-line replacement text to the node's position, so build it at column 0
  const ind = '';
  const props: string[] = [];
  let oauthProps = ['clientId: process.env.SF_CLIENT_ID', 'clientSecret: process.env.SF_CLIENT_SECRET'];
  for (const p of arg?.getProperties() ?? []) {
    const name = Node.isPropertyAssignment(p) || Node.isShorthandPropertyAssignment(p) ? p.getName() : undefined;
    if (name === 'refreshFn' || name === 'loginUrl') continue;
    if (name === 'oauth2' && Node.isPropertyAssignment(p)) {
      const init = p.getInitializerIfKindOrThrow(SyntaxKind.ObjectLiteralExpression);
      oauthProps = init.getProperties().filter((q) => !(Node.isPropertyAssignment(q) && q.getName() === 'loginUrl')).map((q) => q.getText());
      continue;
    }
    props.push(p.getText());
  }
  oauthProps.push('// client credentials only works on your My Domain: https://<yourdomain>.my.salesforce.com\n' + `${ind}    loginUrl: process.env.SF_MY_DOMAIN_URL`);
  props.unshift(`oauth2: {\n${ind}    ${oauthProps.join(`,\n${ind}    `)},\n${ind}  }`);
  props.push(refreshFn(ind + '  '));
  const literal = `{\n${ind}  ${props.join(`,\n${ind}  `)},\n${ind}}`;
  if (arg) arg.replaceWithText(literal);
  else ctor.addArgument(literal);
  return true;
}

function fixJsGrant(sf: SourceFile, line: number): boolean {
  for (const p of sf.getDescendantsOfKind(SyntaxKind.PropertyAssignment)) {
    if (p.getStartLineNumber() !== line || p.getName() !== 'grant_type') continue;
    const init = p.getInitializer();
    if (!init || !Node.isStringLiteral(init) || init.getLiteralValue() !== 'password') continue;
    const obj = p.getParentIfKind(SyntaxKind.ObjectLiteralExpression);
    if (!obj) return false;
    init.setLiteralValue('client_credentials');
    for (const name of ['username', 'password']) propNamed(obj, name)?.remove();
    return true;
  }
  return false;
}

function fixJs(text: string, findings: Finding[], recipes: Recipe[]): string {
  const sf = project.createSourceFile(`/fix${n++}.tsx`, text, { overwrite: true });
  try {
    // bottom-up so earlier line numbers stay valid
    for (const f of [...findings].sort((a, b) => b.line - a.line)) {
      let ok = false;
      if (f.rule === 'SF-JS-JSFORCE-LOGIN') ok = fixJsforceLogin(sf, f.line);
      else if (f.rule === 'SF-JS-PASSWORD-GRANT') ok = fixJsGrant(sf, f.line);
      if (ok && f.rule === 'SF-JS-PASSWORD-GRANT') recipes.push({ file: f.file, line: f.line, text: 'patched grant_type; make sure this request goes to your My Domain host, not login.salesforce.com' });
      if (!ok) recipes.push({ file: f.file, line: f.line, text: RECIPE[f.flow] ?? 'review by hand' });
    }
    return sf.getFullText();
  } finally {
    project.removeSourceFile(sf);
  }
}

function fixPy(text: string, findings: Finding[], recipes: Recipe[]): string {
  const lines = text.split('\n');
  const drop = new Set<number>();
  let needOs = false;
  const withFix = findings.filter((f) => f.fix).sort((a, b) => b.fix!.span[0] - a.fix!.span[0] || b.fix!.span[1] - a.fix!.span[1]);
  for (const f of findings.filter((x) => !x.fix)) recipes.push({ file: f.file, line: f.line, text: RECIPE[f.flow] ?? 'review by hand' });
  for (const f of withFix) {
    const fix = f.fix as PyFix;
    const [l1, c1, l2, c2] = fix.span;
    const head = lines[l1 - 1]!.slice(0, c1);
    const tail = lines[l2 - 1]!.slice(c2);
    let replacement: string;
    if (fix.kind === 'py-call') {
      needOs = true;
      const args = [
        'consumer_key=os.environ["SF_CLIENT_ID"]',
        'consumer_secret=os.environ["SF_CLIENT_SECRET"]',
        // simple-salesforce builds https://{domain}.salesforce.com, so this is e.g. "acme.my"
        'domain=os.environ["SF_MY_DOMAIN"]',
        ...fix.keep,
      ];
      replacement = `${fix.func}(${args.join(', ')})`;
    } else {
      replacement = '"client_credentials"';
      const singleLine = fix.drop_lines.every((l) => l > fix.dict_lines[0] && l < fix.dict_lines[1]);
      if (singleLine) fix.drop_lines.forEach((l) => drop.add(l));
      recipes.push({ file: f.file, line: f.line, text: 'patched grant_type; send it to your My Domain host, not login.salesforce.com' + (singleLine ? '' : ' (remove username/password by hand)') });
    }
    lines.splice(l1 - 1, l2 - l1 + 1, head + replacement + tail);
    // keep dropped-line numbers aligned with a multi-line replacement
    if (l2 > l1) {
      const shift = l2 - l1;
      for (const d of [...drop]) if (d > l2) {
        drop.delete(d);
        drop.add(d - shift);
      }
    }
  }
  let out = lines.filter((_, i) => !drop.has(i + 1));
  if (needOs && !out.some((l) => /^\s*import\s+os\b|^\s*import\s+[\w, ]*\bos\b/.test(l))) {
    let at = 0;
    if (out[0]?.startsWith('#!')) at = 1;
    // after a module docstring / __future__ imports
    while (at < out.length && /^(from __future__|"""|#)/.test(out[at]!)) at++;
    out = [...out.slice(0, at), 'import os', ...out.slice(at)];
  }
  return out.join('\n');
}

export async function planFixes(result: ScanResult): Promise<FixPlan> {
  const plan: FixPlan = { patches: [], recipes: [] };
  const byFile = new Map<string, Finding[]>();
  for (const f of result.findings) {
    if (!RETIRING.has(f.flow)) continue;
    byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  }
  for (const [file, findings] of byFile) {
    const abs = join(result.base, file);
    const before = await readFile(abs, 'utf8');
    let after = before;
    if (/\.(?:[cm]?[jt]sx?)$/.test(file)) after = fixJs(before, findings, plan.recipes);
    else if (file.endsWith('.py')) after = fixPy(before, findings, plan.recipes);
    else for (const f of findings) plan.recipes.push({ file, line: f.line, text: RECIPE[f.flow] ?? 'review by hand' });
    if (after !== before) plan.patches.push({ file, abs, before, after, diff: unifiedDiff(file, before, after) });
  }
  plan.recipes.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  return plan;
}

export async function applyFixes(plan: FixPlan): Promise<number> {
  for (const p of plan.patches) {
    const now = await readFile(p.abs, 'utf8');
    if (now !== p.before) throw new Error(`${p.file} changed since the scan; re-run fix`);
    await writeFile(p.abs, p.after);
  }
  return plan.patches.length;
}
