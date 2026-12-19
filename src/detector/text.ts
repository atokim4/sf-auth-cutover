/**
 * Regex + context detector for languages without an AST pass here (PHP, Java, Kotlin, C#, Go, Ruby,
 * shell) and for config files. Comments are blanked first (newlines kept) so a mention of Salesforce
 * in a comment is not context, and commented-out code is not a finding.
 */
import { nearbyConfidence } from './context.js';
import { SOAP_LOGIN, SOAP_NS, TOKEN_CONTEXT, WORD_CONTEXT, type Confidence, type Finding, type Flow } from './types.js';

export type TextKind = 'c-like' | 'hash' | 'php' | 'config' | 'xml';

const blank = (s: string) => s.replace(/[^\n]/g, ' ');

/** Blank out comments, keep strings. Small state machine; good enough for detection. */
export function stripComments(src: string, kind: TextKind): string {
  if (kind === 'config') {
    return src
      .split('\n')
      .map((l) => (/^\s*[#;!]/.test(l) || /^\s*\/\//.test(l) ? blank(l) : l))
      .join('\n');
  }
  if (kind === 'xml') return src.replace(/<!--[\s\S]*?-->/g, blank);
  const hash = kind === 'hash' || kind === 'php';
  const slash = kind !== 'hash';
  let out = '';
  let i = 0;
  let quote: string | null = null;
  while (i < src.length) {
    const c = src[i]!;
    const next = src[i + 1];
    if (quote) {
      out += c;
      if (c === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (c === quote) quote = null;
      i++;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      quote = c;
      out += c;
      i++;
      continue;
    }
    if (slash && c === '/' && next === '/') {
      const end = src.indexOf('\n', i);
      const stop = end === -1 ? src.length : end;
      out += blank(src.slice(i, stop));
      i = stop;
      continue;
    }
    if (slash && c === '/' && next === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? src.length : end + 2;
      out += blank(src.slice(i, stop));
      i = stop;
      continue;
    }
    if (hash && c === '#' && !(kind === 'php' && next === '[')) {
      const end = src.indexOf('\n', i);
      const stop = end === -1 ? src.length : end;
      out += blank(src.slice(i, stop));
      i = stop;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

interface Rule {
  id: string;
  flow: Flow;
  re: RegExp;
  message: string;
  library?: string;
  /** extra regex that must match somewhere in the (comment-free) file */
  requires?: RegExp;
  /** if set, the finding needs Salesforce context and gets this confidence logic */
  needsContext?: boolean;
  confidence?: Confidence;
}

const GRANT = (v: string) =>
  new RegExp(
    String.raw`grant_type=${v}\b|["':]grant_type["']?\s*(?:=>|:|,|=)\s*(?:\{|\[|array\()?\s*["']${v}["']|grant_type\s*(?:=>|:|=)\s*["']${v}["']`,
    'g',
  );

const RULES: Rule[] = [
  { id: 'SF-TX-PASSWORD-GRANT', flow: 'oauth-password', re: GRANT('password'), message: 'grant_type=password sent to the Salesforce token endpoint', needsContext: true },
  { id: 'SF-TX-CLIENT-CREDENTIALS', flow: 'client-credentials', re: GRANT('client_credentials'), message: 'client credentials request', needsContext: true },
  { id: 'SF-TX-JWT-BEARER', flow: 'jwt-bearer', re: /urn:ietf:params:oauth:grant-type:jwt-bearer/g, message: 'JWT bearer request', needsContext: true },
  // PHP Force.com toolkit
  { id: 'SF-TX-PHP-TOOLKIT-LOGIN', flow: 'soap-login', re: /->\s*login\s*\(/g, requires: /new\s+\\?Sforce(?:Partner|Enterprise)Client\b/, message: 'PHP Force.com Toolkit ->login() is SOAP login()', library: 'force.com-toolkit-for-php', confidence: 'high' },
  // Laravel omniphx/forrest config
  { id: 'SF-TX-FORREST-USERPASSWORD', flow: 'oauth-password', re: /["']authentication["']\s*=>\s*["']UserPassword["']/g, message: "Forrest 'UserPassword' authentication uses grant_type=password", library: 'omniphx/forrest', confidence: 'high' },
  { id: 'SF-TX-FORREST-USERPASSWORDSOAP', flow: 'soap-login', re: /["']authentication["']\s*=>\s*["']UserPasswordSoap["']/g, message: "Forrest 'UserPasswordSoap' authentication uses SOAP login()", library: 'omniphx/forrest', confidence: 'high' },
  // Java WSC (com.sforce.soap): ConnectorConfig with username/password then Connector.newConnection
  { id: 'SF-TX-JAVA-WSC-LOGIN', flow: 'soap-login', re: /\bConnector\s*\.\s*newConnection\s*\(/g, requires: /\bsetPassword\s*\(/, message: 'WSC Connector.newConnection() with username/password calls SOAP login()', library: 'force-wsc', confidence: 'high' },
  { id: 'SF-TX-WSC-LOGIN-CALL', flow: 'soap-login', re: /\b\w*(?:[Pp]artner|[Ee]nterprise)?[Cc]onnection\s*\.\s*login\s*\(/g, requires: /com\.sforce\.soap/, message: 'WSC connection.login() is SOAP login()', library: 'force-wsc', confidence: 'high' },
  // .NET SOAP proxy
  { id: 'SF-TX-DOTNET-SFORCESERVICE-LOGIN', flow: 'soap-login', re: /\.\s*login\s*\(/g, requires: /\bSforceService\b/, message: 'SforceService.login() is SOAP login()', confidence: 'high' },
  // Ruby restforce: username + password => OAuth password grant
  { id: 'SF-TX-RESTFORCE-PASSWORD', flow: 'oauth-password', re: /\bRestforce\.new\s*\(?[^)]*?\bpassword\s*:/gs, message: 'Restforce.new with username/password uses grant_type=password', library: 'restforce', confidence: 'high' },
  // Go
  { id: 'SF-TX-GO-FORCE-CREATE', flow: 'oauth-password', re: /\bforce\s*\.\s*Create\s*\(/g, requires: /nimajalali\/go-force/, message: 'go-force force.Create(...) logs in with grant_type=password', library: 'go-force', confidence: 'high' },
  { id: 'SF-TX-GO-SIMPLEFORCE-LOGIN', flow: 'soap-login', re: /\.\s*LoginPassword\s*\(/g, requires: /simpleforce/, message: 'simpleforce LoginPassword() is SOAP login()', library: 'simpleforce', confidence: 'high' },
];

const CONFIG_KEY = /^\s*(?:export\s+)?["']?((?:SF|SFDC|SALESFORCE|FORCE)[_.-]?(?:[A-Z]+[_.-])?(?:PASSWORD|PASSWD|PASS|SECURITY[_.-]?TOKEN))["']?\s*[:=]/i;
const NESTED_SECURITY_TOKEN = /^\s*["']?security[_-]?token["']?\s*[:=]/i;

function lineAt(src: string, idx: number): number {
  let n = 1;
  for (let i = 0; i < idx && i < src.length; i++) if (src.charCodeAt(i) === 10) n++;
  return n;
}

export function scanText(path: string, src: string, kind: TextKind): Finding[] {
  const code = stripComments(src, kind);
  const lines = src.split('\n');
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const tokenCtx = TOKEN_CONTEXT.test(code);
  const wordCtx = tokenCtx || WORD_CONTEXT.test(code);
  const codeLines = code.split('\n');

  const push = (rule: string, flow: Flow, line: number, column: number, confidence: Confidence, message: string, library?: string) => {
    const key = `${line}:${flow}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ rule, flow, file: path, line, column, confidence, message, snippet: (lines[line - 1] ?? '').trim().slice(0, 200), library: library ?? null });
  };

  if (kind === 'config') {
    code.split('\n').forEach((l, i) => {
      const m = CONFIG_KEY.exec(l);
      if (m && !/(?:CLIENT|CONSUMER)/i.test(m[1]!)) {
        push('SF-CFG-PASSWORD-KEY', 'config-hint', i + 1, 1, 'low', `${m[1]} in config: a Salesforce password or security token, usually for a username-password login`);
      } else if (wordCtx && NESTED_SECURITY_TOKEN.test(l)) {
        push('SF-CFG-SECURITY-TOKEN', 'config-hint', i + 1, 1, 'low', 'security_token in Salesforce config: used only by username-password logins');
      }
    });
  }

  for (const r of RULES) {
    if (r.requires && !r.requires.test(code)) continue;
    if (r.needsContext && !wordCtx) continue;
    r.re.lastIndex = 0;
    for (let m = r.re.exec(code); m; m = r.re.exec(code)) {
      const line = lineAt(code, m.index);
      const col = m.index - code.lastIndexOf('\n', m.index - 1);
      const conf = r.needsContext ? nearbyConfidence(codeLines, line) : (r.confidence ?? 'high');
      push(r.id, r.flow, line, col, conf, r.message, r.library);
      if (m[0].length === 0) r.re.lastIndex++;
    }
  }

  // hand-built SOAP envelopes in any language
  if (SOAP_NS.test(code)) {
    const re = new RegExp(SOAP_LOGIN.source, 'gi');
    for (let m = re.exec(code); m; m = re.exec(code)) {
      push('SF-TX-SOAP-ENVELOPE', 'soap-login', lineAt(code, m.index), 1, 'high', 'hand-built SOAP login() envelope');
    }
  }
  return findings;
}
