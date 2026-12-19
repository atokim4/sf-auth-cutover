/** JS/TS detector: syntax tree only (ts-morph), the scanned code is never executed. */
import { Node, Project, SyntaxKind, type CallExpression, type NewExpression, type SourceFile } from 'ts-morph';
import { JWT_GRANT, SOAP_LOGIN, SOAP_NS, TOKEN_CONTEXT, WORD_CONTEXT, type Confidence, type Finding, type Flow } from './types.js';

const JSFORCE_MODULES = new Set(['jsforce', '@jsforce/jsforce-node']);
const project = new Project({ useInMemoryFileSystem: true, compilerOptions: { allowJs: true } });
let counter = 0;

function stringValue(n: Node | undefined): string | undefined {
  if (!n) return undefined;
  if (Node.isStringLiteral(n) || Node.isNoSubstitutionTemplateLiteral(n)) return n.getLiteralValue();
  return undefined;
}

function propName(n: Node): string | undefined {
  if (Node.isPropertyAssignment(n) || Node.isShorthandPropertyAssignment(n)) {
    const nameNode = n.getNameNode();
    if (Node.isIdentifier(nameNode)) return nameNode.getText();
    return stringValue(nameNode);
  }
  return undefined;
}

/** last identifier of a receiver: conn, this.conn, ctx.sf.conn -> conn */
function receiverName(n: Node): string | undefined {
  if (Node.isIdentifier(n)) return n.getText();
  if (Node.isPropertyAccessExpression(n)) return n.getName();
  if (Node.isAwaitExpression(n) || Node.isParenthesizedExpression(n)) return receiverName(n.getExpression());
  return undefined;
}

interface JsforceBindings {
  /** identifiers bound to the jsforce module (default/namespace import or require) */
  modules: Set<string>;
  /** identifiers bound to Connection / OAuth2 classes */
  connectionCtors: Set<string>;
  oauth2Ctors: Set<string>;
}

function collectJsforceBindings(sf: SourceFile): JsforceBindings {
  const b: JsforceBindings = { modules: new Set(), connectionCtors: new Set(), oauth2Ctors: new Set() };
  for (const imp of sf.getImportDeclarations()) {
    if (!JSFORCE_MODULES.has(imp.getModuleSpecifierValue())) continue;
    const def = imp.getDefaultImport();
    if (def) b.modules.add(def.getText());
    const ns = imp.getNamespaceImport();
    if (ns) b.modules.add(ns.getText());
    for (const named of imp.getNamedImports()) {
      const local = named.getAliasNode()?.getText() ?? named.getName();
      if (named.getName() === 'Connection') b.connectionCtors.add(local);
      if (named.getName() === 'OAuth2') b.oauth2Ctors.add(local);
    }
  }
  for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
    const callee = call.getExpression();
    if (!Node.isIdentifier(callee) || callee.getText() !== 'require') continue;
    const mod = stringValue(call.getArguments()[0]);
    if (!mod || !JSFORCE_MODULES.has(mod)) continue;
    let parent: Node | undefined = call.getParent();
    let viaProp: string | undefined;
    if (parent && Node.isPropertyAccessExpression(parent)) {
      viaProp = parent.getName();
      parent = parent.getParent();
    }
    if (!parent || !Node.isVariableDeclaration(parent)) continue;
    const nameNode = parent.getNameNode();
    if (Node.isIdentifier(nameNode)) {
      if (viaProp === 'Connection') b.connectionCtors.add(nameNode.getText());
      else if (viaProp === 'OAuth2') b.oauth2Ctors.add(nameNode.getText());
      else if (!viaProp) b.modules.add(nameNode.getText());
    } else if (Node.isObjectBindingPattern(nameNode)) {
      for (const el of nameNode.getElements()) {
        const prop = el.getPropertyNameNode()?.getText() ?? el.getName();
        if (prop === 'Connection') b.connectionCtors.add(el.getName());
        if (prop === 'OAuth2') b.oauth2Ctors.add(el.getName());
      }
    }
  }
  return b;
}

function isCtor(expr: Node, names: Set<string>, modules: Set<string>, cls: string): boolean {
  if (Node.isIdentifier(expr)) return names.has(expr.getText());
  if (Node.isPropertyAccessExpression(expr)) {
    return expr.getName() === cls && Node.isIdentifier(expr.getExpression()) && modules.has(expr.getExpression().getText());
  }
  return false;
}

type OauthState = 'yes' | 'no' | 'unknown';

function connectionOauth(ne: NewExpression): OauthState {
  const arg = ne.getArguments()[0];
  if (!arg) return 'no';
  if (!Node.isObjectLiteralExpression(arg)) return 'unknown';
  let sawSpread = false;
  for (const p of arg.getProperties()) {
    if (Node.isSpreadAssignment(p)) sawSpread = true;
    if (propName(p) === 'oauth2') return 'yes';
  }
  return sawSpread ? 'unknown' : 'no';
}

function assignedName(ne: Node): string | undefined {
  let p = ne.getParent();
  while (p && (Node.isParenthesizedExpression(p) || Node.isAsExpression(p) || Node.isAwaitExpression(p))) p = p.getParent();
  if (!p) return undefined;
  if (Node.isVariableDeclaration(p)) {
    const n = p.getNameNode();
    return Node.isIdentifier(n) ? n.getText() : undefined;
  }
  if (Node.isBinaryExpression(p) && p.getOperatorToken().getKind() === SyntaxKind.EqualsToken) return receiverName(p.getLeft());
  if (Node.isPropertyDeclaration(p) || Node.isPropertyAssignment(p)) return p.getName();
  return undefined;
}

/**
 * Every JS rule needs one of these in the text: a grant_type key, a jsforce/nforce import, or the SOAP
 * namespace (…soap.sforce.com). Without them no rule can fire, so skip the parse (most files in a big repo).
 */
const MAY_MATCH = /grant_type|jsforce|nforce|sforce\.com/i;

export function scanJs(path: string, text: string): Finding[] {
  if (!MAY_MATCH.test(text)) return [];
  const sf = project.createSourceFile(`/f${counter++}.tsx`, text, { overwrite: true });
  try {
    return scanSource(path, sf);
  } finally {
    project.removeSourceFile(sf);
  }
}

function scanSource(path: string, sf: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const add = (node: Node, rule: string, flow: Flow, confidence: Confidence, message: string, library: string | null = null, lineOffset = 0) => {
    const line = node.getStartLineNumber() + lineOffset;
    const key = `${line}:${flow}`;
    if (seen.has(key)) return;
    seen.add(key);
    const pos = lineOffset ? { column: 1 } : sf.getLineAndColumnAtPos(node.getStart());
    const snippet = (sf.getFullText().split('\n')[line - 1] ?? '').trim().slice(0, 200);
    findings.push({ rule, flow, file: path, line, column: pos.column, confidence, message, snippet, library });
  };

  const b = collectJsforceBindings(sf);
  const usesJsforce = b.modules.size + b.connectionCtors.size + b.oauth2Ctors.size > 0;

  // context from strings + identifiers (comments excluded)
  const strings: { value: string; node: Node }[] = [];
  for (const n of sf.getDescendants()) {
    if (Node.isStringLiteral(n) || Node.isNoSubstitutionTemplateLiteral(n)) strings.push({ value: n.getLiteralValue(), node: n });
    else if (Node.isTemplateHead(n) || Node.isTemplateMiddle(n) || Node.isTemplateTail(n)) strings.push({ value: n.getLiteralText(), node: n });
  }
  const tokenCtx = strings.some((s) => TOKEN_CONTEXT.test(s.value));
  const wordCtx =
    tokenCtx ||
    usesJsforce ||
    strings.some((s) => WORD_CONTEXT.test(s.value)) ||
    sf.getDescendantsOfKind(SyntaxKind.Identifier).some((i) => WORD_CONTEXT.test(i.getText()));

  // 1. jsforce Connection objects
  const conns = new Map<string, OauthState>();
  const oauth2Vars = new Set<string>(['oauth2']);
  if (usesJsforce) {
    for (const ne of sf.getDescendantsOfKind(SyntaxKind.NewExpression)) {
      if (!isCtor(ne.getExpression(), b.oauth2Ctors, b.modules, 'OAuth2')) continue;
      const name = assignedName(ne);
      if (name) oauth2Vars.add(name);
    }
    for (const ne of sf.getDescendantsOfKind(SyntaxKind.NewExpression)) {
      if (!isCtor(ne.getExpression(), b.connectionCtors, b.modules, 'Connection')) continue;
      const name = assignedName(ne);
      if (name) conns.set(name, connectionOauth(ne));
    }
  }

  for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
    const callee = call.getExpression();
    if (!Node.isPropertyAccessExpression(callee)) continue;
    const method = callee.getName();
    const recv = receiverName(callee.getExpression());
    if (usesJsforce) checkJsforceCall(call, method, recv, conns, oauth2Vars, add);
  }

  // 2. grant_type literals: object literals, URLSearchParams/qs strings
  if (wordCtx) {
    const conf: Confidence = tokenCtx ? 'high' : 'medium';
    for (const obj of sf.getDescendantsOfKind(SyntaxKind.ObjectLiteralExpression)) {
      for (const p of obj.getProperties()) {
        if (propName(p) !== 'grant_type' || !Node.isPropertyAssignment(p)) continue;
        const v = stringValue(p.getInitializer());
        grantFinding(p, v, conf, add);
      }
    }
    for (const s of strings) {
      const m = /(?:^|[?&\s])grant_type=([\w:.%-]+)/.exec(s.value);
      if (m) grantFinding(s.node, decodeURIComponent(m[1]!), conf, add);
    }
    // params.append('grant_type', 'password') / ['grant_type', 'password'] tuples
    for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
      const args = call.getArguments();
      if (args.length >= 2 && stringValue(args[0]) === 'grant_type') grantFinding(call, stringValue(args[1]), conf, add);
    }
    // opts.grant_type = 'password' / opts['grant_type'] = 'password'
    for (const bin of sf.getDescendantsOfKind(SyntaxKind.BinaryExpression)) {
      if (bin.getOperatorToken().getKind() !== SyntaxKind.EqualsToken) continue;
      const left = bin.getLeft();
      const key = Node.isPropertyAccessExpression(left)
        ? left.getName()
        : Node.isElementAccessExpression(left)
          ? stringValue(left.getArgumentExpression())
          : undefined;
      if (key === 'grant_type') grantFinding(bin, stringValue(bin.getRight()), conf, add);
    }
    for (const arr of sf.getDescendantsOfKind(SyntaxKind.ArrayLiteralExpression)) {
      const els = arr.getElements();
      if (els.length === 2 && stringValue(els[0]) === 'grant_type') grantFinding(arr, stringValue(els[1]), conf, add);
    }
  }

  // nforce / nforce8: org.authenticate({ username, password }) is the password grant
  if (/(?:require\s*\(\s*|from\s+)["']nforce8?["']/.test(sf.getFullText())) {
    for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
      const callee = call.getExpression();
      if (!Node.isPropertyAccessExpression(callee) || callee.getName() !== 'authenticate') continue;
      const arg = call.getArguments()[0];
      if (arg && Node.isObjectLiteralExpression(arg) && arg.getProperties().some((p) => propName(p) === 'password'))
        add(call, 'SF-JS-NFORCE-AUTHENTICATE', 'oauth-password', 'high', 'nforce authenticate({ username, password }) uses grant_type=password', 'nforce');
    }
  }

  // 3. hand-built SOAP login() envelopes
  if (strings.some((s) => SOAP_NS.test(s.value))) {
    for (const s of strings) {
      const m = SOAP_LOGIN.exec(s.value);
      if (!m) continue;
      // point at the <login> line inside multi-line templates
      const extra = s.value.slice(0, m.index).split('\n').length - 1;
      add(s.node, 'SF-JS-SOAP-ENVELOPE', 'soap-login', 'high', 'hand-built SOAP login() envelope', null, extra);
    }
  }
  return findings;
}

type AddFn = (node: Node, rule: string, flow: Flow, confidence: Confidence, message: string, library?: string | null, lineOffset?: number) => void;

function grantFinding(node: Node, value: string | undefined, conf: Confidence, add: AddFn) {
  if (value === 'password') add(node, 'SF-JS-PASSWORD-GRANT', 'oauth-password', conf, 'grant_type=password sent to the Salesforce token endpoint');
  else if (value === 'client_credentials') add(node, 'SF-JS-CLIENT-CREDENTIALS', 'client-credentials', conf, 'client credentials request');
  else if (value === JWT_GRANT) add(node, 'SF-JS-JWT-BEARER', 'jwt-bearer', conf, 'JWT bearer request');
}

function checkJsforceCall(
  call: CallExpression,
  method: string,
  recv: string | undefined,
  conns: Map<string, OauthState>,
  oauth2Vars: Set<string>,
  add: AddFn,
) {
  const lib = 'jsforce';
  const nargs = call.getArguments().length;
  if (method === 'loginByOAuth2') {
    add(call, 'SF-JS-JSFORCE-LOGIN-OAUTH2', 'oauth-password', 'high', 'jsforce loginByOAuth2() uses grant_type=password', lib);
  } else if (method === 'loginBySoap') {
    add(call, 'SF-JS-JSFORCE-LOGIN-SOAP', 'soap-login', 'high', 'jsforce loginBySoap() uses SOAP login()', lib);
  } else if (method === 'authenticate' && nargs === 2 && recv !== undefined && oauth2Vars.has(recv)) {
    add(call, 'SF-JS-JSFORCE-OAUTH2-AUTHENTICATE', 'oauth-password', 'high', 'jsforce OAuth2#authenticate(username, password) uses grant_type=password', lib);
  } else if (method === 'login' && (nargs === 2 || nargs === 3)) {
    const state = recv ? conns.get(recv) : undefined;
    if (state === 'yes') {
      add(call, 'SF-JS-JSFORCE-LOGIN', 'oauth-password', 'high', 'jsforce Connection#login() with an oauth2 client uses grant_type=password', lib);
    } else if (state === 'no') {
      add(call, 'SF-JS-JSFORCE-LOGIN', 'soap-login', 'high', 'jsforce Connection#login() without an oauth2 client uses SOAP login()', lib);
    } else {
      add(call, 'SF-JS-JSFORCE-LOGIN', 'username-password', state === 'unknown' ? 'high' : 'medium',
        'jsforce Connection#login(): grant_type=password if the connection has an oauth2 client, SOAP login() if not', lib);
    }
  } else if (method === 'authorize') {
    const arg = call.getArguments()[0];
    if (arg && Node.isObjectLiteralExpression(arg)) {
      for (const p of arg.getProperties()) {
        if (propName(p) !== 'grant_type' || !Node.isPropertyAssignment(p)) continue;
        const v = stringValue(p.getInitializer());
        if (v === 'client_credentials') add(call, 'SF-JS-JSFORCE-CLIENT-CREDENTIALS', 'client-credentials', 'high', 'jsforce authorize() with client credentials. Note: pass refreshFn, jsforce cannot refresh this session by itself', lib);
        if (v === JWT_GRANT) add(call, 'SF-JS-JSFORCE-JWT', 'jwt-bearer', 'high', 'jsforce authorize() with a JWT bearer assertion', lib);
      }
    }
  }
}
