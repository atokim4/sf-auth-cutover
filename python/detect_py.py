"""Python side of the sf-auth-cutover detector. Run as: python3 -I detect_py.py < paths.json

Reads a JSON list of file paths on stdin, prints a JSON list of findings. Parses with ast only and
never imports or executes the scanned code.
"""
import ast
import json
import re
import sys

SALESFORCE_HINT = re.compile(r"services/oauth2/token|salesforce\.com|force\.com|salesforce|sfdc", re.I)
TOKEN_PATH = re.compile(r"services/oauth2/token|(?:my\.)?salesforce\.com|force\.com", re.I)
SOAP_NS = re.compile(r"urn:(?:partner|enterprise)\.soap\.sforce\.com", re.I)
SOAP_LOGIN = re.compile(r"<\s*(?:\w+:)?login[\s>]", re.I)
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"

# Positional parameter order (simple-salesforce 1.12.x)
SF_PARAMS = ["username", "password", "security_token", "session_id", "instance", "instance_url",
             "organizationId", "version", "proxies", "session", "client_id", "domain", "consumer_key",
             "consumer_secret", "privatekey_file", "privatekey"]
LOGIN_PARAMS = ["username", "password", "security_token", "organizationId", "sf_version", "proxies",
                "session", "client_id", "domain", "instance_url", "consumer_key", "consumer_secret",
                "privatekey_file", "privatekey", "scratch_url"]
SOAP_CLIENT_MODULES = {"beatbox", "pyforce", "sforce"}
# arguments that only feed the old login; dropped when rewriting to client credentials
AUTH_PARAMS = {"username", "password", "security_token", "organizationId", "consumer_key", "consumer_secret",
               "domain", "privatekey_file", "privatekey", "instance_url"}


def classify_salesforce(keys):
    """Branch order of simple_salesforce.api.Salesforce.__init__ (1.12.11)."""
    has = lambda *ks: all(k in keys for k in ks)  # noqa: E731
    if has("username", "password", "security_token"):
        return "soap-login", "Salesforce(username, password, security_token) logs in with SOAP login()"
    if has("session_id") and ("instance" in keys or "instance_url" in keys):
        return None, None
    if has("username", "password", "organizationId"):
        return "soap-login", "Salesforce(username, password, organizationId) logs in with SOAP login()"
    if has("username", "password", "consumer_key", "consumer_secret"):
        return "oauth-password", "Salesforce(username, password, consumer_key, consumer_secret) uses grant_type=password"
    if has("username", "consumer_key") and ("privatekey_file" in keys or "privatekey" in keys):
        return "jwt-bearer", "JWT bearer flow"
    if has("consumer_key", "consumer_secret", "domain"):
        return "client-credentials", "client credentials flow"
    return None, None


def classify_login(keys):
    """Branch order of simple_salesforce.login.SalesforceLogin (1.12.11)."""
    has = lambda *ks: all(k in keys for k in ks)  # noqa: E731
    if has("security_token"):
        return "soap-login", "SalesforceLogin(..., security_token) logs in with SOAP login()"
    if has("username", "consumer_key", "consumer_secret"):
        return "oauth-password", "SalesforceLogin(username, consumer_key, consumer_secret) uses grant_type=password even without a password"
    if has("organizationId") or has("username", "password"):
        return "soap-login", "SalesforceLogin(username, password) logs in with SOAP login()"
    if has("username", "consumer_key") and ("privatekey_file" in keys or "privatekey" in keys):
        return "jwt-bearer", "JWT bearer flow"
    if has("consumer_key", "consumer_secret"):
        return "client-credentials", "client credentials flow"
    return None, None


def is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def str_value(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class Visitor(ast.NodeVisitor):
    def __init__(self, path, lines, src=""):
        self.path, self.lines, self.src = path, lines, src
        self.findings = []
        self.sf_names = {}  # local name -> 'Salesforce' | 'SalesforceLogin'
        self.sf_modules = set()  # names bound to the simple_salesforce module
        self.soap_modules = set()  # beatbox / pyforce module aliases
        self.soap_clients = set()  # variable names holding beatbox/pyforce clients
        self.strings = []  # (value, node)
        self.dict_keys = {}  # var name -> set of keys (for **kwargs)

    def char_col(self, line, byte_col):
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        return len(text.encode("utf-8")[:byte_col].decode("utf-8", errors="ignore"))

    def span(self, node):
        return [node.lineno, self.char_col(node.lineno, node.col_offset),
                node.end_lineno, self.char_col(node.end_lineno, node.end_col_offset)]

    def add(self, node, rule, flow, confidence, message, library=None, line_offset=0, fix=None):
        line = getattr(node, "lineno", 1) + line_offset
        snippet = self.lines[line - 1].strip()[:200] if 0 < line <= len(self.lines) else ""
        self.findings.append({"rule": rule, "flow": flow, "file": self.path, "line": line,
                              "column": getattr(node, "col_offset", 0) + 1, "confidence": confidence,
                              "message": message, "snippet": snippet, "library": library,
                              **({"fix": fix} if fix else {})})

    # imports
    def visit_Import(self, node):
        for a in node.names:
            root = a.name.split(".")[0]
            if root == "simple_salesforce":
                self.sf_modules.add(a.asname or a.name)
            if root in SOAP_CLIENT_MODULES:
                self.soap_modules.add(a.asname or root)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = (node.module or "").split(".")[0]
        if mod == "simple_salesforce":
            for a in node.names:
                if a.name in ("Salesforce", "SalesforceLogin"):
                    self.sf_names[a.asname or a.name] = a.name
        if mod in SOAP_CLIENT_MODULES:
            for a in node.names:
                self.soap_modules.add(a.asname or a.name)
        self.generic_visit(node)

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Dict):
            keys = {str_value(k) for k in node.value.keys if k is not None and str_value(k)}
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.dict_keys[t.id] = keys
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "dict":
            keys = {kw.arg for kw in node.value.keywords if kw.arg}
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.dict_keys[t.id] = keys
        if isinstance(node.value, ast.Call):
            f = node.value.func
            root = f
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.soap_modules:
                for t in node.targets:
                    name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
                    if name:
                        self.soap_clients.add(name)
        # data["grant_type"] = "password"
        for t in node.targets:
            if isinstance(t, ast.Subscript) and str_value(t.slice) == "grant_type":
                flow = {"password": "oauth-password", "client_credentials": "client-credentials",
                        JWT_GRANT: "jwt-bearer"}.get(str_value(node.value))
                if flow:
                    self.pending_grants.append((node.value, flow))
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            self.strings.append((node.value, node))

    def call_target(self, func):
        if isinstance(func, ast.Name) and func.id in self.sf_names:
            return self.sf_names[func.id]
        if isinstance(func, ast.Attribute) and func.attr in ("Salesforce", "SalesforceLogin"):
            base = func.value
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name) and base.id in self.sf_modules:
                return func.attr
        return None

    def visit_Call(self, node):
        target = self.call_target(node.func)
        if target:
            self.check_simple_salesforce(node, target)
        # beatbox / pyforce: client.login(user, pass)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "login":
            recv = node.func.value
            name = recv.id if isinstance(recv, ast.Name) else recv.attr if isinstance(recv, ast.Attribute) else None
            if name in self.soap_clients:
                self.add(node, "SF-PY-SOAP-CLIENT", "soap-login", "high",
                         "beatbox/pyforce client.login() is SOAP login()", "beatbox/pyforce")
        self.generic_visit(node)

    def check_simple_salesforce(self, node, target):
        params = SF_PARAMS if target == "Salesforce" else LOGIN_PARAMS
        keys, unknown = set(), False
        domain_literal = None
        for i, arg in enumerate(node.args):
            if isinstance(arg, ast.Starred):
                unknown = True
            elif i < len(params) and not is_none(arg):
                keys.add(params[i])
        for kw in node.keywords:
            if kw.arg is None:
                v = kw.value
                if isinstance(v, ast.Dict):
                    keys |= {str_value(k) for k in v.keys if k is not None and str_value(k)}
                elif isinstance(v, ast.Name) and v.id in self.dict_keys:
                    keys |= self.dict_keys[v.id]
                else:
                    unknown = True
            elif not is_none(kw.value):
                keys.add(kw.arg)
                if kw.arg == "domain":
                    domain_literal = str_value(kw.value)
        if target == "Salesforce" and "domain" not in keys and len(node.args) > 11:
            domain_literal = str_value(node.args[11])
        flow, msg = (classify_salesforce if target == "Salesforce" else classify_login)(keys)
        lib = "simple-salesforce"
        if flow is None:
            if unknown:
                self.add(node, "SF-PY-SIMPLE-SALESFORCE-DYNAMIC", "username-password", "low",
                         f"{target}(**...) with arguments built elsewhere: check which login flow it ends up using", lib)
            return
        if flow == "client-credentials":
            if domain_literal in ("login", "test"):
                self.add(node, "SF-PY-CC-GENERIC-DOMAIN", "client-credentials", "high",
                         f"client credentials with domain='{domain_literal}' never reaches the token endpoint; use your My Domain, e.g. domain='acme.my'", lib)
                return
            self.add(node, "SF-PY-SIMPLE-SALESFORCE", flow, "high", msg, lib)
            return
        conf = "medium" if unknown else "high"
        fix = None
        if flow in ("soap-login", "oauth-password") and not unknown and not any(
                kw.arg is None for kw in node.keywords):
            positional_ok = all(i < len(params) and params[i] in AUTH_PARAMS for i in range(len(node.args)))
            if positional_ok:
                fix = {"kind": "py-call", "span": self.span(node),
                       "func": ast.get_source_segment(self.src, node.func),
                       "keep": [ast.get_source_segment(self.src, kw) for kw in node.keywords
                                if kw.arg not in AUTH_PARAMS]}
        rule = {"soap-login": "SF-PY-SIMPLE-SALESFORCE-SOAP", "oauth-password": "SF-PY-SIMPLE-SALESFORCE-PASSWORD",
                "jwt-bearer": "SF-PY-SIMPLE-SALESFORCE"}[flow]
        self.add(node, rule, flow, conf, msg, lib, fix=fix)

    def visit_Dict(self, node):
        pairs = {str_value(k): v for k, v in zip(node.keys, node.values) if k is not None and str_value(k)}
        gt = pairs.get("grant_type")
        if gt is not None:
            val = str_value(gt)
            if val == "password":
                drop = [k.lineno for k in node.keys if k is not None and str_value(k) in ("username", "password")]
                self.grant_fixes[id(gt)] = {"kind": "py-grant", "span": self.span(gt), "drop_lines": drop,
                                            "dict_lines": [node.lineno, node.end_lineno]}
                self.pending_grants.append((gt, "oauth-password"))
            elif val == "client_credentials":
                self.pending_grants.append((gt, "client-credentials"))
            elif val == JWT_GRANT:
                self.pending_grants.append((gt, "jwt-bearer"))
        self.generic_visit(node)

    def visit_keyword(self, node):
        # requests.post(url, data=dict(grant_type="password", ...)) or func(grant_type="password")
        if node.arg == "grant_type":
            val = str_value(node.value)
            if val == "password":
                self.pending_grants.append((node.value, "oauth-password"))
            elif val == "client_credentials":
                self.pending_grants.append((node.value, "client-credentials"))
            elif val == JWT_GRANT:
                self.pending_grants.append((node.value, "jwt-bearer"))
        self.generic_visit(node)

    pending_grants: list


def identifiers(tree):
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            out.append(n.attr)
        elif isinstance(n, ast.arg):
            out.append(n.arg)
    return out


def scan_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        src = fh.read()
    try:
        tree = ast.parse(src, filename=path)
    except (SyntaxError, ValueError) as e:
        return [], f"{type(e).__name__}: {e}"
    v = Visitor(path, src.splitlines(), src)
    v.pending_grants = []
    v.grant_fixes = {}
    v.visit(tree)

    strings = [s for s, _ in v.strings]
    token_ctx = any(TOKEN_PATH.search(s) for s in strings)
    word_ctx = token_ctx or any(SALESFORCE_HINT.search(s) for s in strings) or any(
        SALESFORCE_HINT.search(i) for i in identifiers(tree))
    covered = {(f["line"]) for f in v.findings}
    for node, flow in v.pending_grants:
        if not word_ctx or node.lineno in covered:
            continue
        rule = {"oauth-password": "SF-PY-PASSWORD-GRANT", "client-credentials": "SF-PY-CLIENT-CREDENTIALS",
                "jwt-bearer": "SF-PY-JWT-BEARER"}[flow]
        msg = {"oauth-password": "grant_type=password sent to the Salesforce token endpoint",
               "client-credentials": "client credentials request", "jwt-bearer": "JWT bearer request"}[flow]
        v.add(node, rule, flow, "high" if token_ctx else "medium", msg, fix=v.grant_fixes.get(id(node)))
        covered.add(node.lineno)
    soap_ns = any(SOAP_NS.search(s) for s in strings)
    for s, node in v.strings:
        m = SOAP_LOGIN.search(s) if soap_ns else None
        if m and node.lineno not in covered:
            v.add(node, "SF-PY-SOAP-ENVELOPE", "soap-login", "high", "hand-built SOAP login() envelope",
                  line_offset=s[:m.start()].count("\n"))
            covered.add(node.lineno)
    return v.findings, None


def main():
    paths = json.load(sys.stdin)
    findings, errors = [], []
    for p in paths:
        try:
            f, err = scan_file(p)
        except (OSError, RecursionError) as e:
            f, err = [], f"{type(e).__name__}: {e}"
        findings.extend(f)
        if err:
            errors.append({"file": p, "error": err})
    json.dump({"findings": findings, "errors": errors}, sys.stdout)


if __name__ == "__main__":
    main()
