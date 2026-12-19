import { lstat, opendir, readFile } from 'node:fs/promises';
import { basename, extname, join, relative, sep } from 'node:path';
import { scanJs } from './js.js';
import { scanPython } from './python.js';
import { scanText, type TextKind } from './text.js';
import { READY, RETIRING, type Finding } from './types.js';
import { GRANT_LITERAL_RULE, lower, nearbyConfidence } from './context.js';

export * from './types.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.venv', 'venv', 'env', 'site-packages', '__pycache__',
  '.next', '.nuxt', '.svelte-kit', 'coverage', 'target', 'bower_components', '.tox', '.mypy_cache', '.pytest_cache', '.gradle', '.idea',
]);
const JS_EXT = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);
const C_LIKE = new Set(['.java', '.kt', '.kts', '.scala', '.groovy', '.cs', '.go', '.swift', '.dart', '.rs', '.cls', '.apex']);
const HASH = new Set(['.rb', '.sh', '.bash', '.zsh', '.pl']);
const CONFIG = new Set(['.yml', '.yaml', '.properties', '.toml', '.ini', '.cfg', '.conf', '.json', '.tfvars', '.env']);
const SKIP_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'Pipfile.lock', 'poetry.lock']);
/** generated bundles can be huge; hand-written files past this are rare but real (a 567 KB service file in the census) */
const MAX_BYTES = 2 * 1024 * 1024;

export type FileKind = { lang: 'js' } | { lang: 'py' } | { lang: 'text'; kind: TextKind };

export function classifyFile(path: string): FileKind | null {
  const name = basename(path);
  if (SKIP_FILES.has(name)) return null;
  if (/\.min\.js$|\.d\.ts$|\.bundle\.js$/.test(name)) return null;
  if (name === '.env' || name.startsWith('.env.') || name.endsWith('.env')) return { lang: 'text', kind: 'config' };
  const ext = extname(name).toLowerCase();
  if (JS_EXT.has(ext)) return { lang: 'js' };
  if (ext === '.py') return { lang: 'py' };
  if (ext === '.php') return { lang: 'text', kind: 'php' };
  if (C_LIKE.has(ext)) return { lang: 'text', kind: 'c-like' };
  if (HASH.has(ext)) return { lang: 'text', kind: 'hash' };
  if (CONFIG.has(ext)) return { lang: 'text', kind: 'config' };
  if (ext === '.xml') return { lang: 'text', kind: 'xml' };
  return null;
}

async function* walk(dir: string): AsyncGenerator<string> {
  let handle;
  try {
    handle = await opendir(dir);
  } catch {
    return;
  }
  for await (const ent of handle) {
    if (ent.isSymbolicLink()) continue;
    const p = join(dir, ent.name);
    if (ent.isDirectory()) {
      if (!SKIP_DIRS.has(ent.name)) yield* walk(p);
    } else if (ent.isFile()) {
      yield p;
    }
  }
}

/** bundles and generated code: one huge line. Parsing them is slow and they are not the code you edit. */
export function isMinified(text: string): boolean {
  let start = 0;
  for (;;) {
    const nl = text.indexOf('\n', start);
    const end = nl === -1 ? text.length : nl;
    if (end - start > 5000) return true;
    if (nl === -1) return false;
    start = nl + 1;
  }
}

export type Readiness = 'at-risk' | 'soap-only' | 'needs-review' | 'ready' | 'clean';

export interface ScanResult {
  root: string;
  /** directory that finding paths are relative to */
  base: string;
  filesScanned: number;
  findings: Finding[];
  errors: { file: string; error: string }[];
  readiness: Readiness;
}

export function readiness(findings: Finding[]): Readiness {
  const strong = findings.filter((f) => f.confidence !== 'low');
  if (strong.some((f) => f.flow === 'oauth-password' || f.flow === 'username-password')) return 'at-risk';
  if (strong.some((f) => f.flow === 'soap-login')) return 'soap-only';
  if (findings.some((f) => RETIRING.has(f.flow) || f.flow === 'config-hint')) return 'needs-review';
  if (strong.some((f) => READY.has(f.flow))) return 'ready';
  return 'clean';
}

export interface ScanOptions {
  python?: string;
  /** include low-confidence hints (default true) */
  includeLow?: boolean;
}

export async function scanPath(root: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const findings: Finding[] = [];
  const errors: { file: string; error: string }[] = [];
  const pyFiles: string[] = [];
  let filesScanned = 0;
  const st = await lstat(root);
  const files = st.isFile() ? [root] : [];
  if (!st.isFile()) for await (const f of walk(root)) files.push(f);
  const base = st.isFile() ? join(root, '..') : root;
  const rel = (p: string) => relative(base, p).split(sep).join('/');

  for (const file of files) {
    const kind = classifyFile(file);
    if (!kind) continue;
    const info = await lstat(file);
    if (info.size > MAX_BYTES) {
      errors.push({ file: rel(file), error: `skipped: larger than ${MAX_BYTES / 1024 / 1024} MiB` });
      continue;
    }
    filesScanned++;
    if (kind.lang === 'py') {
      pyFiles.push(file);
      continue;
    }
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch (e) {
      errors.push({ file: rel(file), error: (e as Error).message });
      continue;
    }
    if (isMinified(text)) {
      errors.push({ file: rel(file), error: 'skipped: minified or generated (a line over 5000 chars)' });
      continue;
    }
    try {
      const found = kind.lang === 'js' ? scanJs(rel(file), text) : scanText(rel(file), text, kind.kind);
      findings.push(...found);
    } catch (e) {
      errors.push({ file: rel(file), error: (e as Error).message });
    }
  }

  if (pyFiles.length) {
    try {
      const py = await scanPython(pyFiles, opts.python);
      for (const f of py.findings) findings.push({ ...f, file: rel(f.file) });
      for (const e of py.errors) errors.push({ file: rel(e.file), error: e.error });
    } catch (e) {
      // no python: fall back to the text rules so .py files are not silently skipped
      errors.push({ file: '(python)', error: `${(e as Error).message}; used text rules for .py files` });
      for (const file of pyFiles) {
        const text = await readFile(file, 'utf8').catch(() => '');
        findings.push(...scanText(rel(file), text, 'hash'));
      }
    }
  }

  // grant_type literals found by the JS/Python parsers: judge Salesforce context near the line, not file-wide
  const sources = new Map<string, string[]>();
  for (const f of findings) {
    if (!GRANT_LITERAL_RULE.test(f.rule)) continue;
    if (!sources.has(f.file)) sources.set(f.file, (await readFile(join(base, f.file), 'utf8').catch(() => '')).split('\n'));
    f.confidence = lower(f.confidence, nearbyConfidence(sources.get(f.file)!, f.line));
  }

  const kept = opts.includeLow === false ? findings.filter((f) => f.confidence !== 'low') : findings;
  kept.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  return { root, base, filesScanned, findings: kept, errors, readiness: readiness(kept) };
}
