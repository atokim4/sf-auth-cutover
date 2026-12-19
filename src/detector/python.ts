import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Finding } from './types.js';

const HELPER = fileURLToPath(new URL('../../python/detect_py.py', import.meta.url));

export interface PyResult {
  findings: Finding[];
  errors: { file: string; error: string }[];
}

/** Run the ast helper with `python3 -I` (isolated: no cwd or PYTHON* env on sys.path). */
export function scanPython(files: string[], python = process.env.SF_AUTH_CUTOVER_PYTHON ?? 'python3'): Promise<PyResult> {
  if (files.length === 0) return Promise.resolve({ findings: [], errors: [] });
  if (!existsSync(HELPER)) return Promise.reject(new Error(`python helper missing: ${HELPER}`));
  return new Promise((resolve, reject) => {
    const child = spawn(python, ['-I', HELPER], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.setEncoding('utf8').on('data', (d: string) => (out += d));
    child.stderr.setEncoding('utf8').on('data', (d: string) => (err += d));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`python helper exited ${code}: ${err.slice(0, 500)}`));
      try {
        resolve(JSON.parse(out) as PyResult);
      } catch (e) {
        reject(new Error(`python helper returned bad JSON: ${(e as Error).message}`));
      }
    });
    child.stdin.end(JSON.stringify(files));
  });
}
