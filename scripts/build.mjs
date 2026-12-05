import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../src/shared/version.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

if (pkg.version !== SAP_VERSION) {
  throw new Error(`Version mismatch: package.json (${pkg.version}) !== SAP_VERSION (${SAP_VERSION})`);
}

let gitSha = 'unknown';
try {
  const sha = execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
  const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: ROOT, encoding: 'utf8' }).trim();
  if (sha) gitSha = dirty ? `${sha}-dirty` : sha;
} catch {}

const result = await esbuild.build({
  entryPoints: [path.join(ROOT, 'bin/sap')],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22.14',
  minify: false,
  write: false,
  define: {
    __SAP_BUNDLED__: 'true',
  },
});

if (result.outputFiles.length !== 1) {
  throw new Error(`Expected 1 output file from esbuild, got ${result.outputFiles.length}`);
}

let code = result.outputFiles[0].text;
const shebang = '#!/usr/bin/env node\n';
if (!code.startsWith(shebang)) {
  throw new Error('Bundled output must start with #!/usr/bin/env node\\n at byte 0');
}

const banner = [
  '// skill-auth-proxy (sap) — Single-file self-contained Node.js ESM bundle',
  `// Version: ${SAP_VERSION} (protocol v${SAP_PROTOCOL_VERSION}, source: ${gitSha})`,
  '// Zero runtime dependencies; Node >= 22.14 built-ins only; intentionally unminified for security auditability.',
  '',
].join('\n');

code = shebang + banner + code.slice(shebang.length);

if (/\bimport\s*\(\s*['"]\./.test(code)) {
  throw new Error('Bundled output contains a residual relative dynamic import()');
}
if (/\bcreateRequire\b/.test(code)) {
  throw new Error('Bundled output contains an unexpected CJS createRequire shim');
}

const distDir = path.join(ROOT, 'dist');
fs.mkdirSync(distDir, { recursive: true, mode: 0o755 });
fs.chmodSync(distDir, 0o755);

const outPath = path.join(distDir, 'sap.mjs');
fs.writeFileSync(outPath, code, { encoding: 'utf8', mode: 0o755 });
fs.chmodSync(outPath, 0o755);

const sha256 = crypto.createHash('sha256').update(code, 'utf8').digest('hex');
fs.writeFileSync(path.join(distDir, 'sap.mjs.sha256'), `${sha256}  sap.mjs\n`, 'utf8');

process.stdout.write(`Built ${path.relative(ROOT, outPath)} (${Buffer.byteLength(code, 'utf8')} bytes, sha256:${sha256})\n`);
