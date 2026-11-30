import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PROVIDERS } from '../../src/proxy/providers/index.mjs';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SAP_BIN = process.env.SAP_BIN ? path.resolve(ROOT, process.env.SAP_BIN) : path.join(ROOT, 'bin/sap');

export function hasJq() {
  return spawnSync('jq', ['--version'], { encoding: 'utf8' }).status === 0;
}

export function runAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], ...opts });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) =>
      resolve({ status, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }),
    );
  });
}

// Result always carries elapsedMs; callers that ignore it are unaffected.
export function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const child = spawn(process.execPath, [SAP_BIN, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) =>
      resolve({
        status,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        elapsedMs: Date.now() - started,
      }),
    );
  });
}

function makePrivateDirs(prefix) {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  const runDir = path.join(base, 'run');
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(cfgDir, 0o700);
  return { base, runDir, cfgDir };
}

export function setupFixture(prefix) {
  const { base, runDir, cfgDir } = makePrivateDirs(prefix);
  const configPath = path.join(cfgDir, 'hosts.json');
  fs.writeFileSync(
    configPath,
    JSON.stringify({
      providers: { '1password': { account: 'my.1password.com' } },
      bindings: {
        gh: {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
        },
      },
      secrets: { gh: { ref: { vault: 'Private', itemId: 'GitHub-PAT' } } },
    }),
    { mode: 0o600 },
  );
  fs.chmodSync(configPath, 0o600);

  return {
    base,
    runDir,
    socketPath: path.join(runDir, 'proxy.sock'),
    configPath,
    auditLogPath: path.join(runDir, 'audit.jsonl'),
    cleanup() {
      fs.rmSync(base, { recursive: true, force: true });
    },
  };
}

export function makeTempFixture(configObj, prefix, { loginToken = false } = {}) {
  const { base: root, runDir, cfgDir } = makePrivateDirs(prefix);
  const configPath = path.join(cfgDir, 'hosts.json');
  fs.writeFileSync(configPath, JSON.stringify(configObj, null, 2), { mode: 0o600 });
  fs.chmodSync(configPath, 0o600);
  const fx = {
    root,
    runDir,
    cfgDir,
    configPath,
    socketPath: path.join(runDir, 'proxy.sock'),
    auditLogPath: path.join(runDir, 'audit.jsonl'),
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
  if (loginToken) {
    fx.loginTokenPath = path.join(runDir, 'login.token');
  }
  return fx;
}

export function mockProvidersWithOp(doctorFn) {
  return Object.assign(Object.create(null), PROVIDERS, {
    '1password': Object.freeze({
      ...PROVIDERS['1password'],
      doctorCheck: doctorFn,
    }),
  });
}
