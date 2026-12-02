import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildCleanEnv,
  resolveSystemBinary,
  validateSocketPath,
  verifyPrivateDir,
} from '../src/shared/runtime.mjs';
import { configMissingRouteError, ensureProxy, probeHealth } from '../src/cli/ensure-proxy.mjs';
import { setupFixture as sharedSetupFixture } from './helpers/common.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SERVER_ENTRY = path.join(ROOT, 'src/proxy/server.mjs');

const setupFixture = () => sharedSetupFixture('sap-lc-');

test('server.mjs aborts immediately if unexpected env vars are present', () => {
  const fx = setupFixture();
  try {
    const clean = buildCleanEnv();
    const res = spawnSync(
      process.execPath,
      ['--disable-sigusr1', SERVER_ENTRY, '--socket', fx.socketPath, '--config', fx.configPath],
      { env: { ...clean, OPENSSL_CONF: '/tmp/evil.cnf' }, encoding: 'utf8' },
    );
    assert.equal(res.status, 78);
    assert.match(res.stderr, /unsafe_environment/);
    assert.match(res.stderr, /OPENSSL_CONF/);
  } finally {
    fx.cleanup();
  }
});

test('socket path > 103 bytes, non-0700 dir, and symlinked dir are rejected', () => {
  const fx = setupFixture();
  try {
    const longSock = path.join(fx.runDir, 'a'.repeat(110) + '.sock');
    assert.throws(() => validateSocketPath(longSock), /exceeds 103 bytes/);

    const badDir = path.join(fx.base, 'bad');
    fs.mkdirSync(badDir, { mode: 0o755 });
    fs.chmodSync(badDir, 0o755);
    assert.throws(() => verifyPrivateDir(badDir), /mode 0700/);

    const symDir = path.join(fx.base, 'sym');
    fs.symlinkSync(fx.runDir, symDir);
    assert.throws(() => verifyPrivateDir(symDir), /symlink|not a directory/);
  } finally {
    fx.cleanup();
  }
});

test('resolveSystemBinary finds system node and concurrent ensureProxy recovers stale lock, survives SIGUSR1, and cleans up on SIGTERM', async () => {
  assert.ok(resolveSystemBinary('node').endsWith('/node'));

  const fx = setupFixture();
  let pid = null;
  try {
    // Seed a stale lock with a dead PID to verify atomic stale-lock recovery
    const lockDir = path.join(fx.runDir, 'proxy.lock');
    fs.mkdirSync(lockDir, { mode: 0o700 });
    fs.writeFileSync(path.join(lockDir, 'owner.json'), JSON.stringify({ pid: 999999, token: 'dead', startedAtMs: Date.now() - 30_000 }), { mode: 0o600 });

    const results = await Promise.all([
      ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath }),
      ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath }),
      ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath }),
    ]);

    const pids = new Set(results.map((r) => r.pid));
    assert.equal(pids.size, 1, 'All concurrent launchers must converge on a single daemon PID');
    pid = results[0].pid;

    const sockStat = fs.lstatSync(fx.socketPath);
    assert.equal(sockStat.isSocket(), true);
    assert.equal(sockStat.mode & 0o777, 0o600);

    // Persistent daemon.err.log exists with 0600 permissions after healthy startup
    const errLogPath = path.join(fx.runDir, 'daemon.err.log');
    const errStat = fs.lstatSync(errLogPath);
    assert.equal(errStat.isFile(), true);
    assert.equal(errStat.mode & 0o777, 0o600);

    // SIGUSR1 immunity (--disable-sigusr1)
    process.kill(pid, 'SIGUSR1');
    await new Promise((r) => setTimeout(r, 150));
    const afterUsr1 = await probeHealth(fx.socketPath);
    assert.equal(afterUsr1?.ok, true);
    assert.equal(afterUsr1?.pid, pid);

    // Graceful shutdown unlinks socket
    process.kill(pid, 'SIGTERM');
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && fs.existsSync(fx.socketPath)) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(fs.existsSync(fx.socketPath), false);
    pid = null;
  } finally {
    if (pid) {
      try { process.kill(pid, 'SIGKILL'); } catch {}
    }
    fx.cleanup();
  }
});

test('ensureProxy fails fast with real stderr when config is invalid and truncates oversized daemon.err.log', async () => {
  const fx = setupFixture();
  try {
    // Seed an oversized (> 1 MiB) daemon.err.log to verify post-truncation offset reading
    const errLogPath = path.join(fx.runDir, 'daemon.err.log');
    fs.writeFileSync(errLogPath, 'X'.repeat(1024 * 1024 + 128), { mode: 0o600 });
    fs.chmodSync(errLogPath, 0o600);

    fs.chmodSync(fx.configPath, 0o644); // Invalid permissions
    const start = Date.now();
    await assert.rejects(
      () => ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath }),
      /mode 0600/,
    );
    assert.ok(Date.now() - start < 2000, 'Expected fast failure, not 5s timeout');
    assert.ok(fs.lstatSync(errLogPath).size < 1024 * 1024, 'Oversized daemon.err.log must be truncated');
  } finally {
    fx.cleanup();
  }
});

test('completed /__health request is not counted as in-flight by a same-turn health probe', async () => {
  const http = await import('node:http');
  const net = await import('node:net');
  const { createProxyServer } = await import('../src/proxy/daemon.mjs');
  const { loadRouterConfig } = await import('../src/proxy/router.mjs');
  const fx = setupFixture();
  try {
    const proxy = createProxyServer({ state: loadRouterConfig(fx.configPath), idleTimeoutMs: 0 });
    const healthRequest = () => {
      const req = new http.IncomingMessage(new net.Socket());
      Object.assign(req, { method: 'GET', url: '/__health', headers: {} });
      const res = new http.ServerResponse(req);
      const body = new Promise((resolve) => {
        const chunks = [];
        const origEnd = res.end.bind(res);
        res.end = (chunk, ...rest) => {
          if (chunk) chunks.push(Buffer.from(chunk));
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          return origEnd(chunk, ...rest);
        };
      });
      proxy.server.emit('request', req, res);
      return body;
    };
    const first = healthRequest();
    const second = healthRequest();
    const results = await Promise.all([first, second]);
    assert.deepEqual(results.map((r) => r.busy), [false, false]);
  } finally {
    fs.rmSync(fx.base, { recursive: true, force: true });
  }
});

test('missing hosts.json: ensureProxy refuses to spawn with config_missing; CLI maps it onto the router contract', async () => {
  const fx = setupFixture();
  try {
    fs.unlinkSync(fx.configPath);
    await assert.rejects(
      ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath, serverEntry: SERVER_ENTRY }),
      (err) => err.code === 'config_missing' && /--binding <id>/.test(err.remediation),
    );
    assert.equal(fs.existsSync(fx.socketPath), false);
    assert.equal(fs.existsSync(path.join(fx.runDir, 'proxy.lock')), false);

    assert.deepEqual(
      [configMissingRouteError('https://a.example', null), configMissingRouteError('https://a.example', 'svc')].map((e) => [e.error, e.status, e.config]),
      [['host_not_configured', 404, 'missing'], ['unknown_binding', 404, 'missing']],
    );

    const { runLogin } = await import('../src/cli/login.mjs');
    const res = await runLogin('svc', {
      socketPath: fx.socketPath,
      ensureDaemon: async () => { throw Object.assign(new Error('x'), { code: 'config_missing', remediation: 'r' }); },
      isInteractive: true,
      env: {},
      registerSignalHandlers: false,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error, 'unknown_binding');
  } finally {
    fx.cleanup();
  }
});

test('unreadable (non-ENOENT) hosts.json still fails loudly at daemon startup', async () => {
  const fx = setupFixture();
  try {
    fs.writeFileSync(fx.configPath, '{not json', { mode: 0o600 });
    await assert.rejects(
      ensureProxy({ socketPath: fx.socketPath, configPath: fx.configPath, auditLogPath: fx.auditLogPath, serverEntry: SERVER_ENTRY }),
      (err) => err.code !== 'config_missing' && /Proxy exited immediately/.test(err.message),
    );
  } finally {
    fx.cleanup();
  }
});
