import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildCleanEnv,
  udsRequest,
  verifyTrustedScriptPath,
} from '../src/shared/runtime.mjs';
import {
  checkDaemonCompatibility,
  compareSemver,
  isNodeVersionSupported,
  normalizeDaemonVersion,
  parseSemver,
  SAP_PROTOCOL_VERSION,
  SAP_VERSION,
  SAP_REPO_URL,
  SAP_UPDATE_HINT,
} from '../src/shared/version.mjs';
import { ensureProxy, probeHealth } from '../src/cli/ensure-proxy.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';

import { ROOT, SAP_BIN, runAsync, setupFixture as sharedSetupFixture } from './helpers/common.mjs';

const setupFixture = () => sharedSetupFixture('sap-dist-');

test('SAP_VERSION matches package.json, semver comparison is integer-based, and --version/version work', async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(SAP_VERSION, pkg.version);

  assert.equal(compareSemver('0.10.0', '0.2.0'), 1);
  assert.equal(compareSemver('0.2.0', '0.10.0'), -1);
  assert.equal(compareSemver('0.1.4', '0.1.4'), 0);
  // SemVer 2.0 prerelease ordering
  assert.equal(compareSemver('0.2.0-dev', '0.2.0'), -1);
  assert.equal(compareSemver('0.2.0', '0.2.0-dev'), 1);
  assert.equal(compareSemver('0.2.0-rc.2', '0.2.0-rc.10'), -1);
  assert.equal(compareSemver('0.2.0-1', '0.2.0-alpha'), -1);
  assert.equal(compareSemver('0.2.0-alpha', '0.2.0-alpha.1'), -1);
  assert.equal(parseSemver('0.2.0-'), null);
  assert.equal(parseSemver('0.2.0-a..b'), null);

  // Node version support floor (>=22.14.0 <23.0.0 || >=23.7.0)
  assert.equal(isNodeVersionSupported('22.13.9'), false);
  assert.equal(isNodeVersionSupported('22.14.0'), true);
  assert.equal(isNodeVersionSupported('23.6.9'), false);
  assert.equal(isNodeVersionSupported('23.7.0'), true);
  assert.equal(isNodeVersionSupported('24.0.0'), true);

  assert.deepEqual(normalizeDaemonVersion({ ok: true }), { version: '0.1.2', protocolVersion: 1, invalidVersion: false });
  assert.equal(checkDaemonCompatibility({ ok: true }, { cliVersion: '0.1.4' }).action, 'upgrade');
  assert.equal(checkDaemonCompatibility({ version: '0.2.0', protocolVersion: 1 }, { cliVersion: '0.1.4' }).action, 'reuse');
  assert.equal(checkDaemonCompatibility({ version: '0.2.0-rc.1', protocolVersion: 1 }, { cliVersion: '0.1.4' }).action, 'reuse');
  // Prerelease CLI must never auto-upgrade a stable release daemon
  assert.equal(checkDaemonCompatibility({ version: '0.1.4', protocolVersion: 1 }, { cliVersion: '0.2.0-dev' }).action, 'reuse');
  assert.equal(checkDaemonCompatibility({ version: 'not-a-semver', protocolVersion: 1 }, { cliVersion: '0.1.4' }).action, 'protocol_mismatch');
  assert.equal(checkDaemonCompatibility({ version: '0.1.4', protocolVersion: 2 }, { cliVersion: '0.1.4', cliProtocolVersion: 1 }).action, 'protocol_mismatch');
  assert.equal(checkDaemonCompatibility({ version: '0.1.4', protocolVersion: 1 }, { cliVersion: '0.2.0', cliProtocolVersion: 2 }).action, 'protocol_mismatch');

  for (const args of [['--version'], ['-V'], ['version']]) {
    const r = await runAsync(process.execPath, [SAP_BIN, ...args]);
    assert.equal(r.status, 0);
    assert.deepEqual(JSON.parse(r.stdout), { version: SAP_VERSION, protocolVersion: SAP_PROTOCOL_VERSION, repository: SAP_REPO_URL, update: SAP_UPDATE_HINT });
    assert.equal(r.stderr, '');
  }

  const extra = await runAsync(process.execPath, [SAP_BIN, '--version', 'extra']);
  assert.equal(extra.status, 2);
  assert.equal(extra.stdout, '');
});

test('SAP_BIN __serve enforces clean env (exit 78), strict arg parsing, and cannot be triggered after CLI flags', async () => {
  const fx = setupFixture();
  try {
    // Dirty env aborts with 78
    const dirty = spawnSync(
      process.execPath,
      [SAP_BIN, '__serve', '--socket', fx.socketPath, '--config', fx.configPath],
      { env: { ...buildCleanEnv(), EVIL_VAR: '1' }, encoding: 'utf8' },
    );
    assert.equal(dirty.status, 78);
    assert.equal(dirty.stdout, '');
    assert.match(dirty.stderr, /unsafe_environment/);

    // Empty flag value and duplicate flag rejected
    const emptyFlag = spawnSync(
      process.execPath,
      [SAP_BIN, '__serve', '--socket', '', '--config', fx.configPath],
      { env: buildCleanEnv(), encoding: 'utf8' },
    );
    assert.equal(emptyFlag.status, 1);
    assert.match(emptyFlag.stderr, /startup_failed/);

    const dupFlag = spawnSync(
      process.execPath,
      [SAP_BIN, '__serve', '--socket', fx.socketPath, '--socket', fx.socketPath, '--config', fx.configPath],
      { env: buildCleanEnv(), encoding: 'utf8' },
    );
    assert.equal(dupFlag.status, 1);
    assert.match(dupFlag.stderr, /Duplicate argument/);

    // Leading --socket before __serve must NOT dispatch daemon mode (rejected as unknown command)
    const leadingSock = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, '__serve']);
    assert.equal(leadingSock.status, 2);
    assert.equal(leadingSock.stdout, '');
    assert.equal(JSON.parse(leadingSock.stderr).error, 'unknown_command');

    // -d __serve is just a normal CLI argument, not daemon dispatch
    const dataVal = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'post', '-d', '__serve']);
    assert.equal(dataVal.status, 2);
    assert.equal(dataVal.stdout, '');
    assert.equal(JSON.parse(dataVal.stderr).error, 'invalid_url');
  } finally {
    fx.cleanup();
  }
});

test('SAP_BIN self-spawn via symlinked entrypoint, SIGUSR1 immunity, and untrusted directory rejection', async () => {
  const fx = setupFixture();
  try {
    const linkDir = path.join(fx.base, 'bin');
    fs.mkdirSync(linkDir, { mode: 0o700 });
    const symlinkBin = path.join(linkDir, 'sap-link');
    fs.symlinkSync(SAP_BIN, symlinkBin);

    const health = await ensureProxy({
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      auditLogPath: fx.auditLogPath,
      serverEntry: symlinkBin,
      useServeSubcommand: true,
    });
    assert.equal(health.ok, true);
    assert.equal(health.version, SAP_VERSION);
    assert.equal(health.protocolVersion, SAP_PROTOCOL_VERSION);
    assert.equal(health.busy, false);

    const sockStat = fs.lstatSync(fx.socketPath);
    assert.equal(sockStat.mode & 0o777, 0o600);

    // SIGUSR1 immunity
    process.kill(health.pid, 'SIGUSR1');
    const afterSig = await probeHealth(fx.socketPath);
    assert.equal(afterSig?.pid, health.pid);

    const stop = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']);
    assert.equal(stop.status, 0);
    assert.equal(JSON.parse(stop.stdout).stopped, true);

    // Untrusted world-writable parent directory must be rejected
    const badDir = path.join(fx.base, 'world-writable');
    fs.mkdirSync(badDir, { mode: 0o777 });
    fs.chmodSync(badDir, 0o777);
    const badScript = path.join(badDir, 'sap.mjs');
    fs.writeFileSync(badScript, '#!/usr/bin/env node\n', { mode: 0o755 });
    assert.throws(() => verifyTrustedScriptPath(badScript), /Untrusted server entrypoint directory/);

    // Untrusted file permissions (world-writable 0o666), non-regular file (dir), and strictRoot rejection
    const goodDir = path.join(fx.base, 'good-dir');
    fs.mkdirSync(goodDir, { mode: 0o700 });
    fs.chmodSync(goodDir, 0o700);
    const worldWritableFile = path.join(goodDir, 'writable.mjs');
    fs.writeFileSync(worldWritableFile, '#!/usr/bin/env node\n', { mode: 0o666 });
    fs.chmodSync(worldWritableFile, 0o666);
    assert.throws(() => verifyTrustedScriptPath(worldWritableFile), /Untrusted server entrypoint file/);
    assert.throws(() => verifyTrustedScriptPath(goodDir), /Untrusted server entrypoint file/);

    const userOwnedFile = path.join(goodDir, 'user-owned.mjs');
    fs.writeFileSync(userOwnedFile, '#!/usr/bin/env node\n', { mode: 0o755 });
    fs.chmodSync(userOwnedFile, 0o755);
    assert.equal(verifyTrustedScriptPath(userOwnedFile), userOwnedFile);
    if (process.getuid?.() !== 0) {
      assert.throws(() => verifyTrustedScriptPath(userOwnedFile, { strictRoot: true }), /Untrusted server entrypoint/);
    }
  } finally {
    await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']).catch(() => {});
    fx.cleanup();
  }
});

test('Shared-daemon version skew: protocol_mismatch fails closed, newer daemon reused, older daemon upgraded upward', async () => {
  const fx = setupFixture();
  let mockProxy = null;
  try {
    const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));

    // 1. Protocol mismatch (daemon protocolVersion 99 > CLI 1) -> fail closed
    mockProxy = createProxyServer({ state, version: '2.0.0', protocolVersion: 99 });
    await mockProxy.listen(fx.socketPath);

    const protoErr = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'get', 'https://api.github.com/user']);
    assert.equal(protoErr.status, 1);
    assert.equal(protoErr.stdout, '');
    assert.equal(JSON.parse(protoErr.stderr).error, 'protocol_mismatch');

    const docBad = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath });
    assert.equal(docBad.ok, false);
    const daemonCheckBad = docBad.checks.find((c) => c.name === 'daemon');
    assert.equal(daemonCheckBad.ok, false);
    assert.match(daemonCheckBad.error, /protocol v99/);
    await mockProxy.close();
    mockProxy = null;

    // 2. Newer daemon (0.99.0, same protocolVersion 1) -> reused silently without restart
    mockProxy = createProxyServer({ state, version: '0.99.0', protocolVersion: 1 });
    await mockProxy.listen(fx.socketPath);
    const reused = await ensureProxy({
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      auditLogPath: fx.auditLogPath,
      serverEntry: SAP_BIN,
      useServeSubcommand: true,
    });
    assert.equal(reused.pid, process.pid);
    assert.equal(reused.version, '0.99.0');
    await mockProxy.close();
    mockProxy = null;

    // 3. Older daemon (0.1.2) -> doctor warns, and ensureProxy performs one-way upward upgrade under lock
    const oldChild = spawn(
      process.execPath,
      [
        '-e',
        `import { createProxyServer } from ${JSON.stringify(path.join(ROOT, 'src/proxy/daemon.mjs'))};
         import { loadRouterConfig } from ${JSON.stringify(path.join(ROOT, 'src/proxy/router.mjs'))};
         const state = loadRouterConfig(${JSON.stringify(fx.configPath)});
         const p = createProxyServer({ state, version: '0.1.2', protocolVersion: 1 });
         const stop = () => p.close().finally(() => process.exit(0));
         process.on('SIGTERM', stop);
         await p.listen(${JSON.stringify(fx.socketPath)});`,
      ],
      { stdio: 'ignore' },
    );
    try {
      const deadline = Date.now() + 3000;
      let oldHealth = null;
      while (Date.now() < deadline && !oldHealth?.ok) {
        oldHealth = await probeHealth(fx.socketPath, 300);
        if (!oldHealth?.ok) await new Promise((r) => setTimeout(r, 30));
      }
      assert.equal(oldHealth?.version, '0.1.2');

      const docWarn = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath });
      const daemonWarn = docWarn.checks.find((c) => c.name === 'daemon');
      assert.equal(daemonWarn.ok, true);
      assert.match(daemonWarn.warning, /older than CLI/);

      const upgraded = await ensureProxy({
        socketPath: fx.socketPath,
        configPath: fx.configPath,
        auditLogPath: fx.auditLogPath,
        serverEntry: SAP_BIN,
        useServeSubcommand: true,
      });
      assert.equal(upgraded.ok, true);
      assert.equal(upgraded.version, SAP_VERSION);
      assert.notEqual(upgraded.pid, oldHealth.pid);
    } finally {
      try { oldChild.kill('SIGTERM'); } catch {}
    }
  } finally {
    if (mockProxy) await mockProxy.close().catch(() => {});
    await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']).catch(() => {});
    fx.cleanup();
  }
});

test('router.mjs rejects unknown keys on top-level, binding, auth, and policy objects (preventing v0.2+ silent bypass)', () => {
  const base = () => ({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
    secrets: {
      gh: { ref: { vault: 'Private', itemId: 'GitHub-PAT' } },
    },
  });

  const c1 = base();
  c1.extraTopLevel = true;
  assert.throws(() => validateHostsConfig(c1), /Unknown key "extraTopLevel" in hosts\.json/);

  const c2 = base();
  c2.bindings.gh.confirm = 'dialog';
  assert.throws(() => validateHostsConfig(c2), /Unknown key "confirm" in bindings\.gh/);

  const c3 = base();
  c3.bindings.gh.auth.extraAuth = 'x';
  assert.throws(() => validateHostsConfig(c3), /Unknown key "extraAuth" in bindings\.gh\.auth/);

  const c4 = base();
  c4.bindings.gh.policy.futureFeature = { enabled: true };
  assert.throws(() => validateHostsConfig(c4), /Unknown key "futureFeature" in bindings\.gh\.policy/);

  const c5 = base();
  c5.bindings.gh.policy.allow[0].extraRule = true;
  assert.throws(() => validateHostsConfig(c5), /Unknown key "extraRule" in bindings\.gh\.policy\.allow\[\]/);

  const c6 = base();
  c6.bindings.gh.policy.deny = [{ paths: ['/admin'], extraDeny: true }];
  assert.throws(() => validateHostsConfig(c6), /Unknown key "extraDeny" in bindings\.gh\.policy\.deny\[\]/);

  const c7 = base();
  c7.bindings.gh.auth = { type: 'header', headerName: 'X-Api-Key', field: 'token', prefix: null };
  assert.throws(() => validateHostsConfig(c7), /header config invalid/);
});

test('GET /__health reports busy during in-flight upstream and vault fetches, and waitForIdleAndStop waits for busy to clear', async () => {
  const fx = setupFixture();
  let proxy = null;
  let releaseFetch = null;
  let releaseVault = null;
  try {
    const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));

    // 1. In-flight upstream request sets busy: true
    const fetchStarted = new Promise((resolve) => {
      proxy = createProxyServer({
        state,
        vault: createVaultResolver({
          executors: {
            '1password': async () => ({
              fields: [
                { label: 'sap_allowed_origin', value: 'https://api.github.com' },
                { label: 'token', value: 'ghp_busyTestToken12345' },
              ],
            }),
          },
        }),
        fetchImpl: () => {
          resolve();
          return new Promise((r) => {
            releaseFetch = () => r(new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } }));
          });
        },
      });
    });
    await proxy.listen(fx.socketPath);

    const idleHealth = await probeHealth(fx.socketPath);
    assert.equal(idleHealth.busy, false);

    const reqPromise = udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/user',
      headers: { 'x-sap-origin': 'https://api.github.com' },
    });
    await fetchStarted;
    const busyUpstreamHealth = await probeHealth(fx.socketPath);
    assert.equal(busyUpstreamHealth.busy, true);
    releaseFetch();
    releaseFetch = null;
    const res = await reqPromise;
    assert.equal(res.status, 200);
    assert.equal((await probeHealth(fx.socketPath)).busy, false);
    await proxy.close();
    proxy = null;

    // 2. Pending vault fetch sets busy: true
    const vaultStarted = new Promise((resolve) => {
      proxy = createProxyServer({
        state,
        vault: createVaultResolver({
          executors: {
            '1password': () => {
              resolve();
              return new Promise((r) => {
                releaseVault = () => r({
                  fields: [
                    { label: 'sap_allowed_origin', value: 'https://api.github.com' },
                    { label: 'token', value: 'ghp_busyVaultToken12345' },
                  ],
                });
              });
            },
          },
        }),
        fetchImpl: async () => new Response('{"ok":true}', { status: 200 }),
      });
    });
    await proxy.listen(fx.socketPath);

    const req2 = udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/user',
      headers: { 'x-sap-origin': 'https://api.github.com' },
    });
    await vaultStarted;
    assert.equal((await probeHealth(fx.socketPath)).busy, true);
    releaseVault();
    releaseVault = null;
    await req2;
    assert.equal((await probeHealth(fx.socketPath)).busy, false);
    await proxy.close();
    proxy = null;

    // 3. Upward upgrade waits while legacy daemon reports busy: true before sending SIGTERM
    const busyChild = spawn(
      process.execPath,
      [
        '-e',
        `import http from 'node:http';
         import fs from 'node:fs';
         let busy = true;
         let sigtermWhileBusy = false;
         setTimeout(() => { busy = false; }, 250);
         const s = http.createServer((req, res) => {
           const body = JSON.stringify({ ok: true, pid: process.pid, busy });
           res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
           res.end(body);
         });
         process.on('SIGTERM', () => {
           if (busy) sigtermWhileBusy = true;
           fs.writeFileSync(${JSON.stringify(path.join(fx.base, 'sigterm.json'))}, JSON.stringify({ sigtermWhileBusy }));
           s.close(() => { try { fs.unlinkSync(${JSON.stringify(fx.socketPath)}); } catch {} process.exit(0); });
           s.closeAllConnections?.();
         });
         s.listen(${JSON.stringify(fx.socketPath)});`,
      ],
      { stdio: 'ignore' },
    );
    try {
      const deadline = Date.now() + 3000;
      let h = null;
      while (Date.now() < deadline && !h?.ok) {
        h = await probeHealth(fx.socketPath, 300);
        if (!h?.ok) await new Promise((r) => setTimeout(r, 20));
      }
      assert.equal(h.busy, true);
      assert.equal(h.version, undefined); // true legacy v0.1.2 health payload

      const upgraded = await ensureProxy({
        socketPath: fx.socketPath,
        configPath: fx.configPath,
        auditLogPath: fx.auditLogPath,
        serverEntry: SAP_BIN,
        useServeSubcommand: true,
      });
      assert.equal(upgraded.ok, true);
      assert.equal(upgraded.version, SAP_VERSION);
      assert.notEqual(upgraded.pid, h.pid);

      const sigInfo = JSON.parse(fs.readFileSync(path.join(fx.base, 'sigterm.json'), 'utf8'));
      assert.equal(sigInfo.sigtermWhileBusy, false, 'ensureProxy must wait for busy: false before SIGTERM');
    } finally {
      try { busyChild.kill('SIGTERM'); } catch {}
    }
  } finally {
    releaseFetch?.();
    releaseVault?.();
    if (proxy) {
      proxy.server.closeAllConnections?.();
      await proxy.close().catch(() => {});
    }
    await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']).catch(() => {});
    fx.cleanup();
  }
});

test('SAP_BIN subprocess sendWithAutoStart upgrades legacy v0.1.2 daemon and sap restart returns version', async () => {
  const fx = setupFixture();
  // Point HOME to fx.base? No, defaultPaths() uses os.userInfo().homedir, so we test via
  // SAP_BIN restart / status on our isolated socket + legacy v0.1.2 health payload on fx.socketPath.
  // First verify sap restart output format when starting from stopped state:
  const cfgPath = path.join(os.userInfo().homedir, '.config', 'skill-auth-proxy', 'hosts.json');
  const hasUserHosts = fs.existsSync(cfgPath);
  try {
    // Spawn a real legacy v0.1.2 daemon (omits version & protocolVersion) on fx.socketPath
    const legacyChild = spawn(
      process.execPath,
      [
        '-e',
        `import http from 'node:http';
         import fs from 'node:fs';
         const s = http.createServer((req, res) => {
           if (req.url === '/__health') {
             const body = JSON.stringify({ ok: true, pid: process.pid, uptimeMs: 1, bindings: [] });
             res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
             return res.end(body);
           }
           res.writeHead(404); res.end();
         });
         process.on('SIGTERM', () => {
           s.close(() => { try { fs.unlinkSync(${JSON.stringify(fx.socketPath)}); } catch {} process.exit(0); });
           s.closeAllConnections?.();
         });
         s.listen(${JSON.stringify(fx.socketPath)});`,
      ],
      { stdio: 'ignore' },
    );
    try {
      const deadline = Date.now() + 3000;
      let h = null;
      while (Date.now() < deadline && !h?.ok) {
        h = await probeHealth(fx.socketPath, 300);
        if (!h?.ok) await new Promise((r) => setTimeout(r, 20));
      }
      assert.equal(h?.ok, true);
      assert.equal(h.version, undefined);

      // Invoking SAP_BIN get against an unconfigured .invalid host triggers sendWithAutoStart() -> detects legacy 0.1.2 -> triggers upgrade
      // without ever touching real user bindings or triggering 1Password prompts.
      const r = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'get', 'https://nonexistent-sap-test.invalid/ping']);
      const after = await probeHealth(fx.socketPath, 300);
      if (hasUserHosts && after?.ok) {
        assert.equal(after.version, SAP_VERSION);
        assert.notEqual(after.pid, h.pid);
        const restartRes = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'restart']);
        assert.equal(restartRes.status, 0);
        const parsed = JSON.parse(restartRes.stdout);
        assert.equal(parsed.ok, true);
        assert.equal(parsed.restarted, true);
        assert.equal(parsed.version, SAP_VERSION);
      } else {
        // Legacy daemon must have been stopped by the upward upgrade attempt (not silently reused!)
    assert.equal(after, null);
    assert.equal(r.stdout, '');
    assert.notEqual(r.status, 0);
  }
    } finally {
      try { legacyChild.kill('SIGTERM'); } catch {}
    }
  } finally {
    await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']).catch(() => {});
    fx.cleanup();
  }
});

test('ensureProxy stops an older running daemon even when hosts.json is absent (config_missing)', async () => {
  const fx = setupFixture();
  const missingConfig = path.join(fx.base, 'does-not-exist-hosts.json');
  const legacyChild = spawn(
    process.execPath,
    [
      '-e',
      `import http from 'node:http';
       import fs from 'node:fs';
       const s = http.createServer((req, res) => {
         if (req.url === '/__health') {
           const body = JSON.stringify({ ok: true, pid: process.pid, uptimeMs: 1, bindings: [] });
           res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
           return res.end(body);
         }
         res.writeHead(404); res.end();
       });
       process.on('SIGTERM', () => {
         s.close(() => { try { fs.unlinkSync(${JSON.stringify(fx.socketPath)}); } catch {} process.exit(0); });
         s.closeAllConnections?.();
       });
       s.listen(${JSON.stringify(fx.socketPath)});`,
    ],
    { stdio: 'ignore' },
  );
  try {
    const deadline = Date.now() + 3000;
    let h = null;
    while (Date.now() < deadline && !h?.ok) {
      h = await probeHealth(fx.socketPath, 300);
      if (!h?.ok) await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(h?.ok, true);

    await assert.rejects(
      ensureProxy({ socketPath: fx.socketPath, configPath: missingConfig, auditLogPath: fx.auditLogPath }),
      { code: 'config_missing' },
    );
    assert.equal(await probeHealth(fx.socketPath, 300), null, 'legacy daemon must be stopped before throwing config_missing');
  } finally {
    try { legacyChild.kill('SIGTERM'); } catch {}
    fx.cleanup();
  }
});

test('dist/sap.mjs bundle integrity (byte-0 shebang, sha256 match, no dynamic imports or CJS shims)', (t) => {
  const bundlePath = path.join(ROOT, 'dist/sap.mjs');
  const shaPath = path.join(ROOT, 'dist/sap.mjs.sha256');
  if (!fs.existsSync(bundlePath)) {
    if (process.env.SAP_BIN) assert.fail(`Expected built bundle at ${bundlePath} when SAP_BIN is set`);
    t.skip('dist/sap.mjs not built; run npm run test:bundle');
    return;
  }

  const content = fs.readFileSync(bundlePath, 'utf8');
  assert.ok(content.startsWith('#!/usr/bin/env node\n'), 'Bundle must start with #!/usr/bin/env node\\n at byte 0');
  assert.ok(content.includes(`Version: ${SAP_VERSION}`), 'Bundle header must record SAP_VERSION');
  assert.equal(/\bimport\s*\(\s*['"]\./.test(content), false, 'Bundle must not contain residual relative import()');
  assert.equal(/\bcreateRequire\b/.test(content), false, 'Bundle must not contain CJS createRequire shim');

  const actualSha = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  const recorded = fs.readFileSync(shaPath, 'utf8').trim();
  assert.equal(recorded, `${actualSha}  sap.mjs`);
});
