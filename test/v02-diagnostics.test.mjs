import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { loadRouterConfig } from '../src/proxy/router.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { udsRequest } from '../src/shared/runtime.mjs';

const SAP_BIN = process.env.SAP_BIN ? path.resolve(process.env.SAP_BIN) : path.resolve('bin/sap');
const SECRET_TOKEN = 'ghp_v02DiagnosticsSecretToken987654321';

function makeFixture(configObj) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v02-d-'));
  const runtimeDir = path.join(root, 'run');
  const cfgDir = path.join(root, 'cfg');
  fs.mkdirSync(runtimeDir, { mode: 0o700 });
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(runtimeDir, 0o700);
  fs.chmodSync(cfgDir, 0o700);
  const configPath = path.join(cfgDir, 'hosts.json');
  fs.writeFileSync(configPath, JSON.stringify(configObj, null, 2), { mode: 0o600 });
  fs.chmodSync(configPath, 0o600);
  return { root, runtimeDir, cfgDir, configPath, socketPath: path.join(runtimeDir, 'proxy.sock') };
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [SAP_BIN, ...args], { env: { ...process.env, ...env }, encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({ status: err ? (err.code ?? 1) : 0, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

const MOCK_PROVIDERS = Object.assign(Object.create(null), PROVIDERS, {
  '1password': Object.freeze({
    ...PROVIDERS['1password'],
    doctorCheck: () => ({ binary: '/opt/homebrew/bin/op' }),
  }),
});

test('v0.2 POST /__verify & POST /__unlock: originSource, urls warning, zero secret leakage, & suppressed notify', async () => {
  const fix = makeFixture({
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      explicit: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
      fallback: {
        origin: 'https://api.example.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/v1'] }] },
      },
      mismatch: {
        origin: 'https://api.evil.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/v1'] }] },
      },
    },
    secrets: {
      explicit: { ref: { vault: 'V', itemId: 'I1' } },
      fallback: { ref: { vault: 'V', itemId: 'I2' } },
      mismatch: { ref: { vault: 'V', itemId: 'I3' } },
    },
  });

  const state = loadRouterConfig(fix.configPath);
  const prePromptEvents = [];
  const vault = createVaultResolver({
    executors: {
      '1password': async (args) => {
        const itemId = args[2];
        if (itemId === 'I1') {
          return { fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com' }, { label: 'token', value: SECRET_TOKEN }] };
        }
        if (itemId === 'I2') {
          return { urls: [{ href: 'https://api.example.com/app' }], fields: [{ label: 'token', value: SECRET_TOKEN }] };
        }
        return { fields: [{ label: 'sap_allowed_origin', value: 'https://other.example.com' }, { label: 'token', value: SECRET_TOKEN }] };
      },
    },
    onBeforeInteractiveFetch: (info) => prePromptEvents.push(info),
  });

  const proxy = createProxyServer({ state, vault });
  await proxy.listen(fix.socketPath);
  try {
    // 1. /__verify on explicit + fallback -> 200, warning on fallback, ZERO pre-prompt notifications, ZERO secret leakage
    const vOk = await udsRequest({
      socketPath: fix.socketPath,
      method: 'POST',
      reqPath: '/__verify',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['explicit', 'fallback'] })),
    });
    assert.equal(vOk.status, 200);
    const vOkBody = vOk.body.toString('utf8');
    assert.ok(!vOkBody.includes(SECRET_TOKEN));
    assert.ok(!vOkBody.includes('I1'));
    const vOkJson = JSON.parse(vOkBody);
    assert.equal(vOkJson.ok, true);
    assert.equal(vOkJson.results.explicit.originSource, 'sap_allowed_origin');
    assert.equal(vOkJson.results.explicit.warning, undefined);
    assert.equal(vOkJson.results.fallback.originSource, 'urls');
    assert.match(vOkJson.results.fallback.warning, /sap_allowed_origin/);
    assert.equal(prePromptEvents.length, 0, '/__verify must suppress pre-prompt notification spam');

    // 2. /__verify on mismatch -> 502 with origin_mismatch
    const vFail = await udsRequest({
      socketPath: fix.socketPath,
      method: 'POST',
      reqPath: '/__verify',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['mismatch'] })),
    });
    assert.equal(vFail.status, 502);
    const vFailJson = JSON.parse(vFail.body.toString('utf8'));
    assert.equal(vFailJson.ok, false);
    assert.equal(vFailJson.results.mismatch.error, 'origin_mismatch');

    // 3. /__unlock returns provider & originSource
    const uRes = await udsRequest({
      socketPath: fix.socketPath,
      method: 'POST',
      reqPath: '/__unlock',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['explicit'] })),
    });
    assert.equal(uRes.status, 200);
    const uJson = JSON.parse(uRes.body.toString('utf8'));
    assert.equal(uJson.results.explicit.provider, '1password');
    assert.equal(uJson.results.explicit.originSource, 'sap_allowed_origin');

    // 4. sap unlock --all via CLI works against running daemon
    const cliUnlock = await runCli(['--socket', fix.socketPath, 'unlock', '--all']);
    // mismatch binding fails -> exit 1, stderr has JSON results for all 3 bindings
    assert.equal(cliUnlock.status, 1);
    assert.equal(cliUnlock.stdout, '');
    const cliUnlockJson = JSON.parse(cliUnlock.stderr);
    assert.equal(cliUnlockJson.results.explicit.ok, true);
    assert.equal(cliUnlockJson.results.fallback.ok, true);
    assert.equal(cliUnlockJson.results.mismatch.ok, false);
  } finally {
    await proxy.close();
    fs.rmSync(fix.root, { recursive: true, force: true });
  }
});

test('v0.2 sap doctor: path_hygiene, confirm_dialog, configHash stale warning, --vault, & --probe', async () => {
  const fix = makeFixture({
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: {
          allow: [
            { methods: ['GET'], paths: ['/user'] },
            { methods: ['POST'], paths: ['/repos/*/*/issues'], confirm: 'dialog' },
          ],
        },
      },
    },
    secrets: {
      gh: { ref: { vault: 'V', itemId: 'I1' } },
    },
  });

  const state = loadRouterConfig(fix.configPath);
  const vault = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com' }, { label: 'token', value: SECRET_TOKEN }],
      }),
    },
  });

  // 1. Bad audit.jsonl mode (0644) fails path_hygiene
  const auditPath = path.join(fix.runtimeDir, 'audit.jsonl');
  fs.writeFileSync(auditPath, '', { mode: 0o644 });
  fs.chmodSync(auditPath, 0o644);
  const badHygiene = await runDoctorChecks({ socketPath: fix.socketPath, configPath: fix.configPath, providers: MOCK_PROVIDERS });
  assert.equal(badHygiene.ok, false);
  assert.equal(badHygiene.checks.find((c) => c.name === 'path_hygiene').ok, false);
  fs.chmodSync(auditPath, 0o600);

  // 2. Non-macOS with confirm: "dialog" fails confirm_dialog
  const linuxDoc = await runDoctorChecks({ socketPath: fix.socketPath, configPath: fix.configPath, providers: MOCK_PROVIDERS, platform: 'linux' });
  assert.equal(linuxDoc.ok, false);
  assert.equal(linuxDoc.checks.find((c) => c.name === 'confirm_dialog').ok, false);

  // 3. Running daemon with stale configHash + --vault + --probe
  const staleState = { ...state, configHash: '0'.repeat(64) };
  const proxy = createProxyServer({ state: staleState, vault });
  await proxy.listen(fix.socketPath);
  try {
    const probedHeaders = [];
    const doc = await runDoctorChecks({
      socketPath: fix.socketPath,
      configPath: fix.configPath,
      providers: MOCK_PROVIDERS,
      vault: true,
      probe: true,
      fetchImpl: async (url, init) => {
        probedHeaders.push({ url, method: init.method, headers: init.headers });
        return new Response(null, { status: 401 });
      },
    });
    // ADR-0009 §5: a stale daemon cannot count as vault verification of the on-disk config.
    assert.equal(doc.ok, false);
    const daemonCheck = doc.checks.find((c) => c.name === 'daemon');
    assert.match(daemonCheck.warning, /stale hosts\.json/);
    assert.equal(daemonCheck.code, 'config_not_active');
    const vaultCheck = doc.checks.find((c) => c.name === 'vault_lint');
    assert.equal(vaultCheck.ok, false);
    assert.equal(vaultCheck.error, 'config_not_active');
    assert.equal(vaultCheck.detail, undefined, 'doctor must refuse before calling /__verify on a stale daemon');
    const probeCheck = doc.checks.find((c) => c.name === 'upstream_probe');
    assert.equal(probeCheck.ok, true);
    assert.equal(probeCheck.detail['https://api.github.com'].status, 401);
    assert.equal(probedHeaders[0].method, 'HEAD');
    assert.equal(probedHeaders[0].headers, undefined);
  } finally {
    await proxy.close();
  }

  // 4. --vault against a 0.1.4 daemon that cannot be upgraded reports daemon_upgrade_required cleanly
  const oldProxy = createProxyServer({ state, vault, version: '0.1.4' });
  await oldProxy.listen(fix.socketPath);
  try {
    const docOld = await runDoctorChecks({
      socketPath: fix.socketPath,
      configPath: fix.configPath,
      providers: MOCK_PROVIDERS,
      vault: true,
      ensureDaemon: async () => ({ ok: true, version: '0.1.4', protocolVersion: 1 }),
    });
    assert.equal(docOld.ok, false);
    const vCheck = docOld.checks.find((c) => c.name === 'vault_lint');
    assert.equal(vCheck.ok, false);
    assert.equal(vCheck.error, 'daemon_upgrade_required');
  } finally {
    await oldProxy.close();
    fs.rmSync(fix.root, { recursive: true, force: true });
  }
});

test('v0.2 CLI argument validation for unlock --all and doctor [--vault] [--probe] [binding...]', async () => {
  const r1 = await runCli(['unlock', '--all', 'gh']);
  assert.equal(r1.status, 2);
  assert.match(r1.stderr, /Cannot combine --all/);

  const r2 = await runCli(['unlock', '--all', '--all']);
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /Duplicate --all/);

  const r3 = await runCli(['doctor', 'gh']);
  assert.equal(r3.status, 2);
  assert.match(r3.stderr, /require --vault or --probe/);

  const r4 = await runCli(['doctor', '--vault', '../bad']);
  assert.equal(r4.status, 2);
  assert.match(r4.stderr, /Invalid binding ID/);
});

test('v0.2 doctor edge cases: ENOENT hygiene, daemon.err.log mode, symlink ancestor, notify-only non-macOS, probe errors, & unlock --all success', async () => {
  const fix = makeFixture({
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['POST'], paths: ['/a'], confirm: 'notify' }] },
      },
    },
    secrets: {
      gh: { ref: { vault: 'V', itemId: 'I1' } },
    },
  });

  // 1. Not-yet-created runtimeDir passes path_hygiene; non-macOS with notify-only passes with warning
  const missingSock = path.join(fix.root, 'not-created-yet', 'proxy.sock');
  const docEnoent = await runDoctorChecks({
    socketPath: missingSock,
    configPath: fix.configPath,
    providers: MOCK_PROVIDERS,
    platform: 'linux',
  });
  assert.equal(docEnoent.ok, true);
  assert.equal(docEnoent.checks.find((c) => c.name === 'path_hygiene').detail.runtimeDir, 'not_created_yet');
  const notifyCheck = docEnoent.checks.find((c) => c.name === 'confirm_dialog');
  assert.equal(notifyCheck.ok, true);
  assert.match(notifyCheck.warning, /require macOS/);

  // 2. Bad daemon.err.log mode (0644) fails path_hygiene even when audit.jsonl is 0600
  const errLog = path.join(fix.runtimeDir, 'daemon.err.log');
  fs.writeFileSync(errLog, 'err\n', { mode: 0o644 });
  fs.chmodSync(errLog, 0o644);
  const docBadErrLog = await runDoctorChecks({
    socketPath: fix.socketPath,
    configPath: fix.configPath,
    providers: MOCK_PROVIDERS,
  });
  assert.equal(docBadErrLog.ok, false);
  assert.equal(docBadErrLog.checks.find((c) => c.name === 'path_hygiene').ok, false);
  fs.chmodSync(errLog, 0o600);

  // 3. --probe timeout/failure + unknown binding filter
  const docProbeFail = await runDoctorChecks({
    socketPath: fix.socketPath,
    configPath: fix.configPath,
    providers: MOCK_PROVIDERS,
    probe: true,
    fetchImpl: async () => {
      const e = new Error('connect failed');
      e.cause = { code: 'ECONNREFUSED' };
      throw e;
    },
  });
  assert.equal(docProbeFail.ok, false);
  const pCheck = docProbeFail.checks.find((c) => c.name === 'upstream_probe');
  assert.equal(pCheck.ok, false);
  assert.match(pCheck.detail['https://api.github.com'].reason, /ECONNREFUSED/);

  const docUnknownBinding = await runDoctorChecks({
    socketPath: fix.socketPath,
    configPath: fix.configPath,
    providers: MOCK_PROVIDERS,
    probe: true,
    bindings: ['does-not-exist'],
  });
  assert.equal(docUnknownBinding.ok, false);
  assert.equal(docUnknownBinding.checks.find((c) => c.name === 'binding_filter').ok, false);

  // 4. sap unlock --all exits 0 with stdout JSON when all bindings succeed
  const state = loadRouterConfig(fix.configPath);
  const vault = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com' }, { label: 'token', value: SECRET_TOKEN }],
      }),
    },
  });
  const proxy = createProxyServer({ state, vault });
  await proxy.listen(fix.socketPath);
  try {
    const okUnlock = await runCli(['--socket', fix.socketPath, 'unlock', '--all']);
    assert.equal(okUnlock.status, 0);
    assert.equal(okUnlock.stderr, '');
    const parsed = JSON.parse(okUnlock.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.results.gh.originSource, 'sap_allowed_origin');
  } finally {
    await proxy.close();
    fs.rmSync(fix.root, { recursive: true, force: true });
  }
});
