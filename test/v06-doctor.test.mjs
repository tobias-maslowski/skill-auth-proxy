import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { loadRouterConfig } from '../src/proxy/router.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SECRET_TOKEN = 'ghp_v06DoctorSecretToken0123456789';
const ACCOUNT = 'secret-acct-v06.1password.com';
const VAULT = 'SecretVaultV06';
const ITEM = 'SecretItemV06';

const MOCK_PROVIDERS = Object.assign(Object.create(null), PROVIDERS, {
  '1password': Object.freeze({
    ...PROVIDERS['1password'],
    doctorCheck: () => ({ binary: '/opt/homebrew/bin/op' }),
  }),
});

function hostsConfig(extra = {}) {
  return {
    providers: { '1password': { account: ACCOUNT } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
    secrets: { gh: { ref: { vault: VAULT, itemId: ITEM } } },
    ...extra,
  };
}

function makeFixture(configObj) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v06-doc-'));
  const runtimeDir = path.join(root, 'run');
  const cfgDir = path.join(root, 'cfg');
  fs.mkdirSync(runtimeDir, { mode: 0o700 });
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(runtimeDir, 0o700);
  fs.chmodSync(cfgDir, 0o700);
  const configPath = path.join(cfgDir, 'hosts.json');
  const write = (obj) => {
    fs.writeFileSync(configPath, JSON.stringify(obj, null, 2), { mode: 0o600 });
    fs.chmodSync(configPath, 0o600);
  };
  write(configObj);
  return {
    root,
    configPath,
    socketPath: path.join(runtimeDir, 'proxy.sock'),
    write,
    cleanup: () => fs.rmSync(root, { recursive: true, force: true }),
  };
}

const assertNoRefLeak = (result) => {
  const s = JSON.stringify(result);
  for (const needle of [ACCOUNT, VAULT, ITEM, SECRET_TOKEN]) {
    assert.equal(s.includes(needle), false, `doctor output leaked ${needle}`);
  }
};

test('v0.6 doctor: orphaned mapping warning, installed plugins without ref contents, secret_mapping_missing error', async () => {
  const fx = makeFixture(
    hostsConfig({
      bindings: {
        gh: {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
        },
        'gh-work': {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
        },
      },
      secrets: {
        gh: { ref: { vault: VAULT, itemId: ITEM } },
        'gh-work': { ref: { vault: VAULT, itemId: ITEM } },
        stale: { ref: { vault: VAULT, itemId: ITEM } },
      },
      plugins: { 'github-skills': { bindings: { gh: 'github', 'gh-work': 'github' } } },
    }),
  );
  try {
    const res = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
    const schema = res.checks.find((c) => c.name === 'config_schema');
    assert.equal(schema.ok, true);
    assert.match(schema.warning, /secret_mapping_orphaned: secrets\.stale/);
    assert.deepEqual(schema.warnings, [
      { code: 'secret_mapping_orphaned', bindingId: 'stale', message: 'secrets.stale has no matching binding and is ignored' },
    ]);
    const plugins = res.checks.find((c) => c.name === 'plugins');
    assert.equal(plugins.ok, true);
    assert.deepEqual(JSON.parse(JSON.stringify(plugins.detail)), { 'github-skills': { bindings: ['gh', 'gh-work'] } });
    assertNoRefLeak(res);

    // No plugins record -> no plugins check
    fx.write(hostsConfig());
    const noPlugins = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
    assert.equal(noPlugins.checks.some((c) => c.name === 'plugins'), false);
    assert.equal(noPlugins.checks.find((c) => c.name === 'config_schema').warning, undefined);

    // Binding without a secrets.<id> mapping -> coded config error with sap setup remediation
    fx.write(hostsConfig({ secrets: {} }));
    const missing = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
    assert.equal(missing.ok, false);
    const missingSchema = missing.checks.find((c) => c.name === 'config_schema');
    assert.equal(missingSchema.ok, false);
    assert.equal(missingSchema.code, 'secret_mapping_missing');
    assert.match(missingSchema.remediation, /sap setup <fragment>/);
    assert.match(missingSchema.remediation, /secrets\.<id>/);
    assertNoRefLeak(missing);
  } finally {
    fx.cleanup();
  }
});

test('v0.6 doctor: config_not_active on hash drift and --vault refuses to verify against a stale daemon', async () => {
  const fx = makeFixture(hostsConfig());
  const state = loadRouterConfig(fx.configPath);
  const vault = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com' }, { label: 'token', value: SECRET_TOKEN }],
      }),
    },
  });

  // Fresh daemon: vault lint is a success
  let proxy = createProxyServer({ state, vault });
  await proxy.listen(fx.socketPath);
  try {
    const fresh = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS, vault: true });
    const daemon = fresh.checks.find((c) => c.name === 'daemon');
    assert.equal(daemon.code, undefined);
    const lint = fresh.checks.find((c) => c.name === 'vault_lint');
    assert.equal(lint.ok, true);
    assert.equal(lint.error, undefined);
  } finally {
    await proxy.close();
  }

  // Stale daemon (in-memory configHash differs from on-disk hosts.json)
  proxy = createProxyServer({ state: { ...state, configHash: '0'.repeat(64) }, vault });
  await proxy.listen(fx.socketPath);
  try {
    const plain = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
    const plainDaemon = plain.checks.find((c) => c.name === 'daemon');
    assert.equal(plainDaemon.ok, true);
    assert.equal(plainDaemon.code, 'config_not_active');
    assert.match(plainDaemon.warning, /config_not_active/);
    assert.equal(plainDaemon.remediation, 'Run: sap restart');

    const stale = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS, vault: true });
    assert.equal(stale.ok, false);
    assert.equal(stale.checks.find((c) => c.name === 'daemon').code, 'config_not_active');
    const lint = stale.checks.find((c) => c.name === 'vault_lint');
    assert.equal(lint.ok, false);
    assert.equal(lint.error, 'config_not_active');
    assert.match(lint.remediation, /sap restart/);
    assertNoRefLeak(stale);
  } finally {
    await proxy.close();
  }

  // A daemon that reports no configHash cannot be shown to serve the on-disk file: --vault refuses too.
  proxy = createProxyServer({ state: { ...state, configHash: undefined }, vault });
  await proxy.listen(fx.socketPath);
  try {
    const hashless = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS, vault: true });
    assert.equal(hashless.ok, false);
    const lint = hashless.checks.find((c) => c.name === 'vault_lint');
    assert.equal(lint.error, 'config_not_active');
    assert.match(lint.reason, /does not report a configHash/);
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

test('v0.6 doctor: verifies tls.extraCaFiles permissions, ownership, and symlinks in standard and hardened modes', async () => {
  const { execFileSync } = await import('node:child_process');
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-doc-ca-'));
  try {
    // Generate a real self-signed CA certificate PEM via openssl if available; skip otherwise.
    const caDir = path.join(tmp, 'ca');
    fs.mkdirSync(caDir, { mode: 0o700 });
    const caPath = path.join(caDir, 'root-ca.pem');
    const keyPath = path.join(caDir, 'root-ca.key');
    execFileSync('/usr/bin/openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', caPath,
      '-days', '1', '-subj', '/CN=sap-test-ca',
      '-addext', 'basicConstraints=critical,CA:TRUE',
    ], { stdio: 'ignore' });

    const fx = makeFixture(hostsConfig({ tls: { extraCaFiles: [caPath] } }));
    try {
      // 1. World-readable CA file (0644) must fail config_schema in Standard Profile.
      fs.chmodSync(caPath, 0o644);
      const badMode = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
      assert.equal(badMode.ok, false);
      const badModeSchema = badMode.checks.find((c) => c.name === 'config_schema');
      assert.equal(badModeSchema.ok, false);
      assert.match(badModeSchema.error, /mode 0600/);

      // 2. Symlinked CA file must fail config_schema in Standard Profile.
      fs.chmodSync(caPath, 0o600);
      const caLink = path.join(caDir, 'link-ca.pem');
      fs.symlinkSync(caPath, caLink);
      fs.writeFileSync(fx.configPath, JSON.stringify(hostsConfig({ tls: { extraCaFiles: [caLink] } })), { mode: 0o600 });
      const symRes = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
      assert.equal(symRes.ok, false);
      const symSchema = symRes.checks.find((c) => c.name === 'config_schema');
      assert.equal(symSchema.ok, false);
      assert.match(symSchema.error, /symlink|regular file/i);

      // 3. Valid 0600 regular CA file passes config_schema in Standard Profile.
      fs.writeFileSync(fx.configPath, JSON.stringify(hostsConfig({ tls: { extraCaFiles: [caPath] } })), { mode: 0o600 });
      const goodRes = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: MOCK_PROVIDERS });
      const goodSchema = goodRes.checks.find((c) => c.name === 'config_schema');
      assert.equal(goodSchema.ok, true);

      // 4. Hardened mode rejects world-writable CA file (0666) during config_schema.
      fs.chmodSync(caPath, 0o666);
      const uid = process.getuid?.() ?? 1000;
      const hardenedBad = await runDoctorChecks({
        socketPath: fx.socketPath,
        configPath: fx.configPath,
        providers: MOCK_PROVIDERS,
        hardened: true,
        expectedRootUid: uid,
      });
      assert.equal(hardenedBad.ok, false);
      const hardenedSchema = hardenedBad.checks.find((c) => c.name === 'config_schema');
      assert.equal(hardenedSchema.ok, false);
      assert.match(hardenedSchema.error, /world-writable|group-writable|mode/i);
    } finally {
      fx.cleanup();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
