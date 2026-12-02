import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { installHardened, resolveHardenedMarker } from '../src/cli/install.mjs';
import { hardenedInstallFromMarker, runSetup } from '../src/cli/setup.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { currentUid } from '../src/shared/runtime.mjs';
import { SAP_VERSION } from '../src/shared/version.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const MOCK_PROVIDERS = Object.assign(Object.create(null), PROVIDERS, {
  '1password': Object.freeze({
    ...PROVIDERS['1password'],
    doctorCheck: () => ({ binary: '/usr/local/bin/op' }),
  }),
});

function hostsConfig(paths = ['/user']) {
  return {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths }] },
      },
    },
    secrets: { gh: { ref: { vault: 'Private', itemId: 'GitHub-PAT' } } },
  };
}

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

function makeFixture() {
  const base = fs.mkdtempSync(path.join(fs.realpathSync('/tmp'), 'sap6a-'));
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  const sysbin = path.join(base, 'sysbin');
  fs.mkdirSync(sysbin, { mode: 0o755 });
  fs.chmodSync(sysbin, 0o755);
  const nodeBin = path.join(sysbin, 'node');
  fs.writeFileSync(nodeBin, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`, { mode: 0o755 });
  fs.chmodSync(nodeBin, 0o755);
  const home = path.join(base, 'h');
  fs.mkdirSync(home, { mode: 0o755 });
  const prefix = path.join(base, 'pfx');
  const plistDir = path.join(base, 'plists');
  const writeUserConfig = (name, obj) => {
    const p = path.join(cfgDir, name);
    fs.writeFileSync(p, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
    return p;
  };
  return {
    base,
    prefix,
    plistDir,
    destHosts: path.join(prefix, 'etc/skill-auth-proxy/hosts.json'),
    writeUserConfig,
    opts(extra = {}) {
      const uid = currentUid();
      return {
        prefix,
        plistDir,
        sourceEntryPath: path.join(ROOT, 'bin/sap'),
        isBundledSource: false,
        targetUserInfo: { username: os.userInfo().username, uid, gid: os.userInfo().gid, homedir: home },
        expectedRootUid: uid,
        currentUidImpl: () => uid,
        platform: 'darwin',
        providers: MOCK_PROVIDERS,
        nodeBinDirs: [sysbin],
        launchctlImpl: () => ({ status: 1, stdout: '', stderr: 'not logged in' }),
        probeHealthImpl: async () => null,
        ...extra,
      };
    },
    cleanup() {
      fs.rmSync(base, { recursive: true, force: true });
    },
  };
}

function snapshotTree(dir) {
  const out = {};
  const walk = (d) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      const st = fs.lstatSync(p);
      if (ent.isDirectory()) {
        out[p] = `dir:${st.mtimeMs}`;
        walk(p);
      } else if (ent.isSymbolicLink()) {
        out[p] = `link:${fs.readlinkSync(p)}:${st.mtimeMs}`;
      } else {
        out[p] = `file:${sha256(fs.readFileSync(p))}:${st.mtimeMs}:${st.ino}`;
      }
    }
  };
  if (fs.existsSync(dir)) walk(dir);
  return out;
}

test('v0.6 install --hardened --expect-base: argument validation fails closed before any mutation', async () => {
  const fx = makeFixture();
  try {
    const cfg = fx.writeUserConfig('hosts.json', hostsConfig());
    for (const bad of ['abc', 'A'.repeat(64), `${'a'.repeat(63)}g`, `${'a'.repeat(64)}\n`, 42]) {
      await assert.rejects(
        () => installHardened(fx.opts({ configSourcePath: cfg, expectBaseHash: bad })),
        (err) => err.code === 'invalid_expect_base' && err.exitCode === 2,
      );
    }
    await assert.rejects(
      () => installHardened(fx.opts({ expectBaseHash: 'a'.repeat(64) })),
      (err) => err.code === 'expect_base_requires_config' && err.exitCode === 2,
    );
    assert.equal(fs.existsSync(fx.prefix), false);
    assert.equal(fs.existsSync(fx.plistDir), false);
  } finally {
    fx.cleanup();
  }
});

test('v0.6 install --hardened --expect-base: match applies & verifies daemon configHash; mismatch/missing base refuses with no mutation', async () => {
  const fx = makeFixture();
  try {
    // Baseline v0.5-style apply (no --expect-base) establishes the active root config A
    const cfgA = fx.writeUserConfig('a.json', hostsConfig(['/user']));
    const resA = await installHardened(fx.opts({ configSourcePath: cfgA }));
    assert.equal(resA.ok, true);
    const hashA = sha256(fs.readFileSync(fx.destHosts));
    assert.equal(resA.configHash, hashA);
    assert.equal(resA.baseHash, undefined);

    // Missing root config (fresh prefix) with --expect-base refuses
    const fresh = makeFixture();
    try {
      const cfg = fresh.writeUserConfig('hosts.json', hostsConfig());
      await assert.rejects(
        () => installHardened(fresh.opts({ configSourcePath: cfg, expectBaseHash: hashA })),
        (err) => err.code === 'config_base_mismatch' && err.actualBaseHash === null && /sap setup/.test(err.remediation),
      );
      assert.equal(fs.existsSync(fresh.destHosts), false);
    } finally {
      fresh.cleanup();
    }

    // Dry-run performs the check and reports the hashes without touching anything
    const cfgB = fx.writeUserConfig('b.json', hostsConfig(['/user', '/user/repos']));
    const bytesB = fs.readFileSync(cfgB);
    const hashB = sha256(bytesB);
    const before = snapshotTree(fx.base);
    const dry = await installHardened(fx.opts({ configSourcePath: cfgB, expectBaseHash: hashA, dryRun: true }));
    assert.equal(dry.dryRun, true);
    assert.equal(dry.baseHash, hashA);
    assert.equal(dry.configHash, hashB);
    await assert.rejects(
      () => installHardened(fx.opts({ configSourcePath: cfgB, expectBaseHash: hashB, dryRun: true })),
      (err) => err.code === 'config_base_mismatch',
    );
    assert.deepEqual(snapshotTree(fx.base), before);

    // Matching base applies; launchd active + daemon reports the installed hash
    const healthCalls = [];
    const resB = await installHardened(
      fx.opts({
        configSourcePath: cfgB,
        expectBaseHash: hashA,
        launchctlImpl: () => ({ status: 0, stdout: '', stderr: '' }),
        probeHealthImpl: async () => {
          healthCalls.push(1);
          return { ok: true, hardened: true, version: SAP_VERSION, configHash: hashB };
        },
      }),
    );
    assert.equal(resB.ok, true);
    assert.equal(resB.launchdStatus, 'active');
    assert.equal(resB.baseHash, hashA);
    assert.equal(resB.configHash, hashB);
    assert.equal(resB.activeConfigHash, hashB);
    assert.equal(resB.configActive, true);
    assert.deepEqual(resB.warnings, []);
    assert.deepEqual(fs.readFileSync(fx.destHosts), bytesB);

    // Stale user copy (based on A) must refuse: root config and every installed file stay byte-identical
    const cfgC = fx.writeUserConfig('c.json', hostsConfig(['/user/orgs']));
    const launchctlCalls = [];
    const beforeC = snapshotTree(fx.prefix);
    const beforePlists = snapshotTree(fx.plistDir);
    await assert.rejects(
      () =>
        installHardened(
          fx.opts({
            configSourcePath: cfgC,
            expectBaseHash: hashA,
            launchctlImpl: (args) => {
              launchctlCalls.push(args);
              return { status: 0, stdout: '', stderr: '' };
            },
          }),
        ),
      (err) =>
        err.code === 'config_base_mismatch' &&
        err.expectedBaseHash === hashA &&
        err.actualBaseHash === hashB &&
        err.message.includes(hashA) &&
        err.message.includes(hashB) &&
        /sap setup/.test(err.remediation),
    );
    assert.deepEqual(fs.readFileSync(fx.destHosts), bytesB);
    assert.deepEqual(snapshotTree(fx.prefix), beforeC);
    assert.deepEqual(snapshotTree(fx.plistDir), beforePlists);
    assert.equal(launchctlCalls.length, 0);

    // Symlinked active root config is refused (O_NOFOLLOW), never followed for the base hash
    const realCopy = path.join(fx.base, 'root-copy.json');
    fs.copyFileSync(fx.destHosts, realCopy);
    fs.renameSync(fx.destHosts, `${fx.destHosts}.bak`);
    fs.symlinkSync(realCopy, fx.destHosts);
    await assert.rejects(
      () => installHardened(fx.opts({ configSourcePath: cfgC, expectBaseHash: hashB })),
      (err) => err.code === 'config_base_untrusted',
    );
    assert.equal(fs.lstatSync(fx.destHosts).isSymbolicLink(), true);
    fs.unlinkSync(fx.destHosts);
    fs.renameSync(`${fx.destHosts}.bak`, fx.destHosts);

    // Daemon still reporting the previous config after restart -> written but not verified active: the apply fails
    const hashC = sha256(fs.readFileSync(cfgC));
    await assert.rejects(
      () => installHardened(
        fx.opts({
          configSourcePath: cfgC,
          expectBaseHash: hashB,
          launchctlImpl: () => ({ status: 0, stdout: '', stderr: '' }),
          probeHealthImpl: async () => ({ ok: true, hardened: true, version: SAP_VERSION, configHash: hashB }),
        }),
      ),
      (err) => err.code === 'config_not_active' && err.configHash === hashC && err.activeConfigHash === hashB,
    );
    assert.equal(sha256(fs.readFileSync(fx.destHosts)), hashC);
    assert.equal(fs.existsSync(path.join(path.dirname(fx.destHosts), '.install.lock')), false);
  } finally {
    fx.cleanup();
  }
});

function scriptedPrompter(answers) {
  const queue = [...answers];
  const out = [];
  return {
    write: (t) => out.push(t),
    async ask(label, { defaultValue = '' } = {}) {
      if (!queue.length) throw new Error(`unexpected prompt: ${label}`);
      const a = queue.shift();
      return a === '' ? defaultValue : a;
    },
    async confirm(label) {
      if (!queue.length) throw new Error(`unexpected confirm: ${label}`);
      return queue.shift() === 'y';
    },
    text: () => out.join(''),
  };
}

test('v0.6 hardened sap setup -> printed apply command binds base and reviewed candidate; lock serializes applies', async () => {
  const fx = makeFixture();
  try {
    const cfgA = fx.writeUserConfig('a.json', hostsConfig(['/user']));
    await installHardened(fx.opts({ configSourcePath: cfgA }));
    const rootBefore = fs.readFileSync(fx.destHosts);
    const hashA = sha256(rootBefore);

    const userDir = path.join(fx.base, 'my cfg');
    const userConfigPath = path.join(userDir, 'hosts.json');
    const fragPath = path.join(fx.base, 'frag.json');
    fs.writeFileSync(fragPath, JSON.stringify({
      fragmentVersion: 1,
      plugin: 'acme',
      bindings: { gl: { origin: 'https://gitlab.example.com', auth: { type: 'bearer', field: 'token' }, policy: { allow: [{ methods: ['GET'], paths: ['/api/**'] }] } } },
    }));
    const uid = currentUid();
    const result = await runSetup({
      interactive: true,
      prompter: scriptedPrompter(['y', '', 'Work', 'GitLab', 'y']),
      fragmentPath: fragPath,
      hardened: true,
      hardenedConfigPath: fx.destHosts,
      hardenedInstall: { prefix: fx.prefix, plistDir: fx.plistDir, targetUser: 'alice' },
      userConfigPath,
      expectedRootUid: uid,
      platform: 'darwin',
    });
    assert.deepEqual(fs.readFileSync(fx.destHosts), rootBefore, 'setup must never write the root config');
    assert.equal(result.expectBase, hashA);
    assert.equal(result.expectConfig, sha256(fs.readFileSync(userConfigPath)));
    const cmd = result.nextSteps[0];
    assert.ok(cmd.startsWith(`sudo ${path.join(fx.prefix, 'bin/sap')} install --hardened --user alice --prefix ${fx.prefix} --plist-dir ${fx.plistDir} `), cmd);
    assert.ok(cmd.includes(`--config '${userConfigPath}'`), cmd);
    assert.ok(cmd.endsWith(`--expect-base ${hashA} --expect-config ${result.expectConfig}`), cmd);

    // expect-config validation fails closed before any mutation
    await assert.rejects(() => installHardened(fx.opts({ configSourcePath: userConfigPath, expectConfigHash: 'abc' })), { code: 'invalid_expect_config' });
    await assert.rejects(() => installHardened(fx.opts({ expectConfigHash: result.expectConfig })), { code: 'expect_config_requires_config' });

    // Candidate edited after review -> refused, root untouched
    const tampered = JSON.parse(fs.readFileSync(userConfigPath));
    tampered.bindings.gl.policy.allow[0].methods.push('DELETE');
    const tamperedPath = fx.writeUserConfig('tampered.json', tampered);
    await assert.rejects(
      () => installHardened(fx.opts({ configSourcePath: tamperedPath, expectBaseHash: hashA, expectConfigHash: result.expectConfig })),
      (err) => err.code === 'config_candidate_mismatch' && err.expectedConfigHash === result.expectConfig,
    );
    assert.deepEqual(fs.readFileSync(fx.destHosts), rootBefore);

    // A concurrent apply holding the root lock -> refused, root untouched
    const lockDir = path.join(path.dirname(fx.destHosts), '.install.lock');
    fs.mkdirSync(lockDir, { mode: 0o700 });
    await assert.rejects(
      () => installHardened(fx.opts({ configSourcePath: userConfigPath, expectBaseHash: hashA, expectConfigHash: result.expectConfig })),
      (err) => err.code === 'install_in_progress' && err.remediation.includes(lockDir),
    );
    assert.deepEqual(fs.readFileSync(fx.destHosts), rootBefore);
    fs.rmdirSync(lockDir);

    // Exact reviewed candidate applies, and the lock is released
    const applied = await installHardened(fx.opts({ configSourcePath: userConfigPath, expectBaseHash: hashA, expectConfigHash: result.expectConfig }));
    assert.equal(applied.configHash, result.expectConfig);
    assert.equal(sha256(fs.readFileSync(fx.destHosts)), result.expectConfig);
    assert.equal(fs.existsSync(lockDir), false);

    // Reinstall without --config replays the active root config under the lock
    const replay = await installHardened(fx.opts({}));
    assert.equal(replay.configHash, result.expectConfig);
    assert.equal(fs.existsSync(lockDir), false);
  } finally {
    fx.cleanup();
  }
});

test('ADR-0014 hardened: selective install, add, and partial removal each print an apply command that applies cleanly', async () => {
  const fx = makeFixture();
  try {
    await installHardened(fx.opts({ configSourcePath: fx.writeUserConfig('a.json', hostsConfig(['/user'])) }));
    const uid = currentUid();
    // Same marker -> setup handoff as bin/sap.
    const meta = resolveHardenedMarker(path.join(fx.prefix, 'lib/skill-auth-proxy/bin/sap'), { expectedRootUid: uid, platform: 'darwin', isBundled: false });
    const hardenedInstall = hardenedInstallFromMarker(meta);
    assert.equal(typeof hardenedInstall.targetUser, 'string');
    assert.ok(hardenedInstall.targetUser);

    const userConfigPath = path.join(fx.base, 'my cfg', 'hosts.json');
    const fragPath = path.join(fx.base, 'frag.json');
    const def = (origin) => ({ origin, auth: { type: 'bearer', field: 'token' }, policy: { allow: [{ methods: ['GET'], paths: ['/api/**'] }] } });
    fs.writeFileSync(fragPath, JSON.stringify({
      fragmentVersion: 1,
      plugin: 'acme',
      bindings: { gl: def('https://gitlab.example.com'), wiki: def('https://wiki.example.com'), jira: def('https://jira.example.com') },
    }));
    const run = async (answers, extra) => {
      const result = await runSetup({
        interactive: true,
        prompter: scriptedPrompter(answers),
        hardened: true,
        hardenedConfigPath: fx.destHosts,
        hardenedInstall,
        userConfigPath,
        expectedRootUid: uid,
        platform: 'darwin',
        ...extra,
      });
      const expectBase = sha256(fs.readFileSync(fx.destHosts));
      assert.equal(result.expectBase, expectBase);
      assert.ok(result.nextSteps[0].includes(`--user ${hardenedInstall.targetUser} `), result.nextSteps[0]);
      assert.ok(result.nextSteps[0].startsWith(`sudo ${path.join(fx.prefix, 'bin/sap')} install --hardened --user ${hardenedInstall.targetUser} --prefix ${fx.prefix} --plist-dir ${fx.plistDir} `), result.nextSteps[0]);
      assert.ok(result.nextSteps[0].includes(`--config '${userConfigPath}'`), result.nextSteps[0]);
      assert.ok(result.nextSteps[0].endsWith(`--expect-base ${expectBase} --expect-config ${result.expectConfig}`));
      const applied = await installHardened(fx.opts({ configSourcePath: userConfigPath, expectBaseHash: expectBase, expectConfigHash: result.expectConfig }));
      assert.equal(applied.configHash, result.expectConfig);
      return JSON.parse(fs.readFileSync(fx.destHosts));
    };

    let root = await run(['y', '', 'Work', 'GitLab', 'y'], { fragmentPath: fragPath, bindings: ['gl'] });
    assert.deepEqual(root.plugins.acme.bindings, { gl: 'gl' });
    root = await run(['y', '', 'Work', 'Wiki', 'y'], { fragmentPath: fragPath, bindings: ['wiki'] });
    assert.deepEqual(root.plugins.acme.bindings, { gl: 'gl', wiki: 'wiki' });
    root = await run(['y', 'y'], { removePlugin: 'acme', bindings: ['gl'] });
    assert.deepEqual(root.plugins.acme.bindings, { wiki: 'wiki' });
    assert.equal(Object.hasOwn(root.bindings, 'gl'), false);
    assert.equal(Object.hasOwn(root.secrets, 'gl'), false);
    assert.equal(Object.hasOwn(root.bindings, 'jira'), false);
  } finally {
    fx.cleanup();
  }
});

test('v0.6 install lock: first installs are serialized and a symlinked etc dir is refused before any lock is created', async () => {
  const fx = makeFixture();
  try {
    const cfg = fx.writeUserConfig('a.json', hostsConfig(['/user']));
    const etcDir = path.dirname(fx.destHosts);
    fs.mkdirSync(etcDir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(etcDir, '.install.lock'), { mode: 0o700 });
    await assert.rejects(() => installHardened(fx.opts({ configSourcePath: cfg })), { code: 'install_in_progress' });
    assert.equal(fs.existsSync(fx.destHosts), false);
    fs.rmSync(path.join(fx.prefix, 'etc'), { recursive: true });

    const elsewhere = path.join(fx.base, 'elsewhere');
    fs.mkdirSync(elsewhere, { mode: 0o755 });
    fs.symlinkSync(elsewhere, path.join(fx.prefix, 'etc'));
    await assert.rejects(() => installHardened(fx.opts({ configSourcePath: cfg })), { code: 'symlink_detected' });
    assert.deepEqual(fs.readdirSync(elsewhere), []);
  } finally {
    fx.cleanup();
  }
});
