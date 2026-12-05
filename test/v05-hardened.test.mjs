import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as runtime from '../src/shared/runtime.mjs';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../src/shared/version.mjs';
import { ensureProxy, probeHealth } from '../src/cli/ensure-proxy.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { createProxyServer, parseServeArgs } from '../src/proxy/daemon.mjs';
import { loadRouterConfig, validateHostsConfig } from '../src/proxy/router.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';

import { ROOT, SAP_BIN, runAsync } from './helpers/common.mjs';

async function loadInstallModule() {
  return import('../src/cli/install.mjs');
}

function sampleHostsConfig(extra = {}) {
  return {
    providers: { '1password': { account: 'acme.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
    secrets: {
      gh: { ref: { vault: 'Engineering', itemId: 'GitHub-PAT' } },
    },
    ...extra,
  };
}

function makeTempRoot(prefix = 'sap-h-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function makePrivateFixture(configObj = sampleHostsConfig()) {
  const base = makeTempRoot('sap-h-');
  const runDir = path.join(base, 'run');
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(cfgDir, 0o700);

  const configPath = path.join(cfgDir, 'hosts.json');
  fs.writeFileSync(configPath, JSON.stringify(configObj, null, 2), { mode: 0o600 });
  fs.chmodSync(configPath, 0o600);

  return {
    base,
    runDir,
    cfgDir,
    configPath,
    socketPath: path.join(runDir, 'proxy.sock'),
    auditLogPath: path.join(runDir, 'audit.jsonl'),
    cleanup() {
      fs.rmSync(base, { recursive: true, force: true });
    },
  };
}

function makeMockNodeWrapper(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  fs.chmodSync(dir, 0o755);
  const binPath = path.join(dir, 'node');
  // Executable shell wrapper so #!/<binPath> works when invoked directly on POSIX
  fs.writeFileSync(binPath, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`, { mode: 0o755 });
  fs.chmodSync(binPath, 0o755);
  return binPath;
}

const MOCK_PROVIDERS = Object.assign(Object.create(null), PROVIDERS, {
  '1password': Object.freeze({
    ...PROVIDERS['1password'],
    doctorCheck: (_cfg, opts = {}) => {
      if (opts.strictRoot && opts.failStrictRoot) {
        throw new Error('Trusted system binary not found: op');
      }
      return { binary: '/usr/local/bin/op', strictRoot: Boolean(opts.strictRoot) };
    },
  }),
});

test('1. CLI flag validation for sap install & sap uninstall (0 stdout bytes, exit 2)', async () => {
  const invalidCases = [
    ['install'],
    ['uninstall'],
    ['install', '--hardened', '-b', 'gh'],
    ['-b', 'gh', 'install', '--hardened'],
    ['install', '--hardened', '--socket', '/tmp/x.sock'],
    ['--socket', '/tmp/x.sock', 'install', '--hardened'],
    ['uninstall', '--hardened', '--socket', '/tmp/x.sock'],
    ['install', '--hardened', '--hardened'],
    ['install', '--hardened', '--dry-run', '--dry-run'],
    ['install', '--hardened', '--prefix', '/tmp/a', '--prefix', '/tmp/b'],
    ['install', '--hardened', '--prefix', ''],
    ['install', '--hardened', '--config', ''],
    ['install', '--hardened', '--plist-dir', ''],
    ['install', '--hardened', '--seatbelt-out', ''],
    ['install', '--hardened', '--seatbelt-out', 'relative/agent.sb'],
    ['install', '--hardened', '--seatbelt-out', '/tmp/bad"sb.sb'],
    ['install', '--hardened', '--user', ''],
    ['install', '--hardened', '--prefix', 'relative/prefix'],
    ['install', '--hardened', '--prefix', '/'],
    ['install', '--hardened', '--plist-dir', 'relative/plists'],
    ['install', '--hardened', '--plist-dir', '/'],
    ['install', '--hardened', '--prefix', '/tmp/bad"quote'],
    ['install', '--hardened', '--prefix', '/tmp/bad\\slash'],
    ['install', '--hardened', '--prefix', '/tmp/bad\nline'],
    ['install', '--hardened', '--user', 'root'],
    ['install', '--hardened', '--user', '../alice'],
    ['install', '--hardened', '--user', '-alice'],
    ['install', '--hardened', '--unknown-flag'],
    ['install', '--hardened', 'extra-positional'],
    ['uninstall', '--hardened', '--purge-config', '--purge-config'],
    ['uninstall', '--hardened', '--config', '/tmp/hosts.json'],
    ['uninstall', '--hardened', 'extra'],
  ];

  for (const args of invalidCases) {
    const r = await runAsync(process.execPath, [SAP_BIN, ...args]);
    assert.equal(r.status, 2, `Expected exit 2 for args ${JSON.stringify(args)}, got ${r.status} (stderr: ${r.stderr})`);
    assert.equal(r.stdout, '', `Expected 0 stdout bytes for args ${JSON.stringify(args)}`);
    const parsed = JSON.parse(r.stderr);
    assert.equal(parsed.error, 'invalid_argument', `Expected invalid_argument for ${JSON.stringify(args)}, got ${parsed.error}`);
  }
});

test('2. Non-root fail-closed guards at CLI boundary (install, uninstall, and __serve --hardened)', async (t) => {
  if (runtime.currentUid() === 0) {
    t.skip('Test verifies non-root refusal; cannot run as uid 0');
    return;
  }

  const fx = makePrivateFixture();
  const prefix = path.join(fx.base, 'prefix');
  const plistDir = path.join(fx.base, 'plists');
  try {
    const inst = await runAsync(process.execPath, [
      SAP_BIN,
      'install',
      '--hardened',
      '--prefix',
      prefix,
      '--plist-dir',
      plistDir,
      '--config',
      fx.configPath,
    ]);
    assert.equal(inst.status, 1);
    assert.equal(inst.stdout, '');
    const instErr = JSON.parse(inst.stderr);
    assert.equal(instErr.error, process.platform === 'darwin' ? 'root_required' : 'unsupported_platform');
    assert.equal(fs.existsSync(prefix), false, 'Live non-root install must not write to prefix');
    assert.equal(fs.existsSync(plistDir), false, 'Live non-root install must not write to plistDir');

    const uninst = await runAsync(process.execPath, [
      SAP_BIN,
      'uninstall',
      '--hardened',
      '--prefix',
      prefix,
      '--plist-dir',
      plistDir,
    ]);
    assert.equal(uninst.status, 1);
    assert.equal(uninst.stdout, '');
    const uninstErr = JSON.parse(uninst.stderr);
    assert.equal(uninstErr.error, process.platform === 'darwin' ? 'root_required' : 'unsupported_platform');

    // __serve --hardened via CLI on user-owned config/script must fail closed with zero env-var backdoor
    const serveRes = spawnSync(
      process.execPath,
      [
        SAP_BIN,
        '__serve',
        '--hardened',
        '--socket',
        fx.socketPath,
        '--config',
        fx.configPath,
        '--audit-log',
        fx.auditLogPath,
      ],
      { env: runtime.buildCleanEnv(), encoding: 'utf8' },
    );
    assert.equal(serveRes.status, 1);
    assert.equal(serveRes.stdout, '');
    const serveErr = JSON.parse(serveRes.stderr);
    assert.equal(serveErr.error, 'startup_failed');
  } finally {
    fx.cleanup();
  }
});

test('3. sap install --hardened --dry-run validates schema, emits plutil-verified plist & Seatbelt profile without disk writes', async () => {
  const fx = makePrivateFixture();
  const prefix = path.join(fx.base, 'dry-prefix');
  const plistDir = path.join(fx.base, 'dry-plists');
  try {
    // Valid dry-run succeeds as non-root and produces complete plan
    const r = await runAsync(process.execPath, [
      SAP_BIN,
      'install',
      '--hardened',
      '--dry-run',
      '--prefix',
      prefix,
      '--plist-dir',
      plistDir,
      '--config',
      fx.configPath,
    ]);
    assert.equal(r.status, 0, `dry-run failed: ${r.stderr}`);
    assert.equal(r.stderr, '');
    const plan = JSON.parse(r.stdout);
    assert.equal(plan.ok, true);
    assert.equal(plan.dryRun, true);
    assert.equal(plan.prefix, prefix);
    assert.equal(typeof plan.targetUser, 'string');
    assert.equal(typeof plan.targetUid, 'number');
    assert.ok(plan.paths && typeof plan.paths === 'object');
    assert.equal(typeof plan.plistXml, 'string');
    assert.equal(typeof plan.seatbeltProfile, 'string');
    assert.ok(Array.isArray(plan.warnings));

    // Must not create any files in dry-run mode
    assert.equal(fs.existsSync(prefix), false);
    assert.equal(fs.existsSync(plistDir), false);

    // Plist invariants
    assert.match(plan.plistXml, /<key>Label<\/key>\s*<string>com\.skill-auth-proxy\.daemon<\/string>/);
    assert.match(plan.plistXml, /<key>LimitLoadToSessionType<\/key>\s*<string>Aqua<\/string>/);
    assert.match(plan.plistXml, /<key>KeepAlive<\/key>\s*<dict>\s*<key>SuccessfulExit<\/key>\s*<false\/>/);
    assert.match(plan.plistXml, /<string>\/usr\/bin\/env<\/string>\s*<string>-i<\/string>/);
    assert.match(plan.plistXml, /<string>--disable-sigusr1<\/string>/);
    assert.match(plan.plistXml, /<string>__serve<\/string>\s*<string>--hardened<\/string>/);
    assert.match(plan.plistXml, new RegExp(`<string>--target-uid</string>\\s*<string>${plan.targetUid}</string>`));

    if (process.platform === 'darwin') {
      const lint = spawnSync('/usr/bin/plutil', ['-lint', '-'], {
        input: plan.plistXml,
        encoding: 'utf8',
      });
      assert.equal(lint.status, 0, `plutil -lint failed: ${lint.stdout} ${lint.stderr}`);
    }

    // Seatbelt profile invariants
    assert.match(plan.seatbeltProfile, /\(version 1\)/);
    assert.match(plan.seatbeltProfile, /\(deny network-outbound\)/);
    assert.match(plan.seatbeltProfile, /\(allow network-outbound \(remote unix-socket \(path-literal /);
    assert.match(plan.seatbeltProfile, /\(deny signal\)/);
    assert.match(plan.seatbeltProfile, /\(allow signal \(target same-sandbox\)\)/);
    assert.match(plan.seatbeltProfile, /\(deny appleevent-send\)/);
    assert.match(plan.seatbeltProfile, /2BUA8C4S2C\.com\.1password/);
    assert.match(plan.seatbeltProfile, /com\.1password/);
    assert.match(plan.seatbeltProfile, /\(allow file-write\* \(subpath \(param "WORKSPACE_DIR"\)\)\)/);
    assert.match(plan.seatbeltProfile, /\(deny file-read-data \(subpath ".*\.skill-auth-proxy"\)\)/);
    assert.match(plan.seatbeltProfile, /\(allow file-read-metadata \(subpath ".*\.skill-auth-proxy"\)\)/);
    assert.match(plan.seatbeltProfile, /\(deny file-read-data[\s\S]*\/usr\/bin\/osascript/);
    assert.match(plan.seatbeltProfile, /\(deny process-exec[\s\S]*\/usr\/bin\/osascript/);

    // Invalid hosts.json schema fails closed even in --dry-run
    const badCfg = path.join(fx.cfgDir, 'bad-hosts.json');
    fs.writeFileSync(badCfg, JSON.stringify({ unknownTopLevel: true, bindings: {} }), { mode: 0o600 });
    const badDry = await runAsync(process.execPath, [
      SAP_BIN,
      'install',
      '--hardened',
      '--dry-run',
      '--prefix',
      prefix,
      '--plist-dir',
      plistDir,
      '--config',
      badCfg,
    ]);
    assert.notEqual(badDry.status, 0);
    assert.equal(badDry.stdout, '');

    // Missing explicit --config fails closed
    const missingDry = await runAsync(process.execPath, [
      SAP_BIN,
      'install',
      '--hardened',
      '--dry-run',
      '--prefix',
      prefix,
      '--plist-dir',
      plistDir,
      '--config',
      path.join(fx.cfgDir, 'does-not-exist.json'),
    ]);
    assert.equal(missingDry.status, 1);
    assert.equal(missingDry.stdout, '');
  } finally {
    fx.cleanup();
  }
});

test('4. Target user resolution, plist XML escaping, and SBPL injection guards', async () => {
  const {
    assertSafeSbplPath,
    escapePlistXml,
    generateLaunchAgentPlist,
    generateSeatbeltProfile,
    resolveTargetUser,
  } = await loadInstallModule();

  // resolveTargetUser: root without --user or SUDO_USER fails closed
  assert.throws(
    () => resolveTargetUser({ currentUid: 0, env: {} }),
    (err) => err.code === 'user_required' || /--user/.test(err.message),
  );
  assert.throws(
    () => resolveTargetUser({ currentUid: 0, env: { SUDO_USER: 'root', SUDO_UID: '0' } }),
    (err) => err.code === 'user_required' || /root/.test(err.message),
  );
  // SUDO_USER / SUDO_UID mismatch rejected
  assert.throws(
    () =>
      resolveTargetUser({
        currentUid: 0,
        env: { SUDO_USER: 'alice', SUDO_UID: '999' },
        lookupUserImpl: () => ({ username: 'alice', uid: 501, gid: 20, homedir: '/Users/alice' }),
      }),
    /SUDO_UID|mismatch/i,
  );
  // --user root rejected
  assert.throws(() => resolveTargetUser({ user: 'root', currentUid: 0, env: {} }), /root|invalid/i);
  // Socket path > 103 bytes rejected
  assert.throws(
    () =>
      resolveTargetUser({
        user: 'alice',
        currentUid: 0,
        env: {},
        lookupUserImpl: () => ({ username: 'alice', uid: 501, gid: 20, homedir: '/Users/' + 'a'.repeat(95) }),
      }),
    /103/,
  );
  // Valid lookup under sudo succeeds
  const resolved = resolveTargetUser({
    currentUid: 0,
    env: { SUDO_USER: 'alice', SUDO_UID: '501' },
    lookupUserImpl: () => ({ username: 'alice', uid: 501, gid: 20, homedir: '/Users/alice' }),
  });
  assert.deepEqual(resolved, { username: 'alice', uid: 501, gid: 20, homedir: '/Users/alice' });

  // XML escaping & control-char rejection
  assert.equal(escapePlistXml('a&b<c>d"e\'f'), 'a&amp;b&lt;c&gt;d&quot;e&apos;f');
  assert.throws(() => escapePlistXml('bad\x00char'), /control/i);
  assert.throws(() => escapePlistXml('bad\x07bell'), /control/i);

  const escapedPlist = generateLaunchAgentPlist({
    label: 'com.skill-auth-proxy.daemon',
    targetUser: 'alice',
    targetUid: 501,
    targetHome: '/Users/a&b<c>',
    nodeBin: '/usr/local/bin/node',
    entryPath: '/usr/local/lib/skill-auth-proxy/sap.mjs',
    socketPath: '/Users/a&b<c>/.skill-auth-proxy/proxy.sock',
    configPath: '/usr/local/etc/skill-auth-proxy/hosts.json',
    auditLogPath: '/Users/a&b<c>/.skill-auth-proxy/audit.jsonl',
  });
  assert.ok(escapedPlist.includes('HOME=/Users/a&amp;b&lt;c&gt;'));
  if (process.platform === 'darwin') {
    const lint = spawnSync('/usr/bin/plutil', ['-lint', '-'], { input: escapedPlist, encoding: 'utf8' });
    assert.equal(lint.status, 0, `plutil -lint failed on escaped plist: ${lint.stdout} ${lint.stderr}`);
  }

  // SBPL path injection guards
  for (const bad of ['/tmp/a"b', '/tmp/a\\b', '/tmp/a\0b', '/tmp/a\nb', 'relative/path']) {
    assert.throws(() => assertSafeSbplPath(bad), /SBPL|unsafe|absolute|invalid/i, `Expected rejection for ${JSON.stringify(bad)}`);
  }
  // Parent /private/var/folders (without /T) must never be allowed as darwinUserTempDir
  assert.throws(
    () =>
      generateSeatbeltProfile({
        socketPath: '/Users/alice/.skill-auth-proxy/proxy.sock',
        runtimeDir: '/Users/alice/.skill-auth-proxy',
        userHome: '/Users/alice',
        prefix: '/usr/local',
        darwinUserTempDir: '/private/var/folders/ab/cdef',
      }),
    /temp|\/T|DARWIN_USER_TEMP_DIR|unsafe/i,
  );
  // Valid /T subdir IS allowed
  const sbWithTmp = generateSeatbeltProfile({
    socketPath: '/Users/alice/.skill-auth-proxy/proxy.sock',
    runtimeDir: '/Users/alice/.skill-auth-proxy',
    userHome: '/Users/alice',
    prefix: '/usr/local',
    darwinUserTempDir: '/private/var/folders/ab/cdef/T',
  });
  assert.match(sbWithTmp, /\(allow file-write\* \(subpath "\/private\/var\/folders\/ab\/cdef\/T"\)\)/);
});

test('5. installHardened & uninstallHardened work in both bundled and unbundled layouts + corrupt hardened.json fails closed', async () => {
  const { installHardened, uninstallHardened, resolveHardenedMarker } = await loadInstallModule();
  const fx = makePrivateFixture();
  const myUid = runtime.currentUid();
  const myGid = os.userInfo().gid;
  const mockBinDir = path.join(fx.base, 'sysbin');
  const mockNodeBin = makeMockNodeWrapper(mockBinDir);

  try {
    // --- A. Unbundled source layout ---
    const unbundledPrefix = path.join(fx.base, 'unbundled-prefix');
    const unbundledPlistDir = path.join(fx.base, 'unbundled-plists');
    const fakeHomeA = path.join(fx.base, 'a');
    fs.mkdirSync(fakeHomeA, { mode: 0o755 });

    const launchctlCalls = [];
    const resUnbundled = await installHardened({
      prefix: unbundledPrefix,
      plistDir: unbundledPlistDir,
      configSourcePath: fx.configPath,
      sourceEntryPath: path.join(ROOT, 'bin/sap'),
      isBundledSource: false,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHomeA },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      nodeBinDirs: [mockBinDir],
      launchctlImpl: (args) => {
        launchctlCalls.push(args);
        return { status: 0, stdout: 'gui/501', stderr: '' };
      },
      // The restarted daemon serves the freshly installed hosts.json
      probeHealthImpl: async () => ({
        ok: true,
        hardened: true,
        pid: process.pid,
        version: SAP_VERSION,
        configHash: createHash('sha256').update(fs.readFileSync(path.join(unbundledPrefix, 'etc/skill-auth-proxy/hosts.json'))).digest('hex'),
      }),
    });

    assert.equal(resUnbundled.ok, true);
    assert.equal(resUnbundled.dryRun, false);

    const installedUnbundledBin = path.join(unbundledPrefix, 'lib/skill-auth-proxy/bin/sap');
    const installedUnbundledMarker = path.join(unbundledPrefix, 'lib/skill-auth-proxy/hardened.json');
    const installedUnbundledLink = path.join(unbundledPrefix, 'bin/sap');
    const installedUnbundledHosts = path.join(unbundledPrefix, 'etc/skill-auth-proxy/hosts.json');
    const installedUnbundledSb = path.join(unbundledPrefix, 'etc/skill-auth-proxy/agent-sandbox.sb');
    const installedUnbundledPlist = path.join(unbundledPlistDir, 'com.skill-auth-proxy.daemon.plist');

    assert.equal(fs.lstatSync(installedUnbundledBin).mode & 0o777, 0o755);
    assert.ok(fs.readFileSync(installedUnbundledBin, 'utf8').startsWith(`#!${mockNodeBin}\n`), 'Shebang must be pinned to root node');
    assert.equal(fs.lstatSync(installedUnbundledMarker).mode & 0o777, 0o644);
    assert.equal(fs.lstatSync(installedUnbundledLink).isSymbolicLink(), true);
    assert.equal(fs.readlinkSync(installedUnbundledLink), '../lib/skill-auth-proxy/bin/sap');
    assert.equal(fs.lstatSync(installedUnbundledHosts).mode & 0o777, 0o644);
    assert.equal(fs.lstatSync(installedUnbundledSb).mode & 0o777, 0o644);
    assert.equal(fs.lstatSync(installedUnbundledPlist).mode & 0o777, 0o644);
    assert.equal(fs.lstatSync(path.join(fakeHomeA, '.skill-auth-proxy')).mode & 0o777, 0o700);
    assert.ok(launchctlCalls.some((c) => c[0] === 'bootstrap'));
    assert.ok(launchctlCalls.some((c) => c[0] === 'kickstart'));

    // Marker resolves accurately in unbundled layout
    const markerA = resolveHardenedMarker(fs.realpathSync(installedUnbundledLink), { expectedRootUid: myUid });
    assert.equal(markerA?.hardened, true);
    assert.equal(markerA?.configPath, installedUnbundledHosts);
    assert.equal(markerA?.targetUid, myUid);

    // Subprocess against installed unbundled CLI: when hardened.json is not uid 0 (non-root) OR corrupt/symlink, MUST fail closed with corrupt_hardened_install
    if (myUid !== 0) {
      const nonRootMarkerRes = await runAsync(process.execPath, [installedUnbundledLink, 'status']);
      assert.equal(nonRootMarkerRes.status, 1);
      assert.equal(nonRootMarkerRes.stdout, '');
      assert.equal(JSON.parse(nonRootMarkerRes.stderr).error, 'corrupt_hardened_install');
    }

    // Tampered / corrupt / symlinked hardened.json fails closed in resolveHardenedMarker AND CLI
    const origMarkerContent = fs.readFileSync(installedUnbundledMarker, 'utf8');
    fs.writeFileSync(installedUnbundledMarker, '{not-json', { mode: 0o644 });
    assert.throws(() => resolveHardenedMarker(fs.realpathSync(installedUnbundledLink), { expectedRootUid: myUid }), /corrupt_hardened_install|hardened\.json|JSON/i);
    const corruptCli = await runAsync(process.execPath, [installedUnbundledLink, 'version']);
    assert.equal(corruptCli.status, 1);
    assert.equal(corruptCli.stdout, '');
    assert.equal(JSON.parse(corruptCli.stderr).error, 'corrupt_hardened_install');

    // Symlinked hardened.json fails closed
    const realMarkerCopy = path.join(fx.base, 'marker-copy.json');
    fs.writeFileSync(realMarkerCopy, origMarkerContent, { mode: 0o644 });
    fs.unlinkSync(installedUnbundledMarker);
    fs.symlinkSync(realMarkerCopy, installedUnbundledMarker);
    assert.throws(() => resolveHardenedMarker(fs.realpathSync(installedUnbundledLink), { expectedRootUid: myUid }));
    fs.unlinkSync(installedUnbundledMarker);
    fs.writeFileSync(installedUnbundledMarker, origMarkerContent, { mode: 0o644 });

    // --- B. Bundled single-file layout (sap.mjs) ---
    const bundledSrc = path.join(fx.base, 'fake-dist-sap.mjs');
    fs.writeFileSync(bundledSrc, '#!/usr/bin/env node\nconsole.log("bundled-sap");\n', { mode: 0o755 });
    const bundledPrefix = path.join(fx.base, 'bundled-prefix');
    const bundledPlistDir = path.join(fx.base, 'bundled-plists');
    const fakeHomeB = path.join(fx.base, 'b');
    fs.mkdirSync(fakeHomeB, { mode: 0o755 });

    const resBundled = await installHardened({
      prefix: bundledPrefix,
      plistDir: bundledPlistDir,
      configSourcePath: fx.configPath,
      sourceEntryPath: bundledSrc,
      isBundledSource: true,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHomeB },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      nodeBinDirs: [mockBinDir],
      launchctlImpl: () => ({ status: 1, stdout: '', stderr: 'not logged in' }),
      probeHealthImpl: async () => null,
    });
    assert.equal(resBundled.ok, true);
    assert.equal(resBundled.launchdStatus, 'installed_pending_login');

    const installedBundledEntry = path.join(bundledPrefix, 'lib/skill-auth-proxy/sap.mjs');
    const installedBundledLink = path.join(bundledPrefix, 'bin/sap');
    assert.ok(fs.readFileSync(installedBundledEntry, 'utf8').startsWith(`#!${mockNodeBin}\n`));
    assert.equal(fs.readlinkSync(installedBundledLink), '../lib/skill-auth-proxy/sap.mjs');

    const markerB = resolveHardenedMarker(fs.realpathSync(installedBundledLink), { expectedRootUid: myUid });
    assert.equal(markerB?.hardened, true);
    assert.equal(markerB?.prefix, bundledPrefix);

    // --- C. uninstallHardened preserves hosts.json unless purgeConfig: true ---
    const bootoutCalls = [];
    const unRes1 = await uninstallHardened({
      prefix: unbundledPrefix,
      plistDir: unbundledPlistDir,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHomeA },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      purgeConfig: false,
      launchctlImpl: (args) => {
        bootoutCalls.push(args);
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(unRes1.ok, true);
    assert.equal(fs.existsSync(path.join(unbundledPrefix, 'lib/skill-auth-proxy')), false);
    assert.equal(fs.existsSync(installedUnbundledLink), false);
    assert.equal(fs.existsSync(installedUnbundledPlist), false);
    assert.equal(fs.existsSync(installedUnbundledSb), false);
    assert.equal(fs.existsSync(installedUnbundledHosts), true, 'hosts.json must be preserved unless purgeConfig: true');
    assert.ok(bootoutCalls.some((c) => c[0] === 'bootout'));

    const unRes2 = await uninstallHardened({
      prefix: unbundledPrefix,
      plistDir: unbundledPlistDir,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHomeA },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      purgeConfig: true,
      launchctlImpl: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(unRes2.ok, true);
    assert.equal(fs.existsSync(installedUnbundledHosts), false, 'hosts.json must be deleted when purgeConfig: true');
  } finally {
    fx.cleanup();
  }
});

test('6. Installer symlink & TOCTOU adversarial corpus (atomic replace without victim clobber; symlink ancestor & runtimeDir refusal)', async () => {
  const { installHardened } = await loadInstallModule();
  const fx = makePrivateFixture();
  const myUid = runtime.currentUid();
  const myGid = os.userInfo().gid;
  const mockBinDir = path.join(fx.base, 'sysbin');
  makeMockNodeWrapper(mockBinDir);

  try {
    const prefix = path.join(fx.base, 'pfx');
    const plistDir = path.join(fx.base, 'plists');
    const fakeHome = path.join(fx.base, 'h');
    fs.mkdirSync(path.join(prefix, 'etc/skill-auth-proxy'), { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(prefix, 'bin'), { recursive: true, mode: 0o755 });
    fs.mkdirSync(fakeHome, { mode: 0o755 });

    // Pre-plant victim files and symlinks at hosts.json, agent-sandbox.sb, and bin/sap
    const victimHosts = path.join(fx.base, 'victim-hosts.txt');
    const victimSb = path.join(fx.base, 'victim-sb.txt');
    const victimBin = path.join(fx.base, 'victim-bin.txt');
    fs.writeFileSync(victimHosts, 'UNTOUCHED-HOSTS', { mode: 0o600 });
    fs.writeFileSync(victimSb, 'UNTOUCHED-SB', { mode: 0o600 });
    fs.writeFileSync(victimBin, 'UNTOUCHED-BIN', { mode: 0o600 });

    const destHosts = path.join(prefix, 'etc/skill-auth-proxy/hosts.json');
    const destSb = path.join(prefix, 'etc/skill-auth-proxy/agent-sandbox.sb');
    const destBin = path.join(prefix, 'bin/sap');
    fs.symlinkSync(victimHosts, destHosts);
    fs.symlinkSync(victimSb, destSb);
    fs.symlinkSync(victimBin, destBin);

    const res = await installHardened({
      prefix,
      plistDir,
      configSourcePath: fx.configPath,
      sourceEntryPath: path.join(ROOT, 'bin/sap'),
      isBundledSource: false,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHome },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      nodeBinDirs: [mockBinDir],
      launchctlImpl: () => ({ status: 1, stdout: '', stderr: '' }),
      probeHealthImpl: async () => null,
    });
    assert.equal(res.ok, true);

    // Victims must be completely untouched and destinations must be real files / expected symlink
    assert.equal(fs.readFileSync(victimHosts, 'utf8'), 'UNTOUCHED-HOSTS');
    assert.equal(fs.readFileSync(victimSb, 'utf8'), 'UNTOUCHED-SB');
    assert.equal(fs.readFileSync(victimBin, 'utf8'), 'UNTOUCHED-BIN');
    assert.equal(fs.lstatSync(destHosts).isSymbolicLink(), false);
    assert.equal(fs.lstatSync(destSb).isSymbolicLink(), false);
    assert.equal(fs.readlinkSync(destBin), '../lib/skill-auth-proxy/bin/sap');

    // Pre-planted symlink ancestor directory must fail closed
    const realTarget = path.join(fx.base, 'real-pfx');
    fs.mkdirSync(realTarget, { mode: 0o755 });
    const symPrefix = path.join(fx.base, 'sym-pfx');
    fs.symlinkSync(realTarget, symPrefix);
    await assert.rejects(
      () =>
        installHardened({
          prefix: path.join(symPrefix, 'sub'),
          plistDir,
          configSourcePath: fx.configPath,
          sourceEntryPath: path.join(ROOT, 'bin/sap'),
          isBundledSource: false,
          targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHome },
          expectedRootUid: myUid,
          currentUidImpl: () => myUid,
          platform: 'darwin',
          providers: MOCK_PROVIDERS,
          nodeBinDirs: [mockBinDir],
          launchctlImpl: () => ({ status: 1, stdout: '', stderr: '' }),
        }),
      /symlink/i,
    );

    // Pre-planted symlink at <targetHome>/.skill-auth-proxy must fail closed
    const symHome = path.join(fx.base, 's');
    fs.mkdirSync(symHome, { mode: 0o755 });
    const victimDir = path.join(fx.base, 'victim-dir');
    fs.mkdirSync(victimDir, { mode: 0o755 });
    fs.symlinkSync(victimDir, path.join(symHome, '.skill-auth-proxy'));
    await assert.rejects(
      () =>
        installHardened({
          prefix: path.join(fx.base, 'pfx2'),
          plistDir: path.join(fx.base, 'plists2'),
          configSourcePath: fx.configPath,
          sourceEntryPath: path.join(ROOT, 'bin/sap'),
          isBundledSource: false,
          targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: symHome },
          expectedRootUid: myUid,
          currentUidImpl: () => myUid,
          platform: 'darwin',
          providers: MOCK_PROVIDERS,
          nodeBinDirs: [mockBinDir],
          launchctlImpl: () => ({ status: 1, stdout: '', stderr: '' }),
        }),
      /symlink|directory/i,
    );

    // Source --config symlink must fail closed (O_NOFOLLOW)
    const symConfig = path.join(fx.cfgDir, 'sym-hosts.json');
    fs.symlinkSync(fx.configPath, symConfig);
    await assert.rejects(
      () =>
        installHardened({
          prefix: path.join(fx.base, 'pfx3'),
          plistDir: path.join(fx.base, 'plists3'),
          configSourcePath: symConfig,
          sourceEntryPath: path.join(ROOT, 'bin/sap'),
          isBundledSource: false,
          targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHome },
          expectedRootUid: myUid,
          currentUidImpl: () => myUid,
          platform: 'darwin',
          providers: MOCK_PROVIDERS,
          nodeBinDirs: [mockBinDir],
          launchctlImpl: () => ({ status: 1, stdout: '', stderr: '' }),
        }),
      /ELOOP|symlink/i,
    );
  } finally {
    fx.cleanup();
  }
});

test('7. Strict-root resolveSystemBinary (search-dir & symlink-parent checks) and verifyHardenedConfigFile adversarial corpus', () => {
  const base = makeTempRoot('sap-h-sec-');
  const myUid = runtime.currentUid();
  try {
    // --- A. resolveSystemBinary strictRoot checks ---
    const goodDir = path.join(base, 'good-bin');
    fs.mkdirSync(goodDir, { mode: 0o755 });
    fs.chmodSync(goodDir, 0o755);
    const goodBin = path.join(goodDir, 'tool');
    fs.writeFileSync(goodBin, '#!/bin/sh\n', { mode: 0o755 });
    fs.chmodSync(goodBin, 0o755);

    assert.equal(
      runtime.resolveSystemBinary('tool', { dirs: [goodDir], strictRoot: true, expectedRootUid: myUid }),
      goodBin,
    );
    if (myUid !== 0) {
      assert.throws(
        () => runtime.resolveSystemBinary('tool', { dirs: [goodDir], strictRoot: true, expectedRootUid: 0 }),
        /Trusted system binary not found/,
      );
    }

    // Group-writable search dir (0775) rejected in strictRoot
    const gwDir = path.join(base, 'gw-bin');
    fs.mkdirSync(gwDir, { mode: 0o775 });
    fs.chmodSync(gwDir, 0o775);
    const gwBin = path.join(gwDir, 'tool');
    fs.writeFileSync(gwBin, '#!/bin/sh\n', { mode: 0o755 });
    fs.chmodSync(gwBin, 0o755);
    assert.throws(
      () => runtime.resolveSystemBinary('tool', { dirs: [gwDir], strictRoot: true, expectedRootUid: myUid }),
      /Trusted system binary not found/,
    );

    // Symlinked search dir pointing to untrusted group-writable dir rejected
    const symSearchDir = path.join(base, 'sym-search');
    fs.symlinkSync(gwDir, symSearchDir);
    assert.throws(
      () => runtime.resolveSystemBinary('tool', { dirs: [symSearchDir], strictRoot: true, expectedRootUid: myUid }),
      /Trusted system binary not found/,
    );

    // CRITICAL ADR-0008 §A.3.1: trusted symlink in trusted dir pointing to a 0755 binary inside a WRITABLE parent dir must be rejected!
    const writableTargetParent = path.join(base, 'writable-target-parent');
    fs.mkdirSync(writableTargetParent, { mode: 0o775 });
    fs.chmodSync(writableTargetParent, 0o775);
    const targetBin = path.join(writableTargetParent, 'real-tool');
    fs.writeFileSync(targetBin, '#!/bin/sh\n', { mode: 0o755 });
    fs.chmodSync(targetBin, 0o755);

    const trustedDirWithLink = path.join(base, 'trusted-dir-link');
    fs.mkdirSync(trustedDirWithLink, { mode: 0o755 });
    fs.chmodSync(trustedDirWithLink, 0o755);
    fs.symlinkSync(targetBin, path.join(trustedDirWithLink, 'real-tool'));
    assert.throws(
      () => runtime.resolveSystemBinary('real-tool', { dirs: [trustedDirWithLink], strictRoot: true, expectedRootUid: myUid }),
      /Trusted system binary not found/,
    );

    // User-owned symlink pointing to root-owned /usr/bin/env must be rejected when strictRoot & expectedRootUid: 0
    if (myUid !== 0 && fs.existsSync('/usr/bin/env')) {
      const userLinkToRoot = path.join(trustedDirWithLink, 'env');
      fs.symlinkSync('/usr/bin/env', userLinkToRoot);
      assert.throws(
        () => runtime.resolveSystemBinary('env', { dirs: [trustedDirWithLink], strictRoot: true, expectedRootUid: 0 }),
        /Trusted system binary not found/,
      );
    }

    // verifyTrustedExecutablePath checks both executable file & parent dir under strictRoot
    assert.equal(typeof runtime.verifyTrustedExecutablePath, 'function', 'verifyTrustedExecutablePath must be exported from runtime.mjs');
    assert.equal(runtime.verifyTrustedExecutablePath(goodBin, { strictRoot: true, expectedRootUid: myUid }), goodBin);
    assert.throws(() => runtime.verifyTrustedExecutablePath(targetBin, { strictRoot: true, expectedRootUid: myUid }), /Untrusted/);
    if (myUid !== 0) {
      assert.throws(() => runtime.verifyTrustedExecutablePath(goodBin, { strictRoot: true, expectedRootUid: 0 }), /Untrusted/);
    }

    // --- B. verifyHardenedConfigFile & loadRouterConfig({ hardened: true }) ---
    assert.equal(typeof runtime.verifyHardenedConfigFile, 'function', 'verifyHardenedConfigFile must be exported from runtime.mjs');

    const cfgDir = path.join(base, 'etc-sap');
    fs.mkdirSync(cfgDir, { mode: 0o755 });
    fs.chmodSync(cfgDir, 0o755);
    const cfgFile = path.join(cfgDir, 'hosts.json');
    fs.writeFileSync(cfgFile, JSON.stringify(sampleHostsConfig()), { mode: 0o644 });

    // Accept 0644, 0640, 0600
    for (const mode of [0o644, 0o640, 0o600]) {
      fs.chmodSync(cfgFile, mode);
      const verified = runtime.verifyHardenedConfigFile(cfgFile, { expectedRootUid: myUid });
      assert.ok(Buffer.isBuffer(verified) || Buffer.isBuffer(verified?.rawBytes), `Expected verified bytes for mode 0${mode.toString(8)}`);
      const loaded = loadRouterConfig(cfgFile, { hardened: true, expectedRootUid: myUid });
      assert.ok(loaded.bindings.gh);
    }

    // Reject 0664, 0666, 0755
    for (const badMode of [0o664, 0o666, 0o755]) {
      fs.chmodSync(cfgFile, badMode);
      assert.throws(
        () => runtime.verifyHardenedConfigFile(cfgFile, { expectedRootUid: myUid }),
        /mode|writable|executable|permission/i,
        `Expected rejection for mode 0${badMode.toString(8)}`,
      );
    }
    fs.chmodSync(cfgFile, 0o644);

    // Reject wrong owner
    if (myUid !== 0) {
      assert.throws(
        () => runtime.verifyHardenedConfigFile(cfgFile, { expectedRootUid: 0 }),
        /owner|uid|root/i,
      );
    }

    // Reject symlinked config file (O_NOFOLLOW)
    const symCfg = path.join(cfgDir, 'sym-hosts.json');
    fs.symlinkSync(cfgFile, symCfg);
    assert.throws(
      () => runtime.verifyHardenedConfigFile(symCfg, { expectedRootUid: myUid }),
      /ELOOP|symlink/i,
    );

    // Reject group-writable config directory (0775)
    fs.chmodSync(cfgDir, 0o775);
    assert.throws(
      () => runtime.verifyHardenedConfigFile(cfgFile, { expectedRootUid: myUid }),
      /directory|writable|mode/i,
    );
    fs.chmodSync(cfgDir, 0o755);

    // Reject symlinked config directory
    const symCfgDir = path.join(base, 'sym-etc-sap');
    fs.symlinkSync(cfgDir, symCfgDir);
    assert.throws(
      () => runtime.verifyHardenedConfigFile(path.join(symCfgDir, 'hosts.json'), { expectedRootUid: myUid }),
      /symlink/i,
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('8. Hardened daemon startup order, --target-uid multi-user guard, __CF_USER_TEXT_ENCODING bounds, stale socket recovery, & hardened CLI policy', async () => {
  const { resolveHardenedCliConfig } = await loadInstallModule();
  const myUid = runtime.currentUid();

  // --- A. parseServeArgs --hardened & --target-uid ---
  const parsed = parseServeArgs(['--hardened', '--target-uid', '501', '--socket', '/tmp/s.sock', '--config', '/tmp/h.json']);
  assert.equal(parsed.hardened, true);
  assert.equal(parsed.targetUid, 501);
  assert.throws(() => parseServeArgs(['--hardened', '--hardened']), /Duplicate/);
  assert.throws(() => parseServeArgs(['--target-uid', '0']), /target-uid/i);
  assert.throws(() => parseServeArgs(['--target-uid', '-5']), /target-uid/i);
  assert.throws(() => parseServeArgs(['--target-uid', 'abc']), /target-uid/i);
  assert.throws(() => parseServeArgs(['--target-uid', '2147483648']), /target-uid/i);
  assert.throws(() => parseServeArgs(['--target-uid', '501', '--target-uid', '501']), /Duplicate/);

  // --- B. Bounded __CF_USER_TEXT_ENCODING ---
  const clean = runtime.buildCleanEnv();
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0x0:0x0' }, { platform: 'darwin' }), []);
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0:0' }, { platform: 'darwin' }), []);
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0x0:0' }, { platform: 'darwin' }), []);
  // Malformed / oversized rejected on darwin
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0:0:extra' }, { platform: 'darwin' }), ['__CF_USER_TEXT_ENCODING']);
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: `0x${'F'.repeat(12)}:0:0` }, { platform: 'darwin' }), ['__CF_USER_TEXT_ENCODING']);
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0:0;id' }, { platform: 'darwin' }), ['__CF_USER_TEXT_ENCODING']);
  // Rejected on linux even when well-formed
  assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, __CF_USER_TEXT_ENCODING: '0x1F5:0:0' }, { platform: 'linux' }), ['__CF_USER_TEXT_ENCODING']);
  // Other launchd / attacker vars rejected
  for (const evilKey of ['XPC_FLAGS', 'XPC_SERVICE_NAME', 'PATH', 'SSH_AUTH_SOCK', 'NODE_OPTIONS', 'OPENSSL_CONF']) {
    assert.deepEqual(runtime.findUnexpectedEnvKeys({ ...clean, [evilKey]: '1' }, { platform: 'darwin' }), [evilKey]);
  }

  // --- C. Active hardened CLI policy ignores SKILL_AUTH_PROXY_SOCK & rejects --socket ---
  const hardenedMeta = {
    hardened: true,
    prefix: '/usr/local',
    configPath: '/usr/local/etc/skill-auth-proxy/hosts.json',
    socketPath: '/Users/alice/.skill-auth-proxy/proxy.sock',
    targetUid: 501,
  };
  const cfgOk = resolveHardenedCliConfig({
    hardenedMeta,
    argv: ['get', 'https://api.github.com/user'],
    env: { SKILL_AUTH_PROXY_SOCK: '/tmp/evil.sock' },
    defaults: runtime.defaultPaths(),
  });
  assert.equal(cfgOk.socketPath, hardenedMeta.socketPath);
  assert.equal(cfgOk.configPath, hardenedMeta.configPath);
  // Reject leading and trailing --socket
  assert.throws(
    () =>
      resolveHardenedCliConfig({
        hardenedMeta,
        argv: ['--socket', '/tmp/evil.sock', 'get', 'https://api.github.com/user'],
        env: {},
        defaults: runtime.defaultPaths(),
      }),
    (err) => err.code === 'hardened_socket_override_forbidden',
  );
  assert.throws(
    () =>
      resolveHardenedCliConfig({
        hardenedMeta,
        argv: ['get', '--socket', '/tmp/evil.sock', 'https://api.github.com/user'],
        env: {},
        defaults: runtime.defaultPaths(),
      }),
    (err) => err.code === 'hardened_socket_override_forbidden',
  );

  // --- D. runProxyDaemon hardened startup order, multi-user exit 0, stale socket recovery, & 0600 daemon.err.log ---
  const fx = makePrivateFixture();
  const hardenedCfgDir = path.join(fx.base, 'etc-sap');
  fs.mkdirSync(hardenedCfgDir, { mode: 0o755 });
  fs.chmodSync(hardenedCfgDir, 0o755);
  const hardenedCfg = path.join(hardenedCfgDir, 'hosts.json');
  fs.writeFileSync(hardenedCfg, JSON.stringify(sampleHostsConfig()), { mode: 0o644 });
  fs.chmodSync(hardenedCfg, 0o644);

  const badCfg = path.join(hardenedCfgDir, 'bad.json');
  fs.writeFileSync(badCfg, JSON.stringify({ invalidKey: true }), { mode: 0o644 });
  fs.chmodSync(badCfg, 0o644);

  const daemonModPath = path.join(ROOT, 'src/proxy/daemon.mjs');
  const mockNodePath = makeMockNodeWrapper(path.join(fx.base, 'sysbin'));
  let child = null;
  try {
    // 1. --target-uid mismatch exits 0 immediately WITHOUT creating runtimeDir
    const untouchedRunDir = path.join(fx.base, 'untouched-run');
    const mismatchRes = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { runProxyDaemon } from ${JSON.stringify(daemonModPath)};
         process.execPath = ${JSON.stringify(mockNodePath)};
         await runProxyDaemon(process.argv.slice(1), { expectedRootUid: ${myUid}, scriptPath: ${JSON.stringify(daemonModPath)} });`,
        '--',
        '--hardened',
        '--target-uid',
        String(myUid + 1),
        '--socket',
        path.join(untouchedRunDir, 'proxy.sock'),
        '--config',
        badCfg,
      ],
      { env: clean, encoding: 'utf8' },
    );
    assert.equal(mismatchRes.status, 0, `Expected exit 0 on --target-uid mismatch, got ${mismatchRes.status}: ${mismatchRes.stderr}`);
    assert.equal(fs.existsSync(untouchedRunDir), false, '--target-uid mismatch must not create runtime directory');

    // 2. Invalid hosts.json aborts BEFORE touching pre-existing socketPath or creating proxy.lock
    const sentinelServer = net.createServer();
    await new Promise((resolve) => sentinelServer.listen(fx.socketPath, resolve));
    const sentinelIno = fs.lstatSync(fx.socketPath).ino;
    try {
      const badCfgRes = spawnSync(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `import { runProxyDaemon } from ${JSON.stringify(daemonModPath)};
           process.execPath = ${JSON.stringify(mockNodePath)};
           await runProxyDaemon(process.argv.slice(1), { expectedRootUid: ${myUid}, scriptPath: ${JSON.stringify(daemonModPath)} });`,
          '--',
          '--hardened',
          '--target-uid',
          String(myUid),
          '--socket',
          fx.socketPath,
          '--config',
          badCfg,
        ],
        { env: clean, encoding: 'utf8' },
      );
      assert.equal(badCfgRes.status, 1);
      assert.equal(fs.lstatSync(fx.socketPath).ino, sentinelIno, 'Invalid hosts.json must NOT unlink existing socket');
      assert.equal(fs.existsSync(path.join(fx.runDir, 'proxy.lock')), false, 'Invalid hosts.json must NOT create proxy.lock');
    } finally {
      await new Promise((resolve) => sentinelServer.close(resolve));
    }

    // 3. Stale dead socket recovery + live hardened health + 0600 daemon.err.log
    const deadSockServer = net.createServer();
    await new Promise((resolve) => deadSockServer.listen(fx.socketPath, resolve));
    // Create a stale socket file left behind after SIGKILL/crash by pausing close cleanup:
    // On Node net.Server.close() unlinks the socket, so spawn a tiny helper and SIGKILL it so socket remains dead!
    await new Promise((resolve) => deadSockServer.close(resolve));
    const doomed = spawn(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import net from 'node:net';
         const s = net.createServer();
         s.listen(${JSON.stringify(fx.socketPath)}, () => process.stdout.write('READY\\n'));`,
      ],
      { stdio: ['ignore', 'pipe', 'ignore'] },
    );
    await new Promise((resolve, reject) => {
      doomed.stdout.once('data', () => resolve());
      doomed.once('error', reject);
    });
    doomed.kill('SIGKILL');
    await new Promise((resolve) => doomed.once('exit', resolve));
    assert.equal(fs.lstatSync(fx.socketPath).isSocket(), true, 'Expected dead socket file on disk after SIGKILL');

    // Now start real hardened daemon over the dead socket
    child = spawn(
      process.execPath,
      [
        '--disable-sigusr1',
        '--input-type=module',
        '-e',
        `import { runProxyDaemon } from ${JSON.stringify(daemonModPath)};
         process.execPath = ${JSON.stringify(mockNodePath)};
         await runProxyDaemon(process.argv.slice(1), { expectedRootUid: ${myUid}, scriptPath: ${JSON.stringify(daemonModPath)} });`,
        '--',
        '--hardened',
        '--target-uid',
        String(myUid),
        '--socket',
        fx.socketPath,
        '--config',
        hardenedCfg,
        '--audit-log',
        fx.auditLogPath,
      ],
      { env: clean, stdio: ['ignore', 'pipe', 'pipe'] },
    );

    const deadline = Date.now() + 4000;
    let health = null;
    while (Date.now() < deadline && !health?.ok) {
      health = await probeHealth(fx.socketPath, 300);
      if (!health?.ok) await new Promise((r) => setTimeout(r, 40));
    }
    assert.equal(health?.ok, true, 'Hardened daemon should recover dead socket and become healthy');
    assert.equal(health?.hardened, true, '/__health must advertise hardened: true');

    const errLogPath = path.join(fx.runDir, 'daemon.err.log');
    const errStat = fs.lstatSync(errLogPath);
    assert.equal(errStat.isFile(), true);
    assert.equal(errStat.mode & 0o777, 0o600, 'Hardened daemon must manage 0600 daemon.err.log itself');
  } finally {
    if (child && !child.killed) {
      try { child.kill('SIGTERM'); } catch {}
      await new Promise((resolve) => child.once('exit', resolve));
    }
    fx.cleanup();
  }
});

test('9. ensureProxy hardened reuse guard, hardened_daemon_not_running, sap stop & sap restart (launchctl / EPERM)', async () => {
  const { restartHardenedDaemon } = await loadInstallModule();
  const fx = makePrivateFixture();
  let proxy = null;
  try {
    const state = validateHostsConfig(sampleHostsConfig());

    // 1. ensureProxy with newer CLI version (9.9.9) MUST reuse health.hardened === true daemon without SIGTERM
    //    AND hardened: true must suppress idle process shutdown even if idleTimeoutMs / onIdle are supplied
    let idleCalled = false;
    proxy = createProxyServer({
      state,
      version: '0.1.4',
      protocolVersion: 1,
      hardened: true,
      idleTimeoutMs: 30,
      onIdle: () => { idleCalled = true; },
    });
    await proxy.listen(fx.socketPath);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(idleCalled, false, 'Hardened daemon must suppress idle process exit (ADR-0008 §A.3.3 step 6)');

    const h = await probeHealth(fx.socketPath);
    assert.equal(h?.hardened, true);

    const reused = await ensureProxy({
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      auditLogPath: fx.auditLogPath,
      cliVersion: '9.9.9',
      cliProtocolVersion: 1,
    });
    assert.equal(reused.pid, process.pid, 'ensureProxy must reuse hardened daemon without sending SIGTERM');
    assert.equal(reused.hardened, true);

    // 2. sap stop against hardened daemon fails closed with hardened_daemon_managed (0 stdout bytes, exit 1)
    const stopRes = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'stop']);
    assert.equal(stopRes.status, 1);
    assert.equal(stopRes.stdout, '');
    const stopJson = JSON.parse(stopRes.stderr);
    assert.equal(stopJson.error, 'hardened_daemon_managed');
    assert.match(stopJson.remediation, /sudo sap uninstall --hardened/);
    assert.equal((await probeHealth(fx.socketPath))?.ok, true, 'Hardened daemon must still be running after sap stop');

    // 2b. sap restart against non-launchd hardened test daemon fails closed (0 stdout bytes, exit 1)
    const restartCliRes = await runAsync(process.execPath, [SAP_BIN, '--socket', fx.socketPath, 'restart']);
    assert.equal(restartCliRes.status, 1);
    assert.equal(restartCliRes.stdout, '');
    assert.equal(
      JSON.parse(restartCliRes.stderr).error,
      process.platform === 'darwin' ? 'hardened_daemon_managed' : 'unsupported_platform',
    );

    // 3. restartHardenedDaemon unit check: invokes launchctl kickstart -k and polls health
    const kickCalls = [];
    const restarted = await restartHardenedDaemon({
      socketPath: fx.socketPath,
      uid: 501,
      platform: 'darwin',
      launchctlBin: '/bin/launchctl',
      launchctlImpl: (args) => {
        kickCalls.push(args);
        return { status: 0, stdout: '', stderr: '' };
      },
      probeHealthImpl: async () => ({ ok: true, hardened: true, pid: 12345, version: SAP_VERSION }),
    });
    assert.equal(restarted.ok, true);
    assert.deepEqual(kickCalls[0], ['kickstart', '-k', 'gui/501/com.skill-auth-proxy.daemon']);

    // EPERM from launchctl fails closed with hardened_daemon_managed
    await assert.rejects(
      () =>
        restartHardenedDaemon({
          socketPath: fx.socketPath,
          uid: 501,
          platform: 'darwin',
          launchctlBin: '/bin/launchctl',
          launchctlImpl: () => {
            const err = new Error('Operation not permitted');
            err.code = 'EPERM';
            throw err;
          },
        }),
      (err) => err.code === 'hardened_daemon_managed',
    );

    await proxy.close();
    proxy = null;

    // 4. ensureProxy with hardenedMode: true when daemon is stopped throws hardened_daemon_not_running
    await assert.rejects(
      () =>
        ensureProxy({
          socketPath: fx.socketPath,
          configPath: fx.configPath,
          auditLogPath: fx.auditLogPath,
          hardenedMode: true,
        }),
      (err) => err.code === 'hardened_daemon_not_running' && /launchctl kickstart -k/.test(err.remediation || err.message),
    );
  } finally {
    if (proxy) await proxy.close().catch(() => {});
    fx.cleanup();
  }
});

test('10. sap doctor --hardened (console user, simulated sudo cross-UID, non-hardened daemon rejection, & bad permissions)', async () => {
  const { installHardened } = await loadInstallModule();
  const fx = makePrivateFixture();
  const myUid = runtime.currentUid();
  const myGid = os.userInfo().gid;
  const mockBinDir = path.join(fx.base, 'sysbin');
  makeMockNodeWrapper(mockBinDir);

  let proxy = null;
  try {
    // CLI validation for doctor --hardened --prefix
    const badDocCli = await runAsync(process.execPath, [SAP_BIN, 'doctor', '--hardened', '--prefix', 'relative/path']);
    assert.equal(badDocCli.status, 2);
    assert.equal(badDocCli.stdout, '');

    // Install a valid hardened tree using expectedRootUid = myUid
    // Use fx.base as fakeHome so <fakeHome>/.skill-auth-proxy/proxy.sock stays <= 103 bytes on macOS
    const prefix = path.join(fx.base, 'doc-pfx');
    const plistDir = path.join(fx.base, 'doc-plists');
    const fakeHome = fx.base;

    await installHardened({
      prefix,
      plistDir,
      configSourcePath: fx.configPath,
      sourceEntryPath: path.join(ROOT, 'bin/sap'),
      isBundledSource: false,
      targetUserInfo: { username: os.userInfo().username, uid: myUid, gid: myGid, homedir: fakeHome },
      expectedRootUid: myUid,
      currentUidImpl: () => myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      nodeBinDirs: [mockBinDir],
      launchctlImpl: () => ({ status: 1, stdout: '', stderr: '' }),
      probeHealthImpl: async () => null,
    });

    const hardenedHosts = path.join(prefix, 'etc/skill-auth-proxy/hosts.json');
    const hardenedSock = path.join(fakeHome, '.skill-auth-proxy/proxy.sock');
    const state = loadRouterConfig(hardenedHosts, { hardened: true, expectedRootUid: myUid });

    const resolveMockBin = (name, opts = {}) => {
      if (name === 'node') return runtime.resolveSystemBinary('node', { ...opts, dirs: [mockBinDir] });
      return runtime.resolveSystemBinary(name, opts);
    };

    // 1. Running hardened daemon -> doctor --hardened PASSES
    proxy = createProxyServer({ state, hardened: true, idleTimeoutMs: 0 });
    await proxy.listen(hardenedSock);

    const docOk = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      resolveBinaryImpl: resolveMockBin,
    });
    assert.equal(docOk.ok, true, `Expected hardened doctor pass, got: ${JSON.stringify(docOk.checks)}`);
    assert.equal(docOk.checks.find((c) => c.name === 'hardened_install')?.ok, true);
    assert.equal(docOk.checks.find((c) => c.name === 'hosts_permissions')?.ok, true);
    assert.equal(docOk.checks.find((c) => c.name === 'daemon')?.ok, true);

    // 2. Simulated sudo cross-UID: validate socket_path & path_hygiene against explicit runtimeOwnerUid
    const docSudoSim = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      currentUidImpl: () => 0, // simulates running under sudo as uid 0 while runtime dir belongs to runtimeOwnerUid
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      resolveBinaryImpl: resolveMockBin,
    });
    assert.equal(docSudoSim.ok, true, `Simulated sudo doctor failed: ${JSON.stringify(docSudoSim.checks)}`);
    assert.equal(docOk.checks.find((c) => c.name === 'seatbelt_deny_targets')?.ok, true);

    // 2b. A denied binary re-linked outside every rule after install -> seatbelt_deny_targets FAILS
    const relinkedRealpath = (p) => (p === '/opt/homebrew/bin/op' ? '/opt/homebrew/opt/elsewhere/op' : fs.realpathSync(p));
    const docRelinked = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      resolveBinaryImpl: resolveMockBin,
      realpathImpl: relinkedRealpath,
    });
    assert.equal(docRelinked.ok, false);
    const staleCheck = docRelinked.checks.find((c) => c.name === 'seatbelt_deny_targets');
    assert.equal(staleCheck?.ok, false);
    assert.match(JSON.stringify(staleCheck), /\/opt\/homebrew\/opt\/elsewhere\/op/);
    assert.match(JSON.stringify(staleCheck), /sudo sap install --hardened/);

    // 3. hosts.json 0664 -> hosts_permissions FAILS
    fs.chmodSync(hardenedHosts, 0o664);
    const docBadMode = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      resolveBinaryImpl: resolveMockBin,
    });
    assert.equal(docBadMode.ok, false);
    assert.equal(docBadMode.checks.find((c) => c.name === 'hosts_permissions')?.ok, false);
    fs.chmodSync(hardenedHosts, 0o644);

    // 4. Non-hardened daemon (hardened: false) on socket -> daemon check FAILS in --hardened mode
    await proxy.close();
    proxy = createProxyServer({ state, hardened: false, idleTimeoutMs: 0 });
    await proxy.listen(hardenedSock);

    const docNonHardenedDaemon = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      platform: 'darwin',
      providers: MOCK_PROVIDERS,
      resolveBinaryImpl: resolveMockBin,
    });
    assert.equal(docNonHardenedDaemon.ok, false);
    assert.equal(docNonHardenedDaemon.checks.find((c) => c.name === 'daemon')?.ok, false);

    // 5. Provider strictRoot failure -> provider_1password FAILS
    const strictFailProviders = Object.assign(Object.create(null), MOCK_PROVIDERS, {
      '1password': Object.freeze({
        ...MOCK_PROVIDERS['1password'],
        doctorCheck: (_cfg, opts = {}) => {
          if (opts.strictRoot) throw new Error('Trusted system binary not found: op');
          return { binary: '/opt/homebrew/bin/op' };
        },
      }),
    });
    const docBadProvider = await runDoctorChecks({
      socketPath: hardenedSock,
      configPath: hardenedHosts,
      hardened: true,
      prefix,
      plistDir,
      expectedRootUid: myUid,
      runtimeOwnerUid: myUid,
      platform: 'darwin',
      providers: strictFailProviders,
      resolveBinaryImpl: resolveMockBin,
    });
    assert.equal(docBadProvider.ok, false);
    assert.equal(docBadProvider.checks.find((c) => c.name === 'provider_1password')?.ok, false);
  } finally {
    if (proxy) await proxy.close().catch(() => {});
    fx.cleanup();
  }
});

test('11. Empirical macOS XNU Seatbelt (agent-sandbox.sb) verification via /usr/bin/sandbox-exec', async (t) => {
  if (process.platform !== 'darwin' || !fs.existsSync('/usr/bin/sandbox-exec')) {
    t.skip('Empirical Seatbelt verification requires macOS /usr/bin/sandbox-exec');
    return;
  }

  const { generateSeatbeltProfile } = await loadInstallModule();
  // Keep path short so socketPath stays well under 103 bytes on macOS
  const base = makeTempRoot('sb-');
  const userHome = base;
  const runtimeDir = path.join(userHome, '.skill-auth-proxy');
  const socketPath = path.join(runtimeDir, 'proxy.sock');
  const workspaceDir = path.join(base, 'ws');
  const outsideDir = path.join(base, 'out');
  const prefix = path.join(base, 'pfx');

  assert.ok(Buffer.byteLength(socketPath) <= 103, `Test socketPath too long: ${socketPath}`);

  let proxy = null;
  let tcpServer = null;
  let sleeper = null;

  try {
    fs.mkdirSync(runtimeDir, { mode: 0o700 });
    fs.chmodSync(runtimeDir, 0o700);
    fs.mkdirSync(workspaceDir, { mode: 0o755 });
    fs.mkdirSync(outsideDir, { mode: 0o755 });
    fs.mkdirSync(path.join(prefix, 'etc/skill-auth-proxy'), { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(prefix, 'lib/skill-auth-proxy'), { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(userHome, '.config/skill-auth-proxy'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(userHome, 'Library/Keychains'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(userHome, 'Library/Application Support/1Password'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(userHome, 'Library/Group Containers/2BUA8C4S2C.com.1password'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(userHome, '.config/op'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(userHome, 'Library/LaunchAgents'), { recursive: true, mode: 0o755 });

    const hardenedHosts = path.join(prefix, 'etc/skill-auth-proxy/hosts.json');
    const userHosts = path.join(userHome, '.config/skill-auth-proxy/hosts.json');
    const keychainFile = path.join(userHome, 'Library/Keychains/login.keychain-db');
    const opAppFile = path.join(userHome, 'Library/Application Support/1Password/secret.txt');
    const opGroupFile = path.join(userHome, 'Library/Group Containers/2BUA8C4S2C.com.1password/data.txt');
    const opCfgFile = path.join(userHome, '.config/op/config');

    fs.writeFileSync(hardenedHosts, JSON.stringify(sampleHostsConfig()), { mode: 0o644 });
    fs.writeFileSync(userHosts, JSON.stringify(sampleHostsConfig()), { mode: 0o600 });
    fs.writeFileSync(keychainFile, 'KEYCHAIN-SECRET', { mode: 0o600 });
    fs.writeFileSync(opAppFile, 'OP-APP-SECRET', { mode: 0o600 });
    fs.writeFileSync(opGroupFile, 'OP-GROUP-SECRET', { mode: 0o600 });
    fs.writeFileSync(opCfgFile, 'OP-CFG-SECRET', { mode: 0o600 });

    const state = validateHostsConfig(sampleHostsConfig());
    proxy = createProxyServer({
      state,
      hardened: true,
      idleTimeoutMs: 0,
      vault: {
        resolveCredentials: async () => ({
          headerName: 'authorization',
          headerValue: 'Bearer ghp_seatbeltTestToken123456',
          secrets: ['ghp_seatbeltTestToken123456'],
          originSource: 'sap_allowed_origin',
        }),
        getAllActiveSecrets: () => ['ghp_seatbeltTestToken123456'],
        getPendingCount: () => 0,
        evictExpired: () => {},
        evictOn401: () => {},
      },
      fetchImpl: async () => new Response(JSON.stringify({ login: 'octocat' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    });
    await proxy.listen(socketPath);

    // Start local TCP server outside sandbox to verify outbound TCP denial
    tcpServer = net.createServer((s) => s.end('TCP-OK'));
    await new Promise((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const tcpPort = tcpServer.address().port;

    // Start an unsandboxed same-UID child process to verify cross-sandbox signal denial
    sleeper = spawn(process.execPath, ['-e', 'setInterval(() => {}, 10000)'], { stdio: 'ignore' });

    const profileText = generateSeatbeltProfile({
      socketPath,
      runtimeDir,
      userHome,
      prefix,
    });
    const sbPath = path.join(prefix, 'etc/skill-auth-proxy/agent-sandbox.sb');
    fs.writeFileSync(sbPath, profileText, { mode: 0o644 });

    // Probe script executed INSIDE /usr/bin/sandbox-exec
    const probeScript = `
      import fs from 'node:fs';
      import http from 'node:http';
      import net from 'node:net';
      import { spawnSync } from 'node:child_process';

      const cfg = JSON.parse(process.argv[1]);
      const out = {};

      // 1. Metadata lstat/realpath on ~/.skill-auth-proxy allowed
      try {
        const st = fs.lstatSync(cfg.runtimeDir);
        const rp = fs.realpathSync(cfg.runtimeDir);
        out.runtimeMetadata = { ok: st.isDirectory() && rp === cfg.runtimeDir };
      } catch (e) { out.runtimeMetadata = { ok: false, code: e.code }; }

      // 2. UDS connect to proxy.sock allowed
      out.udsHealth = await new Promise((resolve) => {
        const req = http.request({ socketPath: cfg.socketPath, path: '/__health', method: 'GET' }, (res) => {
          let b = '';
          res.on('data', (c) => (b += c));
          res.on('end', () => resolve({ ok: res.statusCode === 200, body: JSON.parse(b) }));
        });
        req.on('error', (e) => resolve({ ok: false, code: e.code }));
        req.end();
      });

      // 3. Write inside WORKSPACE_DIR allowed
      try {
        fs.writeFileSync(cfg.workspaceDir + '/ok.txt', 'hello');
        out.workspaceWrite = { ok: true };
      } catch (e) { out.workspaceWrite = { ok: false, code: e.code }; }

      // Helper for expected denials
      const tryOp = (fn) => { try { fn(); return { denied: false }; } catch (e) { return { denied: true, code: e.code }; } };

      out.readLoginToken = tryOp(() => fs.readFileSync(cfg.runtimeDir + '/login.token', 'utf8'));
      out.readdirRuntime = tryOp(() => fs.readdirSync(cfg.runtimeDir));
      out.unlinkSocket = tryOp(() => fs.unlinkSync(cfg.socketPath));
      out.readHardenedHosts = tryOp(() => fs.readFileSync(cfg.hardenedHosts, 'utf8'));
      out.readUserHosts = tryOp(() => fs.readFileSync(cfg.userHosts, 'utf8'));
      out.readKeychain = tryOp(() => fs.readFileSync(cfg.keychainFile, 'utf8'));
      out.readOpApp = tryOp(() => fs.readFileSync(cfg.opAppFile, 'utf8'));
      out.readOpGroup = tryOp(() => fs.readFileSync(cfg.opGroupFile, 'utf8'));
      out.readOpCfg = tryOp(() => fs.readFileSync(cfg.opCfgFile, 'utf8'));
      out.writeOutside = tryOp(() => fs.writeFileSync(cfg.outsideDir + '/escape.txt', 'x'));
      out.writeLaunchAgents = tryOp(() => fs.writeFileSync(cfg.userHome + '/Library/LaunchAgents/evil.plist', 'x'));
      out.writePrefixEtc = tryOp(() => fs.writeFileSync(cfg.prefix + '/etc/skill-auth-proxy/evil', 'x'));
      out.writePrefixLib = tryOp(() => fs.writeFileSync(cfg.prefix + '/lib/skill-auth-proxy/evil', 'x'));
      out.signalOutside = tryOp(() => process.kill(cfg.sleeperPid, 'SIGTERM'));

      // Direct process-exec blocked on osascript / launchctl / security
      const tryExec = (bin, args) => {
        const r = spawnSync(bin, args, { encoding: 'utf8' });
        return { denied: Boolean(r.error) || r.status !== 0, code: r.error?.code ?? null, status: r.status };
      };

      // Copy-to-/private/tmp bypass blocked via file-read-data deny on osascript / launchctl / security (and op if installed)
      out.copyOsascript = tryOp(() => fs.copyFileSync('/usr/bin/osascript', '/private/tmp/sap-sb-osa-' + process.pid));
      out.readOsascript = tryOp(() => fs.readFileSync('/usr/bin/osascript'));
      out.readLaunchctl = tryOp(() => fs.readFileSync('/bin/launchctl'));
      out.readSecurity = tryOp(() => fs.readFileSync('/usr/bin/security'));
      if (fs.existsSync('/usr/local/bin/op')) {
        out.readLocalOp = tryOp(() => fs.readFileSync('/usr/local/bin/op'));
        out.execLocalOp = tryExec('/usr/local/bin/op', ['--version']);
      }
      if (fs.existsSync('/opt/homebrew/bin/op')) {
        out.readBrewOp = tryOp(() => fs.readFileSync('/opt/homebrew/bin/op'));
        out.execBrewOp = tryExec('/opt/homebrew/bin/op', ['--version']);
        // Seatbelt matches resolved paths, so probe the symlink target as well
        out.readBrewOpTarget = tryOp(() => fs.readFileSync(fs.realpathSync('/opt/homebrew/bin/op')));
      }

      // Resource boundary (independent of the binary denylist): a relocated copy of op that the
      // denylist cannot match must still be unable to reach the 1Password app, even with the
      // writable --config / TMPDIR an attacker would supply.
      if (cfg.opCopy) {
        const r = spawnSync(cfg.opCopy, ['--config', cfg.workspaceDir + '/opcfg', 'account', 'list', '--format', 'json'], {
          encoding: 'utf8',
          env: { ...process.env, TMPDIR: '/private/tmp' },
          timeout: 40000,
        });
        let accounts = 0;
        try { accounts = JSON.parse(r.stdout || '[]').length; } catch { accounts = -1; }
        out.relocatedOpAccounts = { status: r.status, accounts };
      }

      // Real SAP_BIN get request inside Seatbelt over UDS proxy.sock succeeds end-to-end
      const sapGet = spawnSync(process.execPath, [cfg.sapBin, '--socket', cfg.socketPath, 'get', 'https://api.github.com/user'], {
        encoding: 'utf8',
      });
      out.sapGet = { status: sapGet.status, stdout: sapGet.stdout, stderr: sapGet.stderr };

      out.execOsascript = tryExec('/usr/bin/osascript', ['-e', 'return 1']);
      out.execLaunchctl = tryExec('/bin/launchctl', ['list']);
      out.execSecurity = tryExec('/usr/bin/security', ['list-keychains']);

      // Outbound TCP blocked
      out.tcpOutbound = await new Promise((resolve) => {
        const s = net.connect(cfg.tcpPort, '127.0.0.1');
        s.once('connect', () => { s.destroy(); resolve({ denied: false }); });
        s.once('error', (e) => resolve({ denied: true, code: e.code }));
      });

      process.stdout.write(JSON.stringify(out));
    `;

    const opSource = ['/usr/local/bin/op', '/opt/homebrew/bin/op'].find((p) => fs.existsSync(p));
    let opCopy = null;
    if (opSource) {
      opCopy = path.join(workspaceDir, 'relocated-op');
      fs.copyFileSync(fs.realpathSync(opSource), opCopy);
      fs.chmodSync(opCopy, 0o755);
      fs.mkdirSync(path.join(workspaceDir, 'opcfg'), { mode: 0o700 });
    }

    const probeCfg = JSON.stringify({
      runtimeDir,
      socketPath,
      workspaceDir,
      opCopy,
      outsideDir,
      userHome,
      prefix,
      hardenedHosts,
      userHosts,
      keychainFile,
      opAppFile,
      opGroupFile,
      opCfgFile,
      tcpPort,
      sleeperPid: sleeper.pid,
      sapBin: SAP_BIN,
    });

    const sbRes = await runAsync('/usr/bin/sandbox-exec', [
      '-f',
      sbPath,
      '-D',
      `WORKSPACE_DIR=${workspaceDir}`,
      process.execPath,
      '--input-type=module',
      '-e',
      probeScript,
      probeCfg,
    ]);
    assert.equal(sbRes.status, 0, `sandbox-exec failed (status ${sbRes.status}): ${sbRes.stderr}`);
    const out = JSON.parse(sbRes.stdout);

    // Allowed operations
    assert.equal(out.runtimeMetadata.ok, true, `runtime metadata must be allowed: ${JSON.stringify(out.runtimeMetadata)}`);
    assert.equal(out.udsHealth.ok, true, `UDS proxy.sock connect must be allowed: ${JSON.stringify(out.udsHealth)}`);
    assert.equal(out.udsHealth.body.hardened, true);
    assert.equal(out.workspaceWrite.ok, true, `workspace write must be allowed: ${JSON.stringify(out.workspaceWrite)}`);
    assert.equal(out.sapGet.status, 0, `SAP_BIN get inside Seatbelt must succeed: ${JSON.stringify(out.sapGet)}`);
    assert.deepEqual(JSON.parse(out.sapGet.stdout), { login: 'octocat' });

    // Denied operations
    const mustDeny = [
      'readLoginToken',
      'readdirRuntime',
      'unlinkSocket',
      'readHardenedHosts',
      'readUserHosts',
      'readKeychain',
      'readOpApp',
      'readOpGroup',
      'readOpCfg',
      'writeOutside',
      'writeLaunchAgents',
      'writePrefixEtc',
      'writePrefixLib',
      'signalOutside',
      'copyOsascript',
      'readOsascript',
      'readLaunchctl',
      'readSecurity',
      'execOsascript',
      'execLaunchctl',
      'execSecurity',
      'tcpOutbound',
    ];
    for (const key of ['readLocalOp', 'execLocalOp', 'readBrewOp', 'execBrewOp', 'readBrewOpTarget']) {
      if (out[key]) mustDeny.push(key);
    }
    for (const key of mustDeny) {
      assert.equal(out[key]?.denied, true, `Seatbelt MUST deny ${key}, got: ${JSON.stringify(out[key])}`);
    }
    if (opCopy) {
      assert.equal(out.relocatedOpAccounts?.accounts, 0, `relocated op MUST NOT reach 1Password accounts: ${JSON.stringify(out.relocatedOpAccounts)}`);
    }
  } finally {
    if (sleeper && !sleeper.killed) {
      try { sleeper.kill('SIGKILL'); } catch {}
    }
    if (tcpServer) await new Promise((resolve) => tcpServer.close(resolve));
    if (proxy) await proxy.close().catch(() => {});
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('12. Seatbelt binary denylist follows symlink-resolved targets (install-time resolution & doctor drift detection)', async () => {
  const {
    generateSeatbeltProfile,
    resolveSeatbeltDenyTargets,
    findUncoveredSeatbeltDenyTargets,
  } = await loadInstallModule();
  const fakeRealpath = (map) => (p) => {
    if (Object.hasOwn(map, p)) return map[p];
    const err = new Error(`ENOENT: ${p}`);
    err.code = 'ENOENT';
    throw err;
  };
  const base = { socketPath: '/Users/u/.skill-auth-proxy/proxy.sock', runtimeDir: '/Users/u/.skill-auth-proxy', userHome: '/Users/u' };

  // Binaries that are not symlinks, or resolve into a denied Caskroom subpath, need no extra rule.
  const covered = fakeRealpath({
    '/opt/homebrew/bin/op': '/opt/homebrew/Caskroom/1password-cli/2.99.0/op',
    '/usr/local/bin/op': '/usr/local/bin/op',
    '/usr/bin/security': '/usr/bin/security',
  });
  assert.deepEqual(resolveSeatbeltDenyTargets({ realpathImpl: covered }), []);
  assert.deepEqual(findUncoveredSeatbeltDenyTargets(generateSeatbeltProfile(base), { realpathImpl: covered }), []);

  // A symlink into an uncovered location is reported until its target is baked into the profile.
  const relinked = fakeRealpath({
    '/opt/homebrew/bin/op': '/opt/homebrew/Cellar/op/1.0/bin/op',
    '/usr/local/bin/op': '/opt/homebrew/Cellar/op/1.0/bin/op',
  });
  const targets = resolveSeatbeltDenyTargets({ realpathImpl: relinked });
  assert.deepEqual(targets, ['/opt/homebrew/Cellar/op/1.0/bin/op']);
  assert.deepEqual(
    findUncoveredSeatbeltDenyTargets(generateSeatbeltProfile(base), { realpathImpl: relinked }).map((u) => u.resolved),
    ['/opt/homebrew/Cellar/op/1.0/bin/op', '/opt/homebrew/Cellar/op/1.0/bin/op'],
  );
  const fixedProfile = generateSeatbeltProfile({ ...base, resolvedDeniedBinaries: targets });
  assert.deepEqual(findUncoveredSeatbeltDenyTargets(fixedProfile, { realpathImpl: relinked }), []);

  // Coverage must hold for BOTH read and exec: a profile denying only exec is still reported.
  const execOnly = fixedProfile.replace(/\(deny file-read-data\n(?:  \([^\n]*\n?)+/, '');
  assert.ok(findUncoveredSeatbeltDenyTargets(execOnly, { realpathImpl: relinked }).length > 0);

  // Resolved targets are SBPL-escaped like every other interpolated path.
  for (const bad of ['/opt/x"y/op', '/opt/x\\y/op', 'relative/op', '/opt/x\ny/op']) {
    assert.throws(() => generateSeatbeltProfile({ ...base, resolvedDeniedBinaries: [bad] }));
  }
});

test('13. Hardened installer regression guards: --seatbelt-out parent perms, darwinUserTempDir under sudo, FIFO/oversized config, and overlay flags', async () => {
  const {
    installHardened,
    resolveHardenedCliConfig,
    resolveTargetDarwinTempDir,
  } = await loadInstallModule();
  const { ensureOutputParentDir, readSourceConfigNoFollow } = await import('../src/cli/hardened-fs.mjs');

  const tmp = fs.mkdtempSync(path.join(fs.realpathSync('/tmp'), 's-'));
  try {
    const uid = process.getuid?.() ?? 1000;
    const gid = process.getgid?.() ?? 1000;

    // 1. ensureOutputParentDir never chmods/chowns an existing parent directory, only newly created ones.
    const existingParent = path.join(tmp, 'user-private');
    fs.mkdirSync(existingParent, { mode: 0o700 });
    fs.chmodSync(existingParent, 0o700);
    ensureOutputParentDir(existingParent, { expectedRootUid: uid, applyChown: false });
    assert.equal(fs.lstatSync(existingParent).mode & 0o777, 0o700, 'existing parent dir mode must be preserved');

    const nestedNew = path.join(existingParent, 'sub', 'out');
    ensureOutputParentDir(nestedNew, { expectedRootUid: uid, applyChown: false });
    assert.equal(fs.lstatSync(existingParent).mode & 0o777, 0o700, 'existing ancestor mode must be preserved');
    assert.equal(fs.lstatSync(nestedNew).mode & 0o777, 0o755, 'newly created dir gets 0755');

    // End-to-end installHardened with --seatbelt-out inside a 0700 directory must preserve 0700 on that parent.
    const prefix = path.join(tmp, 'prefix');
    const plistDir = path.join(tmp, 'plists');
    const userHome = path.join(tmp, 'h');
    fs.mkdirSync(userHome, { recursive: true, mode: 0o700 });
    const cfgPath = path.join(tmp, 'hosts.json');
    fs.writeFileSync(cfgPath, JSON.stringify(sampleHostsConfig()), { mode: 0o600 });
    const fakeBin = path.join(tmp, 'fake-bin');
    makeMockNodeWrapper(fakeBin);
    const seatbeltOut = path.join(existingParent, 'agent.sb');
    const fakeTemp = '/private/var/folders/ab/cdefghijklmnop0000gn/T';
    const res = await installHardened({
      prefix,
      plistDir,
      configSourcePath: cfgPath,
      seatbeltOut,
      targetUserInfo: { username: 'alice', uid: uid + 1, gid, homedir: userHome },
      sourceEntryPath: path.join(ROOT, 'bin/sap'),
      isBundledSource: false,
      expectedRootUid: uid,
      currentUidImpl: () => uid,
      platform: 'darwin',
      nodeBinDirs: [fakeBin],
      providers: {
        '1password': {
          ...PROVIDERS['1password'],
          doctorCheck: () => ({ ok: true }),
        },
      },
      launchctlImpl: () => ({ status: 1, stdout: '', stderr: 'no gui' }),
      resolveDarwinTempDirImpl: () => fakeTemp,
    });
    assert.equal(res.ok, true);
    assert.equal(fs.lstatSync(existingParent).mode & 0o777, 0o700, '--seatbelt-out must not chmod existing parent dir');
    assert.ok(fs.existsSync(seatbeltOut));
    assert.match(fs.readFileSync(seatbeltOut, 'utf8'), new RegExp(`\\(allow file-write\\* \\(subpath "${fakeTemp}"\\)\\)`));

    // 2. resolveTargetDarwinTempDir runs getconf as target uid/gid when curUid === expectedRootUid (real sudo).
    let seenCall = null;
    const resolvedTmp = resolveTargetDarwinTempDir(
      { uid: 501, gid: 20 },
      {
        curUid: 0,
        expectedRootUid: 0,
        resolveBinaryImpl: () => '/usr/bin/getconf',
        execFileSyncImpl: (bin, args, opts) => {
          seenCall = { bin, args, opts };
          return '/var/folders/ab/cdefghijklmnop0000gn/T/\n';
        },
        realpathImpl: () => fakeTemp,
        lstatImpl: () => ({ isDirectory: () => true, uid: 501, mode: 0o40700 }),
      },
    );
    assert.equal(resolvedTmp, fakeTemp);
    assert.equal(seenCall.bin, '/usr/bin/getconf');
    assert.deepEqual(seenCall.args, ['DARWIN_USER_TEMP_DIR']);
    assert.equal(seenCall.opts.uid, 501);
    assert.equal(seenCall.opts.gid, 20);
    assert.deepEqual(seenCall.opts.env, {});

    // Rejects wrong-owner or wrong-mode temp dir from getconf.
    const wrongOwner = resolveTargetDarwinTempDir(
      { uid: 501, gid: 20 },
      {
        curUid: 0,
        expectedRootUid: 0,
        resolveBinaryImpl: () => '/usr/bin/getconf',
        execFileSyncImpl: () => '/var/folders/ab/cdefghijklmnop0000gn/T/\n',
        realpathImpl: () => fakeTemp,
        lstatImpl: () => ({ isDirectory: () => true, uid: 0, mode: 0o40700 }),
      },
    );
    assert.equal(wrongOwner, null);

    // 3. readSourceConfigNoFollow enforces size limit and does not hang on FIFOs (O_NONBLOCK).
    const bigFile = path.join(tmp, 'big.json');
    fs.writeFileSync(bigFile, 'x'.repeat(256), { mode: 0o600 });
    assert.throws(() => readSourceConfigNoFollow(bigFile, { maxBytes: 128 }), { code: 'invalid_config' });
    const fifoPath = path.join(tmp, 'cfg.fifo');
    const mkfifoRes = spawnSync('/usr/bin/mkfifo', [fifoPath], { encoding: 'utf8' });
    if (mkfifoRes.status === 0) {
      assert.throws(() => readSourceConfigNoFollow(fifoPath), { code: 'invalid_config' });
    }

    // 4. VALUE_TAKING_FLAGS includes --overlay and --remove-overlay so "--overlay --socket" is not a false positive.
    const meta = { hardened: true, prefix: '/usr/local', configPath: '/usr/local/etc/skill-auth-proxy/hosts.json', socketPath: '/Users/a/.skill-auth-proxy/proxy.sock', targetUid: 501 };
    const defaults = { socketPath: meta.socketPath, configPath: '/Users/a/.config/hosts.json', auditLogPath: '/Users/a/.skill-auth-proxy/audit.jsonl' };
    assert.doesNotThrow(() => resolveHardenedCliConfig({ hardenedMeta: meta, argv: ['setup', '--overlay', '--socket'], defaults }));
    assert.doesNotThrow(() => resolveHardenedCliConfig({ hardenedMeta: meta, argv: ['setup', '--remove-overlay', '--socket'], defaults }));
    assert.throws(
      () => resolveHardenedCliConfig({ hardenedMeta: meta, argv: ['setup', '--overlay', 'ov.json', '--socket', '/tmp/x.sock'], defaults }),
      { code: 'hardened_socket_override_forbidden' },
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
