import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { restartIfRunning } from '../src/cli/daemon-control.mjs';
import { runSetup, setupErrorExitCode, setupExitCode } from '../src/cli/setup.mjs';
import {
  ESCALATION_MAX_CHARS,
  POLICY_BOUNDARY_STATEMENT,
  SETUP_APPLY_APPLESCRIPT,
  SETUP_REVIEW_APPLESCRIPT,
  buildSetupDialogMessage,
  createSetupDialogApprover,
  defaultSetupDialog,
} from '../src/cli/setup-dialog.mjs';
import { runCli } from './helpers/common.mjs';

// ADR-0015 §10 (`sap setup --dialog`), Test Requirements 11–15. No real osascript or Quick Look: the dialog,
// viewer and daemon are injected fakes.

const tmpBases = [];
test.after(() => {
  for (const b of tmpBases) fs.rmSync(b, { recursive: true, force: true });
});

function privateDir(p) {
  fs.mkdirSync(p, { recursive: true, mode: 0o700 });
  fs.chmodSync(p, 0o700);
  return p;
}

function tmpEnv() {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-dialog-'));
  tmpBases.push(base);
  const cfgDir = path.join(base, 'cfg');
  return {
    base,
    cfgDir,
    configPath: path.join(cfgDir, 'hosts.json'),
    runtimeDir: path.join(base, 'run'),
    auditLogPath: path.join(base, 'run', 'audit.jsonl'),
    fragDir: path.join(base, 'files'),
  };
}

function scripted(answers) {
  const queue = [...answers];
  return {
    write() {},
    async ask(label, { defaultValue = '' } = {}) {
      if (!queue.length) throw Object.assign(new Error(`unexpected prompt: ${label}`), { code: 'test_prompt' });
      const a = queue.shift();
      return a === '' ? defaultValue : a;
    },
    async confirm(label) {
      if (!queue.length) throw Object.assign(new Error(`unexpected confirm: ${label}`), { code: 'test_prompt' });
      return queue.shift() === 'y';
    },
    remaining: () => queue.length,
  };
}

const ORIGIN = 'https://gitlab.example.com';
const GL = {
  origin: ORIGIN,
  auth: { type: 'bearer', field: 'token' },
  policy: {
    allow: [
      { methods: ['GET'], paths: ['/api/v4/projects/**'] },
      { methods: ['POST'], paths: ['/issues/*/comments'] },
    ],
    deny: ['/api/v4/admin/**'],
  },
};
// Widening that detectEscalations does not flag (POST was already allowed): POST /issues/*/comments -> POST /**.
const GL_WIDE = { ...GL, policy: { ...GL.policy, allow: [GL.policy.allow[0], { methods: ['POST'], paths: ['/**'] }] } };
const WIKI = { origin: 'https://wiki.example.com', auth: { type: 'bearer', field: 'token' }, policy: { allow: [{ methods: ['GET'], paths: ['/rest/**'] }] } };

const fragment = (bindings) => ({ fragmentVersion: 1, plugin: 'acme', bindings });
const overlayDoc = (bindings) => ({ overlayVersion: 1, plugin: 'acme', bindings });
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

function writeJson(dir, name, obj) {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, JSON.stringify(obj));
  return p;
}

async function ttyRun(opts, answers) {
  const prompter = scripted(answers);
  const result = await runSetup({ interactive: true, prompter, ...opts });
  assert.equal(prompter.remaining(), 0, 'all scripted answers consumed');
  return result;
}

/** Installed plugin acme (via the TTY path), plus a byte-identical clone for comparing TTY and dialog runs. */
async function installed(bindings = { gl: GL }) {
  const env = tmpEnv();
  const fragPath = writeJson(env.fragDir, 'frag.json', fragment(bindings));
  const ids = Object.keys(bindings);
  await ttyRun({ fragmentPath: fragPath, userConfigPath: env.configPath, all: true }, ['y', ...ids.flatMap((id) => ['a.1password.com', 'V', id]), 'y']);
  return { ...env, fragPath, file: (name, obj) => writeJson(env.fragDir, name, obj) };
}

function clone(env) {
  const twin = tmpEnv();
  privateDir(twin.cfgDir);
  fs.copyFileSync(env.configPath, twin.configPath);
  fs.chmodSync(twin.configPath, 0o600);
  return twin;
}

/**
 * Fake native dialog at the osascript layer. `script` is a list of outcomes or functions returning one; every call
 * records whether Apply was offered and the message file's content and mode.
 */
function fakeDialog(script) {
  const queue = [...script];
  const calls = [];
  const impl = async (opts) => {
    const st = fs.statSync(opts.messagePath);
    calls.push({ offerApply: opts.offerApply, message: fs.readFileSync(opts.messagePath, 'utf8'), mode: st.mode & 0o777, path: opts.messagePath });
    const next = queue.shift() ?? 'cancel';
    const outcome = typeof next === 'function' ? await next(opts) : next;
    return { outcome };
  };
  return { impl, calls };
}

function fakeViewer() {
  const opened = [];
  return {
    opened,
    impl: async ({ file }) => {
      opened.push({ file, text: fs.readFileSync(file, 'utf8'), mode: fs.statSync(file).mode & 0o777 });
      return { exited: Promise.resolve({ code: 0 }), kill() {} };
    },
  };
}

function approver(env, dialog, viewer = fakeViewer(), extra = {}) {
  return createSetupDialogApprover({
    runtimeDir: env.runtimeDir,
    platform: 'darwin',
    env: {},
    resolveBinaryImpl: () => '/usr/bin/osascript',
    dialogImpl: dialog.impl,
    viewerImpl: viewer.impl,
    ...extra,
  });
}

const okDaemon = () => {
  const calls = [];
  return { calls, restartIfRunning: async (hash) => { calls.push(hash); return { restarted: true, configHash: hash }; } };
};

function dialogRun(env, opts, { dialog = fakeDialog(['view', 'apply']), viewer = fakeViewer(), daemon = okDaemon(), approverOpts = {} } = {}) {
  return runSetup({
    dialog: true,
    interactive: false,
    userConfigPath: env.configPath,
    runtimeDir: env.runtimeDir,
    auditLogPath: env.auditLogPath,
    dialogApprover: approver(env, dialog, viewer, approverOpts),
    daemonControl: daemon,
    ...opts,
  });
}

const auditRecords = (env) => (fs.existsSync(env.auditLogPath)
  ? fs.readFileSync(env.auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l))
  : []);
const reviewDirEntries = (env) => {
  const dir = path.join(env.runtimeDir, 'review');
  return fs.existsSync(dir) ? fs.readdirSync(dir) : [];
};

// ---------------------------------------------------------------------------------------------------------------
// 11. Apply writes the same hosts.json as the TTY path; Cancel/timeout/closed are byte-identical with exit 130
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #11 --dialog Apply writes the same hosts.json as the TTY path (overlay, overlay removal, --remove, upgrade)', async () => {
  const cases = [
    {
      name: 'overlay',
      prep: async () => installed({ gl: GL, wiki: WIKI }),
      opts: (env) => ({ overlayPath: env.file('ov.json', overlayDoc({ gl: { deny: [{ methods: ['DELETE'], paths: ['/**'] }] } })) }),
    },
    {
      name: 'overlay removal',
      prep: async () => {
        const env = await installed({ gl: GL, wiki: WIKI });
        const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
        await ttyRun({ overlayPath: ov, userConfigPath: env.configPath }, ['y', 'y']);
        return env;
      },
      opts: () => ({ removeOverlay: 'acme' }),
    },
    { name: '--remove', prep: async () => installed({ gl: GL, wiki: WIKI }), opts: () => ({ removePlugin: 'acme' }) },
    { name: '--remove --binding', prep: async () => installed({ gl: GL, wiki: WIKI }), opts: () => ({ removePlugin: 'acme', bindings: ['wiki'] }) },
    {
      name: 'mapping-free upgrade',
      prep: async () => installed({ gl: GL, wiki: WIKI }),
      opts: (env) => ({ fragmentPath: env.file('frag2.json', fragment({ gl: GL_WIDE, wiki: WIKI })) }),
    },
  ];
  for (const c of cases) {
    const env = await c.prep();
    const twin = clone(env);
    const opts = c.opts(env);
    await ttyRun({ ...opts, userConfigPath: twin.configPath }, ['y', 'y']);
    const daemon = okDaemon();
    const result = await dialogRun(env, opts, { daemon });
    assert.deepEqual(fs.readFileSync(env.configPath), fs.readFileSync(twin.configPath), c.name);
    const hash = sha(fs.readFileSync(env.configPath));
    assert.equal(result.ok, true, c.name);
    assert.equal(result.approvedVia, 'dialog');
    assert.equal(result.applied, true);
    assert.equal(result.active, true);
    assert.equal(result.restarted, true);
    assert.equal(result.configHash, hash);
    assert.deepEqual(daemon.calls, [hash]);
    assert.ok(!result.nextSteps.includes('sap restart'), 'no manual restart after a dialog apply');
    assert.equal(setupExitCode(result), 0);
    assert.deepEqual(reviewDirEntries(env), [], 'review and message files are removed');
  }
});

test('ADR-0015 #11 Cancel, timeout and a closed dialog leave hosts.json byte-identical and exit 130', async () => {
  const env = await installed();
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  const before = fs.readFileSync(env.configPath);
  const variants = [
    { label: 'cancel first', dialog: fakeDialog(['cancel']) },
    { label: 'cancel after review', dialog: fakeDialog(['view', 'cancel']) },
    { label: 'dialog timeout', dialog: fakeDialog(['timeout']) },
    // Closing the dialog (Escape / error -128) is reported by the script as CANCEL.
    { label: 'closed', dialog: fakeDialog([]) },
    {
      label: 'decision deadline',
      dialog: fakeDialog([(opts) => new Promise((resolve) => opts.signal.addEventListener('abort', () => resolve('apply')))]),
      approverOpts: { timeoutMs: 30 },
    },
  ];
  for (const v of variants) {
    const daemon = okDaemon();
    await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog: v.dialog, daemon, approverOpts: v.approverOpts }), (err) => {
      assert.equal(err.code, 'setup_cancelled', v.label);
      assert.equal(setupErrorExitCode(err), 130);
      return true;
    });
    assert.deepEqual(fs.readFileSync(env.configPath), before, v.label);
    assert.deepEqual(daemon.calls, []);
  }
  const outcomes = auditRecords(env).map((r) => r.outcome);
  assert.deepEqual(outcomes, ['cancelled', 'cancelled', 'timeout', 'cancelled', 'timeout']);
  assert.deepEqual(reviewDirEntries(env), []);
});

// ---------------------------------------------------------------------------------------------------------------
// 12. Refusals before any dialog
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #12 --dialog refuses mapping, chooser and --as runs with setup_requires_tty before any dialog', async () => {
  const env = await installed({ gl: GL });
  const before = fs.readFileSync(env.configPath);
  const refusals = [
    // A newly added binding in an upgrade needs a mapping.
    [{ fragmentPath: env.file('f-add.json', fragment({ gl: GL, wiki: WIKI })), bindings: ['wiki'] }, /wiki needs a secret mapping/],
    // Credential-use change (origin changed).
    [{ fragmentPath: env.file('f-origin.json', fragment({ gl: { ...GL, origin: 'https://gitlab2.example.com' } })) }, /gl needs a secret mapping/],
    [{ fragmentPath: env.fragPath, asId: 'gl2' }, /--as gl2/],
  ];
  for (const [opts, re] of refusals) {
    const dialog = fakeDialog(['view', 'apply']);
    await assert.rejects(dialogRun(env, opts, { dialog }), (err) => {
      assert.equal(err.code, 'setup_requires_tty');
      assert.match(err.message, re);
      assert.equal(setupErrorExitCode(err), 2);
      return true;
    });
    assert.equal(dialog.calls.length, 0);
    assert.deepEqual(fs.readFileSync(env.configPath), before);
  }

  // First installs: the chooser (several bindings) and a single binding's mapping both need a terminal.
  const fresh = tmpEnv();
  for (const [bindings, re] of [[{ gl: GL, wiki: WIKI }, /binding chooser/], [{ gl: GL }, /gl needs a secret mapping/]]) {
    const dialog = fakeDialog(['view', 'apply']);
    const p = writeJson(fresh.fragDir, 'first.json', fragment(bindings));
    await assert.rejects(dialogRun(fresh, { fragmentPath: p }, { dialog }), (err) => err.code === 'setup_requires_tty' && re.test(err.message));
    assert.equal(dialog.calls.length, 0);
    assert.equal(fs.existsSync(fresh.configPath), false);
  }

  // CLI: refused before anything is read; 0 stdout bytes.
  for (const [args, code] of [
    [['setup', env.fragPath, '--as', 'gl2', '--dialog'], 'setup_requires_tty'],
    [['setup', '--check', env.fragPath, '--dialog'], 'invalid_argument'],
  ]) {
    const res = await runCli(args);
    assert.equal(res.status, 2, args.join(' '));
    assert.equal(res.stdout, '');
    assert.equal(JSON.parse(res.stderr).error, code);
  }
});

test('ADR-0015 #12 --dialog refuses --check and fails with confirmation_unavailable without a usable dialog', async () => {
  const env = await installed();
  const before = fs.readFileSync(env.configPath);
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  await assert.rejects(dialogRun(env, { overlayPath: ov, check: true }), { code: 'invalid_argument' });
  await assert.rejects(dialogRun(env, { fragmentPath: env.fragPath, check: true }), { code: 'invalid_argument' });

  const noOsascript = () => { throw new Error('osascript not found in /usr/bin'); };
  for (const [label, approverOpts] of [
    ['linux', { platform: 'linux' }],
    ['no osascript', { resolveBinaryImpl: noOsascript }],
    ['ssh', { env: { SSH_CONNECTION: '10.0.0.1 1 10.0.0.2 22' } }],
  ]) {
    const dialog = fakeDialog(['view', 'apply']);
    await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog, approverOpts }), (err) => {
      assert.equal(err.code, 'confirmation_unavailable', label);
      assert.equal(setupErrorExitCode(err), 1);
      return true;
    });
    assert.equal(dialog.calls.length, 0, label);
  }
  // The default approver uses the runSetup platform.
  await assert.rejects(
    runSetup({ dialog: true, overlayPath: ov, userConfigPath: env.configPath, runtimeDir: env.runtimeDir, platform: 'linux' }),
    { code: 'confirmation_unavailable' },
  );
  // A dialog that fails at display time (no GUI session) is unavailable too, and nothing is written.
  await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog: fakeDialog(['unavailable']) }), { code: 'confirmation_unavailable' });
  assert.deepEqual(fs.readFileSync(env.configPath), before);
});

// ---------------------------------------------------------------------------------------------------------------
// 13. No blind Apply; sanitising; nothing untrusted in script source or argv; 0600 message file removed
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #13 Apply is offered only after the viewer was opened, also for an unflagged widening', async () => {
  const env = await installed();
  const before = fs.readFileSync(env.configPath);
  const frag2 = env.file('frag2.json', fragment({ gl: GL_WIDE }));

  // A (hypothetical) Apply before the review was opened is never accepted.
  const blind = fakeDialog(['apply']);
  await assert.rejects(dialogRun(env, { fragmentPath: frag2 }, { dialog: blind }), { code: 'confirmation_unavailable' });
  assert.deepEqual(fs.readFileSync(env.configPath), before);
  assert.equal(blind.calls[0].offerApply, false);

  const dialog = fakeDialog(['view', 'view', 'apply']);
  const viewer = fakeViewer();
  const result = await dialogRun(env, { fragmentPath: frag2 }, { dialog, viewer });
  assert.equal(result.applied, true);
  assert.deepEqual(dialog.calls.map((c) => c.offerApply), [false, true, true]);
  assert.match(dialog.calls[0].message, /No changes were highlighted/, 'detectEscalations does not flag POST /** here');
  assert.match(dialog.calls[0].message, /Apply is offered after that/);
  assert.match(dialog.calls[1].message, /Click Apply/);
  for (const c of dialog.calls) {
    assert.equal(c.mode, 0o600);
    assert.ok(c.message.trimEnd().endsWith(POLICY_BOUNDARY_STATEMENT));
    assert.match(c.message, /1 updated/);
    assert.equal(fs.existsSync(c.path), false, 'message file removed after each dialog');
  }
  assert.equal(viewer.opened.length, 2);
  assert.equal(viewer.opened[0].mode, 0o600);
  assert.match(viewer.opened[0].text, /policy\.allow\[1\]\.paths\[0\]: "\/\*\*"/, 'full review shows the widening');
  assert.deepEqual(reviewDirEntries(env), []);

  // The first script cannot return Apply; only the second one has the button.
  assert.doesNotMatch(SETUP_REVIEW_APPLESCRIPT, /Apply/);
  assert.match(SETUP_APPLY_APPLESCRIPT, /buttons \{"Cancel", viewBtn, "Apply"\} default button "Cancel" cancel button "Cancel"/);
});

test('ADR-0015 #13 dialog text is sanitised and never reaches the AppleScript source or argv', async () => {
  const msg = buildSetupDialogMessage({
    pluginId: 'acme\u202Eevil',
    heading: 'Applying your overlay to plugin',
    bindings: ['gl\x07'],
    counts: { added: 0, updated: 1, removed: 0, dropped: 2 },
    escalations: ['gl: ' + 'x'.repeat(300), 'gl: deny rule removed \u200B\x1b[31m'],
  });
  assert.doesNotMatch(msg, /[\u202E\x07\u200B\x1b]/u);
  const line = msg.split('\n').find((l) => l.startsWith('• gl: xxx'));
  assert.equal(line.length, 2 + ESCALATION_MAX_CHARS);
  assert.ok(line.endsWith('…'));
  assert.match(msg, /1 updated, 0 removed, 2 overlay rules dropped/);

  // Real defaultSetupDialog with a fake execFile: argv is only the static script, the message path and the timeout.
  const env = await installed();
  const marker = '/MARKERzz9/**';
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: [marker] } }));
  const argvSeen = [];
  const answers = ['VIEW', 'APPLY'];
  const execFileImpl = (bin, args, _opts, cb) => {
    argvSeen.push([bin, ...args]);
    const st = fs.statSync(args[3]);
    assert.equal(st.mode & 0o777, 0o600);
    assert.match(fs.readFileSync(args[3], 'utf8'), /Bindings: gl/);
    setImmediate(() => cb(null, `${answers.shift()}\n`, ''));
    return { kill() {}, killed: false };
  };
  const dialog = {
    impl: (opts) => defaultSetupDialog({ ...opts, platform: 'darwin', resolveBinaryImpl: () => '/usr/bin/osascript', execFileImpl }),
  };
  const viewer = fakeViewer();
  const result = await dialogRun(env, { overlayPath: ov }, { dialog, viewer });
  assert.equal(result.applied, true);
  assert.equal(argvSeen.length, 2);
  assert.deepEqual(argvSeen.map((a) => a[2]), [SETUP_REVIEW_APPLESCRIPT, SETUP_APPLY_APPLESCRIPT]);
  for (const argv of argvSeen) {
    assert.equal(argv.length, 6);
    assert.equal(argv[3], '--');
    assert.match(argv[5], /^\d+$/);
    assert.ok(!argv.some((a) => a.includes('MARKERzz9')), 'untrusted text never in argv or script');
    assert.equal(fs.existsSync(argv[4]), false, 'message file removed');
  }
  assert.ok(viewer.opened[0].text.includes('MARKERzz9'), 'the full review shows the overlay rule');
});

// ---------------------------------------------------------------------------------------------------------------
// 14. config_changed, setup_busy, restart and configHash check
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #14 a hosts.json change between review and Apply aborts with config_changed', async () => {
  const env = await installed();
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  let edited;
  const dialog = fakeDialog(['view', () => {
    const raw = JSON.parse(fs.readFileSync(env.configPath, 'utf8'));
    raw.secrets.gl.ttlSeconds = 60;
    edited = Buffer.from(JSON.stringify(raw, null, 2) + '\n');
    fs.writeFileSync(env.configPath, edited);
    return 'apply';
  }]);
  const daemon = okDaemon();
  await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog, daemon }), (err) => {
    assert.equal(err.code, 'config_changed');
    assert.equal(setupErrorExitCode(err), 1);
    return true;
  });
  assert.deepEqual(fs.readFileSync(env.configPath), edited);
  assert.deepEqual(daemon.calls, []);
  assert.equal(auditRecords(env).at(-1).outcome, 'config_changed');
});

test('ADR-0015 #14 a second concurrent --dialog run fails at once with setup_busy', async () => {
  const env = await installed();
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  const before = fs.readFileSync(env.configPath);
  let release;
  const gate = new Promise((r) => { release = r; });
  let shown;
  const showing = new Promise((r) => { shown = r; });
  const first = dialogRun(env, { overlayPath: ov }, { dialog: fakeDialog([async () => { shown(); await gate; return 'cancel'; }]) });
  await showing;
  const second = fakeDialog(['view', 'apply']);
  const t0 = Date.now();
  await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog: second }), { code: 'setup_busy' });
  assert.ok(Date.now() - t0 < 2_000, 'fails at once');
  assert.equal(second.calls.length, 0);
  // The TTY path's commit does not slip in while the dialog is open either.
  await assert.rejects(ttyRun({ overlayPath: ov, userConfigPath: env.configPath }, ['y', 'y']), { code: 'setup_busy' });
  release();
  await assert.rejects(first, { code: 'setup_cancelled' });
  assert.deepEqual(fs.readFileSync(env.configPath), before);
  // The lock is released afterwards.
  const ok = await dialogRun(env, { overlayPath: ov });
  assert.equal(ok.applied, true);
});

test('ADR-0015 #14 Apply restarts a running daemon and checks its configHash; a failed restart is applied:true, active:false', async () => {
  const env = await installed();
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  const skipped = await dialogRun(env, { overlayPath: ov }, { daemon: { restartIfRunning: async () => ({ restarted: false }) } });
  assert.equal(skipped.ok, true);
  assert.equal(skipped.active, true);
  assert.equal(skipped.restarted, false);

  const ov2 = env.file('ov2.json', overlayDoc({ gl: { deny: ['/y/**'] } }));
  const failing = {
    restartIfRunning: async () => { throw Object.assign(new Error('The restarted daemon does not serve the new hosts.json'), { code: 'config_not_active' }); },
  };
  const result = await dialogRun(env, { overlayPath: ov2 }, { daemon: failing });
  const hash = sha(fs.readFileSync(env.configPath));
  assert.equal(result.ok, false);
  assert.equal(result.applied, true);
  assert.equal(result.active, false);
  assert.equal(result.restarted, false);
  assert.equal(result.error, 'config_not_active');
  assert.equal(result.configHash, hash);
  assert.ok(result.nextSteps.includes('sap restart'));
  assert.equal(setupExitCode(result), 1);

  // Audit: one record per decision, no policy content.
  const records = auditRecords(env).filter((r) => r.type === 'setup');
  assert.deepEqual(records.map((r) => r.outcome), ['applied', 'applied']);
  assert.equal(records[1].configHash, hash);
  assert.deepEqual(records[1], {
    timestamp: records[1].timestamp,
    type: 'setup',
    approvedVia: 'dialog',
    outcome: 'applied',
    pluginId: 'acme',
    bindings: ['gl'],
    configHash: hash,
    reviewOpened: true,
  });
  assert.doesNotMatch(fs.readFileSync(env.auditLogPath, 'utf8'), /\/y\/\*\*|policy/);

  // Shared daemon control: no daemon running means no restart.
  const sockDir = privateDir(path.join(env.base, 'sock'));
  const none = await restartIfRunning({ socketPath: path.join(sockDir, 'proxy.sock'), start: () => assert.fail('must not start'), expectedConfigHash: hash });
  assert.deepEqual(none, { restarted: false });
});

// ---------------------------------------------------------------------------------------------------------------
// 15. Hardened install present
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #15 with a Hardened install present, --dialog fails with dialog_unavailable_hardened before any dialog', async () => {
  const env = await installed();
  const before = fs.readFileSync(env.configPath);
  const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
  const marker = writeJson(path.join(env.base, 'prefix'), 'hardened.json', { prefix: '/usr/local' });
  for (const opts of [{ defaultHardenedMarkerPath: marker }, { hardened: true, hardenedConfigPath: env.configPath }]) {
    const dialog = fakeDialog(['view', 'apply']);
    await assert.rejects(dialogRun(env, { overlayPath: ov, ...opts }, { dialog }), (err) => {
      assert.equal(err.code, 'dialog_unavailable_hardened');
      assert.match(err.remediation, /terminal/);
      return true;
    });
    assert.equal(dialog.calls.length, 0);
  }
  assert.deepEqual(fs.readFileSync(env.configPath), before);
  assert.deepEqual(auditRecords(env), []);
});

test('Dialog regression: non-zero Quick Look exit does not unlock Apply; overlay removal highlights escalations; canonical plugins comparison; SIGINT cleanup; osacompile check', async (t) => {
  const { spawnSync } = await import('node:child_process');

  // 1. Non-zero Quick Look exit (or signal death) must NOT set reviewOpened=true or unlock Apply.
  {
    const env = await installed();
    const before = fs.readFileSync(env.configPath);
    const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/x/**'] } }));
    const crashingViewer = {
      impl: async () => ({ exited: Promise.resolve({ code: 1, signal: null }), kill() {} }),
    };
    const dialog = fakeDialog(['view', 'cancel']);
    await assert.rejects(dialogRun(env, { overlayPath: ov }, { dialog, viewer: crashingViewer }), { code: 'setup_cancelled' });
    assert.deepEqual(dialog.calls.map((c) => c.offerApply), [false, false], 'Apply must remain locked after non-zero viewer exit');
    assert.match(dialog.calls[1].message, /Quick Look.*exited unexpectedly/);
    assert.equal(auditRecords(env).at(-1).reviewOpened, false);
    assert.deepEqual(fs.readFileSync(env.configPath), before);
    assert.deepEqual(reviewDirEntries(env), []);
  }

  // 2. --remove-overlay --dialog surfaces ! escalation highlights in the dialog summary.
  {
    const env = await installed();
    const ov = env.file('ov.json', overlayDoc({ gl: { deny: [{ methods: ['DELETE'], paths: ['/**'] }] } }));
    await ttyRun({ overlayPath: ov, userConfigPath: env.configPath }, ['y', 'y']);
    const dialog = fakeDialog(['view', 'apply']);
    const res = await dialogRun(env, { removeOverlay: 'acme' }, { dialog });
    assert.equal(res.applied, true);
    assert.match(dialog.calls[0].message, /Highlighted changes/);
    assert.match(dialog.calls[0].message, /deny rule removed or changed/);
  }

  // 3. Reordered keys in plugins.<id>.bindings still short-circuit as up to date (0 dialogs opened).
  {
    const env = await installed({ gl: GL, wiki: WIKI });
    const raw = JSON.parse(fs.readFileSync(env.configPath, 'utf8'));
    raw.plugins.acme.bindings = { wiki: 'wiki', gl: 'gl' };
    fs.writeFileSync(env.configPath, JSON.stringify(raw, null, 2) + '\n', { mode: 0o600 });
    const dialog = fakeDialog(['view', 'apply']);
    const res = await dialogRun(env, { fragmentPath: env.fragPath }, { dialog });
    assert.equal(res.ok, true);
    assert.equal(res.changed, false);
    assert.equal(res.applied, false);
    assert.equal(dialog.calls.length, 0);
  }

  // 4. SIGINT mid-dialog kills active viewer, removes review files, releases lock, and rejects with setup_cancelled (130).
  {
    const env = await installed();
    const before = fs.readFileSync(env.configPath);
    const ov = env.file('ov.json', overlayDoc({ gl: { deny: ['/z/**'] } }));
    let viewerKilled = false;
    let viewerStarted;
    const viewerStartedP = new Promise((r) => { viewerStarted = r; });
    const hangingViewer = {
      impl: async () => {
        viewerStarted();
        return {
          exited: new Promise(() => {}),
          kill() { viewerKilled = true; },
        };
      },
    };
    const dialog = fakeDialog(['view']);
    const pending = dialogRun(env, { overlayPath: ov }, { dialog, viewer: hangingViewer });
    await viewerStartedP;
    process.emit('SIGINT', 'SIGINT');
    await assert.rejects(pending, (err) => {
      assert.equal(err.code, 'setup_cancelled');
      assert.equal(setupErrorExitCode(err), 130);
      return true;
    });
    assert.equal(viewerKilled, true, 'active viewer must be killed on SIGINT');
    assert.deepEqual(reviewDirEntries(env), [], 'review files must be removed on SIGINT');
    assert.deepEqual(fs.readFileSync(env.configPath), before);
    // Setup lock must have been released so a subsequent run succeeds immediately.
    const next = await dialogRun(env, { overlayPath: ov });
    assert.equal(next.applied, true);
  }

  // 5. macOS osacompile syntax verification for static AppleScripts.
  if (process.platform === 'darwin' && fs.existsSync('/usr/bin/osacompile')) {
    const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-osa-'));
    try {
      for (const [name, script] of [
        ['review', SETUP_REVIEW_APPLESCRIPT],
        ['apply', SETUP_APPLY_APPLESCRIPT],
      ]) {
        const outScpt = path.join(tmpDir, `${name}.scpt`);
        const res = spawnSync('/usr/bin/osacompile', ['-o', outScpt, '-'], {
          input: script,
          encoding: 'utf8',
          timeout: 5000,
        });
        assert.equal(res.status, 0, `osacompile failed for ${name}: ${res.stderr}`);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } else {
    t.diagnostic('osacompile check skipped (non-darwin)');
  }
});
