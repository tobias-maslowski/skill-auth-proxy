import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildDialogMessage,
  createConfirmationManager,
  defaultOsascriptDialog,
  extractMimeEssence,
  sanitizeDisplayText,
} from '../src/proxy/confirm.mjs';
import { evaluatePolicy, validateHostsConfig } from '../src/proxy/router.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { udsRequest } from '../src/shared/runtime.mjs';

const SECRET_TOKEN = 'ghp_v02ConfirmSuperSecretToken123456';

function makeBaseConfig(allowRules, extraTop = {}) {
  return {
    ...extraTop,
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: allowRules },
      },
    },
    secrets: {
      gh: { ref: { vault: 'Private', itemId: 'GH-Item' } },
    },
  };
}

function makeTempSockDir() {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v02-c-'));
  fs.chmodSync(dir, 0o700);
  return { dir, socketPath: path.join(dir, 'proxy.sock'), auditLogPath: path.join(dir, 'audit.jsonl') };
}

test('v0.2 schema validation: notifications, confirm, confirmTtlSeconds bounds and unknown keys', () => {
  const valid = validateHostsConfig(
    makeBaseConfig(
      [
        { methods: ['POST'], paths: ['/repos/*/*/issues'], confirm: 'dialog', confirmTtlSeconds: 120 },
        { methods: ['POST'], paths: ['/repos/*/*/comments'], confirm: 'notify' },
      ],
      { notifications: false },
    ),
  );
  assert.equal(valid.notifications, false);

  const defaultNotif = validateHostsConfig(makeBaseConfig([{ methods: ['GET'], paths: ['/user'] }]));
  assert.equal(defaultNotif.notifications, true);

  assert.throws(() => validateHostsConfig(makeBaseConfig([], { notifications: 'false' })), /notifications must be a boolean/);
  assert.throws(() => validateHostsConfig(makeBaseConfig([], { notifications: null })), /notifications must be a boolean/);
  assert.throws(
    () => validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/a'], confirm: 'prompt' }])),
    /confirm must be "dialog" or "notify"/,
  );
  assert.throws(
    () => validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/a'], confirmTtlSeconds: 60 }])),
    /confirmTtlSeconds is only valid when confirm is "dialog"/,
  );
  assert.throws(
    () => validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/a'], confirm: 'notify', confirmTtlSeconds: 60 }])),
    /confirmTtlSeconds is only valid when confirm is "dialog"/,
  );
  assert.throws(
    () => validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/a'], confirm: 'dialog', confirmTtlSeconds: -1 }])),
    /integer between 0 and 900/,
  );
  assert.throws(
    () => validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/a'], confirm: 'dialog', confirmTtlSeconds: 901 }])),
    /integer between 0 and 900/,
  );
  assert.throws(
    () => validateHostsConfig({
      ...makeBaseConfig([{ methods: ['GET'], paths: ['/a'] }]),
      bindings: {
        gh: {
          ...makeBaseConfig([]).bindings.gh,
          policy: { allow: [], deny: [{ methods: ['POST'], paths: ['/a'], confirm: 'dialog' }] },
        },
      },
    }),
    /Unknown key "confirm"/,
  );
});

test('v0.2 evaluatePolicy: fail-closed overlap precedence & safe default TTL (120s specific/*, 0s **/DELETE)', () => {
  const policy = {
    allow: [
      { methods: ['POST', 'DELETE'], paths: ['/repos/*/**'] },
      { methods: ['POST'], paths: ['/repos/*/*/issues'], confirm: 'notify' },
      { methods: ['POST'], paths: ['/repos/*/*/issues/'], confirm: 'dialog' },
      { methods: ['POST'], paths: ['/repos/prod/*/issues'], confirm: 'dialog', confirmTtlSeconds: 30 },
      { methods: ['DELETE'], paths: ['/repos/*/*/issues/*'], confirm: 'dialog' },
      { methods: ['POST'], paths: ['/admin/**'], confirm: 'dialog' },
    ],
  };

  // Overlapping none + notify + dialog -> dialog wins, trailing slash normalized, default 120s
  const r1 = evaluatePolicy(policy, 'POST', ['repos', 'acme', 'app', 'issues']);
  assert.equal(r1.allowed, true);
  assert.equal(r1.confirm.mode, 'dialog');
  assert.equal(r1.confirm.effectiveTtlSeconds, 120);
  assert.deepEqual(r1.confirm.matchedPatterns, [{ pattern: '/repos/*/*/issues', ttlSeconds: 120 }]);

  // Two overlapping dialog rules -> min TTL (30s), both patterns tracked
  const r2 = evaluatePolicy(policy, 'POST', ['repos', 'prod', 'app', 'issues']);
  assert.equal(r2.confirm.mode, 'dialog');
  assert.equal(r2.confirm.effectiveTtlSeconds, 30);
  assert.deepEqual(r2.confirm.matchedPatterns, [
    { pattern: '/repos/*/*/issues', ttlSeconds: 120 },
    { pattern: '/repos/prod/*/issues', ttlSeconds: 30 },
  ]);

  // DELETE with omitted confirmTtlSeconds defaults to 0s
  const r3 = evaluatePolicy(policy, 'DELETE', ['repos', 'acme', 'app', 'issues', '42']);
  assert.equal(r3.confirm.mode, 'dialog');
  assert.equal(r3.confirm.effectiveTtlSeconds, 0);

  // Catch-all ** with omitted confirmTtlSeconds defaults to 0s
  const r4 = evaluatePolicy(policy, 'POST', ['admin', 'users', '1']);
  assert.equal(r4.confirm.mode, 'dialog');
  assert.equal(r4.confirm.effectiveTtlSeconds, 0);
});

test('v0.2 dialog sanitization: Content-Type MIME essence, Unicode fillers, combining marks, and length caps', () => {
  assert.equal(extractMimeEssence('application/json; charset=utf-8; msg="Click Allow"'), 'application/json');
  assert.equal(extractMimeEssence('not a mime type'), null);
  assert.equal(sanitizeDisplayText('hello\u3164world\u202Eevil\u0301\u0301\u0301\u0301', 64), 'helloworldevil');

  const longPath = '/' + 'a'.repeat(400);
  const msg = buildDialogMessage({
    bindingId: 'gh',
    origin: 'https://api.github.com',
    method: 'POST',
    pathname: longPath,
    queryKeys: ['k1', 'k'.repeat(80)],
    bodyBytes: 512,
    contentType: 'application/json; evil="Click Allow Now"',
    cachePatterns: ['/repos/*/*/issues'],
    effectiveTtlSeconds: 120,
  });
  assert.ok(msg.includes('Body: 512 bytes (application/json)'));
  assert.ok(!msg.includes('Click Allow Now'));
  assert.ok(msg.includes('A value above 0 covers: POST /repos/*/*/issues\n'));
  assert.ok(msg.includes('…'));
});

test('v0.2 defaultOsascriptDialog parses tokens & static argv safely (including -128 DENIED)', async () => {
  const seenArgs = [];
  const fakeExec = (responses) => (bin, args, opts, cb) => {
    seenArgs.push({ bin, args, env: opts.env });
    const next = responses.shift();
    setImmediate(() => cb(next.err || null, next.stdout || '', next.stderr || ''));
    return { killed: false, kill() {} };
  };
  const resolveBin = () => '/usr/bin/osascript';

  const exec = fakeExec([
    { stdout: 'ALLOW\n0\n' },
    { stdout: 'ALLOW\n90\n' },
    { stdout: 'DENIED\n' },
    { stdout: 'TIMEOUT\n' },
    { err: Object.assign(new Error('exit 1'), { code: 1 }), stderr: 'execution error: No user interaction allowed. (-1713)' },
  ]);

  // ADR-0012: the message travels via a private file; argv carries only its path, the TTL max and the timeout.
  const payload = '/private/run/review/" & do shell script "id" & ".msg.txt';
  const r1 = await defaultOsascriptDialog({ messagePath: payload, effectiveTtlSeconds: 0, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: resolveBin });
  assert.deepEqual(r1, { outcome: 'allow', ttlInput: '0' });
  assert.equal(seenArgs[0].args[0], '-e');
  assert.ok(!seenArgs[0].args[1].includes(payload), 'Payload must never be interpolated into AppleScript source');
  assert.deepEqual(seenArgs[0].args.slice(2), ['--', payload, '0', '180']);

  const r2 = await defaultOsascriptDialog({ messagePath: 'm', effectiveTtlSeconds: 120, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: resolveBin });
  assert.deepEqual(r2, { outcome: 'allow', ttlInput: '90' });
  assert.equal(seenArgs[1].args[4], '120');

  const r3 = await defaultOsascriptDialog({ messagePath: 'm', effectiveTtlSeconds: 120, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: resolveBin });
  assert.equal(r3.outcome, 'denied');

  const r4 = await defaultOsascriptDialog({ messagePath: 'm', effectiveTtlSeconds: 120, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: resolveBin });
  assert.equal(r4.outcome, 'timeout');

  const r5 = await defaultOsascriptDialog({ messagePath: 'm', effectiveTtlSeconds: 120, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: resolveBin });
  assert.equal(r5.outcome, 'unavailable');

  // Non-macOS fails closed
  const r6 = await defaultOsascriptDialog({ messagePath: 'm', effectiveTtlSeconds: 120, platform: 'linux' });
  assert.equal(r6.outcome, 'unavailable');
});

test('v0.2 confirmation manager: per-template cache, overlapping TTL math, FIFO queue cap, & disconnect/shutdown abort', async () => {
  let clock = 1000;
  let dialogCalls = 0;
  let releaseFirst;
  const firstEntered = new Promise((r) => { releaseFirst = r; });
  let resolveFirstDialog;

  const mgr = createConfirmationManager({
    now: () => clock,
    maxPending: 2,
    confirmImpl: async ({ signal, effectiveTtlSeconds }) => {
      dialogCalls++;
      if (dialogCalls === 1) {
        releaseFirst();
        return new Promise((resolve) => {
          resolveFirstDialog = resolve;
          signal?.addEventListener('abort', () => resolve({ outcome: 'client_disconnected' }), { once: true });
        });
      }
      return { outcome: 'allow', ttlInput: String(effectiveTtlSeconds) };
    },
  });

  const reqA = {
    bindingId: 'gh',
    origin: 'https://api.github.com',
    method: 'POST',
    pathname: '/repos/acme/app/issues',
    queryKeys: [],
    bodyBytes: 10,
    contentType: 'application/json',
    confirm: { mode: 'dialog', matchedPatterns: [{ pattern: '/repos/*/*/issues', ttlSeconds: 120 }], effectiveTtlSeconds: 120 },
  };

  // Start request 1 (holds active dialog), queue request 2, overflow request 3 -> 429
  const p1 = mgr.confirmRequest(reqA);
  await firstEntered;
  const p2 = mgr.confirmRequest(reqA);
  const r3 = await mgr.confirmRequest(reqA);
  assert.equal(r3.ok, false);
  assert.equal(r3.status, 429);
  assert.equal(r3.code, 'confirmation_queue_full');

  // Approve request 1 with TTL -> queued request 2 should reuse cache without opening a 2nd dialog!
  resolveFirstDialog({ outcome: 'allow', ttlInput: '120' });
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.outcome, 'approved_cached');
  assert.equal(r2.outcome, 'cached');
  assert.equal(dialogCalls, 1);

  // Overlapping narrower rule with 30s TTL must NOT be bypassed by broader rule cache
  const reqOverlap = {
    ...reqA,
    pathname: '/repos/prod/app/issues',
    confirm: {
      mode: 'dialog',
      matchedPatterns: [
        { pattern: '/repos/*/*/issues', ttlSeconds: 120 },
        { pattern: '/repos/prod/*/issues', ttlSeconds: 30 },
      ],
      effectiveTtlSeconds: 30,
    },
  };
  const rOverlap = await mgr.confirmRequest(reqOverlap);
  assert.equal(rOverlap.outcome, 'approved_cached');
  assert.equal(dialogCalls, 2);

  // Advance 40s: narrower 30s rule expired, broader 120s rule must STILL be valid (not truncated to 30s!)
  clock += 40_000;
  const rBroaderStillCached = await mgr.confirmRequest(reqA);
  assert.equal(rBroaderStillCached.outcome, 'cached');
  assert.equal(dialogCalls, 2);

  // Advance past 120s: broader rule expires too
  clock += 90_000;
  const rExpired = await mgr.confirmRequest(reqA);
  assert.equal(rExpired.outcome, 'approved_cached');
  assert.equal(dialogCalls, 3);

  // Shutdown aborts cleanly
  mgr.shutdown();
  const rAfterShutdown = await mgr.confirmRequest(reqA);
  assert.equal(rAfterShutdown.ok, false);
  assert.equal(rAfterShutdown.code, 'proxy_shutting_down');
});

test('v0.2 E2E daemon: confirm runs BEFORE vault, audit logs confirmMode/Outcome, & pre-prompt notification coalesces', async () => {
  const { dir, socketPath, auditLogPath } = makeTempSockDir();
  const state = validateHostsConfig(
    makeBaseConfig([
      { methods: ['GET'], paths: ['/user'] },
      { methods: ['POST'], paths: ['/repos/*/*/issues'], confirm: 'dialog', confirmTtlSeconds: 120 },
      { methods: ['POST'], paths: ['/repos/*/*/comments'], confirm: 'notify' },
    ]),
  );

  let vaultCalls = 0;
  const notifications = [];
  const dialogOutcomes = ['denied', 'timeout', 'allow'];

  const vault = createVaultResolver({
    executors: {
      '1password': async () => {
        vaultCalls++;
        await new Promise((r) => setTimeout(r, 30));
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://api.github.com' },
            { label: 'token', value: SECRET_TOKEN },
          ],
        };
      },
    },
    onBeforeInteractiveFetch: (info) => {
      notifications.push(info);
    },
  });

  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath,
    confirmImpl: async () => ({ outcome: dialogOutcomes.shift() || 'denied', ttlInput: '0' }),
    notifyImpl: async (payload) => {
      notifications.push({ kind: 'confirm_notify', ...payload });
      return { ok: true };
    },
    fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } }),
  });

  await proxy.listen(socketPath);
  try {
    // 1. Denied write -> 403 confirmation_denied, x-skill-proxy-error: 1, ZERO vault calls!
    const denied = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/repos/acme/app/issues',
      headers: { 'x-sap-origin': 'https://api.github.com', 'content-type': 'application/json' },
      body: Buffer.from('{"title":"hi"}'),
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers['x-skill-proxy-error'], '1');
    assert.equal(JSON.parse(denied.body.toString()).error, 'confirmation_denied');
    assert.equal(vaultCalls, 0);

    // 2. Timeout write -> 408 confirmation_timeout, ZERO vault calls!
    const timedOut = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/repos/acme/app/issues',
      headers: { 'x-sap-origin': 'https://api.github.com' },
      body: Buffer.from('{}'),
    });
    assert.equal(timedOut.status, 408);
    assert.equal(JSON.parse(timedOut.body.toString()).error, 'confirmation_timeout');
    assert.equal(vaultCalls, 0);

    // 3. Two concurrent cold GETs -> singleflight coalesces to 1 vault call & 1 pre-prompt notification!
    const [g1, g2] = await Promise.all([
      udsRequest({ socketPath, method: 'GET', reqPath: '/user', headers: { 'x-sap-origin': 'https://api.github.com' } }),
      udsRequest({ socketPath, method: 'GET', reqPath: '/user', headers: { 'x-sap-origin': 'https://api.github.com' } }),
    ]);
    assert.equal(g1.status, 200);
    assert.equal(g2.status, 200);
    assert.equal(vaultCalls, 1);
    assert.equal(notifications.filter((n) => n.bindingId === 'gh').length, 1);

    // 4. Approved write -> 200 (uses cached secret)
    const approved = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/repos/acme/app/issues',
      headers: { 'x-sap-origin': 'https://api.github.com' },
      body: Buffer.from('{}'),
    });
    assert.equal(approved.status, 200);

    // 5. Notify write -> 200 + notification dispatched
    const notified = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/repos/acme/app/comments',
      headers: { 'x-sap-origin': 'https://api.github.com' },
      body: Buffer.from('{}'),
    });
    assert.equal(notified.status, 200);
    assert.equal(notifications.filter((n) => n.kind === 'confirm_notify').length, 1);

    // 6. Verify audit log contains confirmMode & confirmOutcome
    const lines = fs.readFileSync(auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[0].confirmMode, 'dialog');
    assert.equal(lines[0].confirmOutcome, 'denied');
    assert.equal(lines[1].confirmOutcome, 'timeout');
    assert.equal(lines[4].confirmMode, 'dialog');
    assert.equal(lines[4].confirmOutcome, 'approved');
    assert.equal(lines[5].confirmMode, 'notify');
    assert.equal(lines[5].confirmOutcome, 'notified');
  } finally {
    await proxy.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.2 adversarial: Allow Once non-caching, cross-method/binding isolation, active shutdown, notify throttling, & client disconnect', async () => {
  // 1. Allow Once does NOT cache; cross-method & cross-binding caches are strictly isolated
  let calls = 0;
  const outcomes = ['0', '120', '120', '120'];
  const mgr = createConfirmationManager({
    maxConcurrentNotifications: 1,
    confirmImpl: async () => {
      calls++;
      return { outcome: 'allow', ttlInput: outcomes.shift() };
    },
    notifyImpl: async () => {
      await new Promise((r) => setTimeout(r, 25));
      return { ok: false };
    },
  });
  const baseReq = {
    bindingId: 'gh',
    origin: 'https://api.github.com',
    method: 'POST',
    pathname: '/repos/a/b/issues',
    queryKeys: [],
    bodyBytes: 0,
    contentType: null,
    confirm: { mode: 'dialog', matchedPatterns: [{ pattern: '/repos/*/*/issues', ttlSeconds: 120 }], effectiveTtlSeconds: 120 },
  };
  assert.equal((await mgr.confirmRequest(baseReq)).outcome, 'approved');
  assert.equal((await mgr.confirmRequest(baseReq)).outcome, 'approved_cached'); // Allow Once did not cache
  assert.equal((await mgr.confirmRequest(baseReq)).outcome, 'cached');
  assert.equal((await mgr.confirmRequest({ ...baseReq, method: 'PATCH' })).outcome, 'approved_cached'); // method isolated
  assert.equal((await mgr.confirmRequest({ ...baseReq, bindingId: 'gh2' })).outcome, 'approved_cached'); // binding isolated
  assert.equal(calls, 4);

  // 2. Notification concurrency cap & error isolation
  const [n1, n2] = await Promise.all([
    mgr.confirmRequest({ ...baseReq, confirm: { mode: 'notify', matchedPatterns: [], effectiveTtlSeconds: 0 } }),
    mgr.confirmRequest({ ...baseReq, confirm: { mode: 'notify', matchedPatterns: [], effectiveTtlSeconds: 0 } }),
  ]);
  assert.equal(n1.ok, true);
  assert.equal(n1.outcome, 'notify_failed');
  assert.equal(n2.ok, true);
  assert.equal(n2.outcome, 'notify_throttled');

  // 3. Active + queued shutdown aborts active signal and rejects queued entry with 503
  let activeAborted = false;
  let entered;
  const enteredP = new Promise((r) => { entered = r; });
  const mgr2 = createConfirmationManager({
    confirmImpl: async ({ signal }) => {
      entered();
      return new Promise((resolve) => {
        signal.addEventListener('abort', () => {
          activeAborted = true;
          resolve({ outcome: 'client_disconnected' });
        }, { once: true });
      });
    },
  });
  const s1 = mgr2.confirmRequest(baseReq);
  await enteredP;
  const s2 = mgr2.confirmRequest(baseReq);
  mgr2.shutdown();
  const [sr1, sr2] = await Promise.all([s1, s2]);
  assert.equal(activeAborted, true);
  assert.equal(sr1.status, 503);
  assert.equal(sr2.status, 503);

  // 4. E2E client disconnect mid-dialog aborts confirmImpl, never touches vault, & logs client_disconnected
  const { dir, socketPath, auditLogPath } = makeTempSockDir();
  const state = validateHostsConfig(makeBaseConfig([{ methods: ['POST'], paths: ['/repos/*/*/issues'], confirm: 'dialog' }]));
  let vaultTouched = 0;
  let dialogAborted = false;
  let dialogStarted;
  const dialogStartedP = new Promise((r) => { dialogStarted = r; });

  const proxy = createProxyServer({
    state,
    vault: createVaultResolver({
      executors: { '1password': async () => { vaultTouched++; return { fields: [] }; } },
    }),
    auditLogPath,
    confirmImpl: async ({ signal }) => {
      dialogStarted();
      return new Promise((resolve) => {
        signal.addEventListener('abort', () => {
          dialogAborted = true;
          resolve({ outcome: 'client_disconnected' });
        }, { once: true });
      });
    },
  });
  await proxy.listen(socketPath);
  try {
    const http = await import('node:http');
    const req = http.request({
      socketPath,
      method: 'POST',
      path: '/repos/acme/app/issues/',
      headers: { 'x-sap-origin': 'https://api.github.com', 'content-length': '2' },
    });
    req.on('error', () => {});
    req.end('{}');
    await dialogStartedP;
    req.destroy();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(dialogAborted, true);
    assert.equal(vaultTouched, 0);
    const auditEntry = JSON.parse(fs.readFileSync(auditLogPath, 'utf8').trim());
    assert.equal(auditEntry.confirmOutcome, 'client_disconnected');
  } finally {
    await proxy.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('tls.extraCaFiles schema validation', () => {
  assert.deepEqual(validateHostsConfig(makeBaseConfig([])).tls.extraCaFiles, []);
  assert.deepEqual(validateHostsConfig(makeBaseConfig([], { tls: { extraCaFiles: ['/etc/ca.pem'] } })).tls.extraCaFiles, ['/etc/ca.pem']);
  assert.throws(() => validateHostsConfig(makeBaseConfig([], { tls: { extraCaFiles: ['rel.pem'] } })), /absolute file paths/);
  assert.throws(() => validateHostsConfig(makeBaseConfig([], { tls: { extraCaFiles: ['/a.pem', '/a.pem'] } })), /twice/);
  assert.throws(() => validateHostsConfig(makeBaseConfig([], { tls: { insecure: true } })), /unknown|insecure/i);
});
