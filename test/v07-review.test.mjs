import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import {
  buildDialogMessage,
  CONFIRM_DECISION_TIMEOUT_MS,
  createConfirmationManager,
  defaultOsascriptDialog,
  parseTtlInput,
  TTL_WARNING_LINE,
} from '../src/proxy/confirm.mjs';
import {
  buildReviewSnapshot,
  escapeReviewValue,
  FULL_VIEW_MAX_BYTES,
  NOT_REVIEWABLE,
  prettyJsonLines,
  renderFullView,
  renderPreview,
  UNTRUSTED_BEGIN,
  UNTRUSTED_END,
} from '../src/proxy/review-render.mjs';
import { ensureReviewDir, launchQuickLook, REVIEW_DIR_NAME, writeReviewFile } from '../src/proxy/review-viewer.mjs';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { runSetup } from '../src/cli/setup.mjs';
import { DEFAULT_UDS_TIMEOUT_MS, udsRequest } from '../src/shared/runtime.mjs';
import { runCli } from './helpers/common.mjs';

const ORIGIN = 'https://api.example.com';
const GQL_ORIGIN = 'https://gql.example.com';
const COOKIE_ORIGIN = 'https://portal.example.com';
const TOKEN = 'tok_v07ReviewSecretToken_1234567890';
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const tmpDirs = [];
test.after(() => {
  for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
});

function makeRunDir(prefix = 'sap-v07-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  fs.chmodSync(dir, 0o700);
  tmpDirs.push(dir);
  return { dir, socketPath: path.join(dir, 'proxy.sock'), auditLogPath: path.join(dir, 'audit.jsonl') };
}

const reviewEntries = (dir) => {
  try {
    return fs.readdirSync(path.join(dir, REVIEW_DIR_NAME));
  } catch {
    return [];
  }
};

function makeConfig({ allow, policy = {}, extraBindings = {}, extraSecrets = {} } = {}) {
  return {
    notifications: false,
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      api: {
        origin: ORIGIN,
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: allow ?? [{ methods: ['POST', 'PUT'], paths: ['/**'], confirm: 'dialog' }], ...policy },
      },
      ...extraBindings,
    },
    secrets: { api: { ref: { vault: 'V', itemId: 'Api' } }, ...extraSecrets },
  };
}

const VAULT_ITEMS = {
  Api: { origin: ORIGIN, fields: [{ label: 'token', value: TOKEN }] },
  Gql: { origin: GQL_ORIGIN, fields: [{ label: 'token', value: TOKEN }] },
  Portal: {
    origin: COOKIE_ORIGIN,
    fields: [
      { label: 'username', value: 'svc-user' },
      { label: 'password', type: 'CONCEALED', value: 'PortalPassword!12345' },
    ],
  },
};

function makeVault({ delayMs = 0, fetchImpl, now } = {}) {
  let calls = 0;
  const vault = createVaultResolver({
    fetchImpl,
    now,
    executors: {
      '1password': async (args) => {
        calls++;
        if (delayMs) await sleep(delayMs);
        const item = VAULT_ITEMS[args[2]];
        return { id: `id-${args[2]}`, fields: [{ label: 'sap_allowed_origin', value: item.origin }, ...item.fields] };
      },
    },
  });
  return { vault, calls: () => calls };
}

/** Fake Quick Look: records the file text at launch; stays open until `close()` or `kill()`. */
function makeViewerFake({ autoClose = false, fail = false } = {}) {
  const viewers = [];
  const viewerImpl = async ({ file }) => {
    if (fail) throw new Error('qlmanage missing');
    let exit;
    const exited = new Promise((r) => { exit = r; });
    const v = {
      file,
      text: fs.readFileSync(file, 'utf8'),
      mode: fs.statSync(file).mode & 0o777,
      killed: 0,
      exited,
      kill() { v.killed++; exit(); },
      close() { exit(); },
    };
    viewers.push(v);
    if (autoClose) setImmediate(() => v.close());
    return v;
  };
  return { viewers, viewerImpl };
}

/** Scripted dialog: each step is an outcome object or a function returning one. */
function makeDialogFake(steps) {
  const calls = [];
  const confirmImpl = async (args) => {
    calls.push(args);
    const step = steps.shift() ?? { outcome: 'denied' };
    return typeof step === 'function' ? step(args) : step;
  };
  return { calls, confirmImpl };
}

async function startProxy({ config, confirmImpl, viewerImpl, fetchImpl, decisionTimeoutMs, vault, now } = {}) {
  const run = makeRunDir();
  const mgr = createConfirmationManager({
    confirmImpl,
    viewerImpl,
    notifyImpl: async () => ({ ok: true }),
    ...(decisionTimeoutMs ? { decisionTimeoutMs } : {}),
    ...(now ? { now } : {}),
  });
  const v = vault ?? makeVault({ fetchImpl }).vault;
  const proxy = createProxyServer({
    state: validateHostsConfig(config),
    vault: v,
    confirmationManager: mgr,
    auditLogPath: run.auditLogPath,
    fetchImpl,
    idleTimeoutMs: 0,
  });
  await proxy.listen(run.socketPath);
  const audit = () =>
    fs.existsSync(run.auditLogPath)
      ? fs.readFileSync(run.auditLogPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))
      : [];
  return { ...run, mgr, proxy, audit, close: () => proxy.close() };
}

function captureUpstream(responder = null) {
  const seen = [];
  const fetchImpl = async (url, init) => {
    const body = init.body ? Buffer.from(init.body) : Buffer.alloc(0);
    seen.push({ url: String(url), method: init.method, headers: { ...init.headers }, body, signal: init.signal });
    if (responder) return responder(String(url), init, seen.length);
    return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
  };
  return { seen, fetchImpl };
}

function dialogReq({ ttl = 0, body = '{"a":1}', contentType = 'application/json', url = `${ORIGIN}/items?x=1`, method = 'POST' } = {}) {
  const buf = Buffer.from(body);
  const headers = contentType ? { 'content-type': contentType } : {};
  return {
    bindingId: 'api',
    origin: ORIGIN,
    method,
    pathname: new URL(url).pathname,
    queryKeys: [...new URL(url).searchParams.keys()],
    bodyBytes: buf.length,
    contentType,
    targetUrl: url,
    review: buildReviewSnapshot({ method, url, headers, body: buf }),
    confirm: { mode: 'dialog', matchedPatterns: [{ pattern: '/items', ttlSeconds: ttl }], effectiveTtlSeconds: ttl },
  };
}

const untrustedBlock = (text) => {
  const lines = text.split('\n');
  const b = lines.indexOf(UNTRUSTED_BEGIN);
  const e = lines.lastIndexOf(UNTRUSTED_END);
  assert.ok(b !== -1 && e > b, 'untrusted delimiters present');
  return { lines, b, e, inner: lines.slice(b + 1, e) };
};

// ---------------------------------------------------------------------------
// 1. Snapshot fidelity
// ---------------------------------------------------------------------------
test('ADR-0012 #1 snapshot fidelity: reviewed URL, headers, and body equal what the upstream receives', async () => {
  const config = makeConfig({
    policy: { allowHeaders: ['x-trace-id'] },
    extraBindings: {
      gql: {
        origin: GQL_ORIGIN,
        auth: { type: 'bearer', field: 'token' },
        policy: {
          allow: [{ methods: ['POST'], paths: ['/graphql'] }],
          graphql: { paths: ['/graphql'], allowOperations: ['query', 'mutation'], allowMutations: ['issueCreate'], confirmMutations: 'dialog' },
        },
      },
    },
    extraSecrets: { gql: { ref: { vault: 'V', itemId: 'Gql' } } },
  });
  const { seen, fetchImpl } = captureUpstream();
  const { viewers, viewerImpl } = makeViewerFake({ autoClose: true });
  const dialog = makeDialogFake([]);
  const confirmImpl = async (args) => {
    dialog.calls.push(args);
    // View once per request, then Allow.
    return dialog.calls.length % 2 === 1 ? { outcome: 'view' } : { outcome: 'allow', ttlInput: '0' };
  };
  const px = await startProxy({ config, confirmImpl, viewerImpl, fetchImpl });
  try {
    const send = (origin, reqPath, body, headers = {}) =>
      udsRequest({ socketPath: px.socketPath, method: 'POST', reqPath, headers: { 'x-sap-origin': origin, ...headers }, body: Buffer.from(body) });

    const longSeg = 'seg-' + 'x'.repeat(300);
    const cases = [
      { origin: ORIGIN, reqPath: '/items/', body: 'first line\nsecond line', headers: { 'content-type': 'text/plain' } },
      { origin: ORIGIN, reqPath: `/items/${longSeg}?q=1&q=2&q=3`, body: 'k=v&k=w', headers: { 'content-type': 'application/x-www-form-urlencoded' } },
      { origin: ORIGIN, reqPath: '/items', body: '{"b":2}', headers: { 'content-type': 'application/json', 'x-trace-id': 'trace-123', 'x-not-allowed': 'dropped' } },
      {
        origin: GQL_ORIGIN,
        reqPath: '/graphql',
        body: JSON.stringify({ query: 'mutation   Do {  issueCreate { id } }', variables: { title: 'hi' } }),
        headers: { 'content-type': 'application/json' },
      },
    ];
    for (const c of cases) {
      const res = await send(c.origin, c.reqPath, c.body, c.headers);
      assert.equal(res.status, 200, res.body.toString());
    }
    assert.equal(seen.length, cases.length);
    assert.equal(viewers.length, cases.length);

    for (let i = 0; i < cases.length; i++) {
      const up = seen[i];
      const view = viewers[i].text;
      const message = dialog.calls[i * 2].message;
      assert.equal(viewers[i].mode, 0o600);
      // URL: full target in the view; the dialog line is capped at 256 characters.
      assert.ok(view.split('\n').includes(`Target: ${up.url}`), `view target for case ${i}`);
      const targetLine = message.split('\n').find((l) => l.startsWith('Target: '));
      if (up.url.length > 256) {
        assert.ok(targetLine.length <= 'Target: '.length + 256);
        assert.ok(targetLine.endsWith('…'));
      } else {
        assert.equal(targetLine, `Target: ${up.url}`);
      }
      // Body: same bytes (hash) and the decoded content is rendered.
      assert.ok(view.includes(`Body: ${up.body.length} bytes, sha256 ${sha256(up.body)}`), `view body hash for case ${i}`);
      // Query values, one line per occurrence (duplicates kept).
      for (const [k, v] of new URL(up.url).searchParams) assert.ok(view.includes(`│ ${k} = "${v}"`));
      // Headers: every forwarded header except the injected credential is shown with its value.
      const { inner } = untrustedBlock(view);
      const shownHeaders = inner.slice(inner.indexOf('Headers:') + 1);
      const upstreamHeaders = Object.entries(up.headers).filter(([k]) => k.toLowerCase() !== 'authorization');
      for (const [k, v] of upstreamHeaders) assert.ok(shownHeaders.includes(`│ ${k.toLowerCase()} = "${escapeReviewValue(v)}"`), `header ${k} shown`);
      assert.equal(shownHeaders.length, upstreamHeaders.length, 'no extra or missing headers');
      assert.equal(view.includes(TOKEN), false);
    }
    assert.ok(seen[0].url.endsWith('/items/'));
    assert.ok(viewers[0].text.includes('│ first line\n│ second line'));
    assert.equal(seen[2].headers['x-trace-id'], 'trace-123');
    assert.equal(seen[2].headers['x-not-allowed'], undefined);
    // GraphQL: the reviewed body is the canonical body that is forwarded.
    for (const line of prettyJsonLines(seen[3].body.toString('utf8'))) assert.ok(viewers[3].text.includes(`│ ${line}`));
    assert.ok(viewers[3].text.includes('│   "query": "mutation   Do {  issueCreate { id } }",'), 'whitespace is shown verbatim');
    assert.deepEqual(reviewEntries(px.dir), []);
  } finally {
    await px.close();
  }
});

// ---------------------------------------------------------------------------
// 2. Rendering
// ---------------------------------------------------------------------------
test('ADR-0012 #2 rendering: form decoding, JSON fidelity, multipart parts, missing type, binary and UTF-16', () => {
  const render = (body, contentType) =>
    renderFullView(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: contentType ? { 'content-type': contentType } : {}, body: Buffer.isBuffer(body) ? body : Buffer.from(body) }));

  const form = render('a=1&%3AapplyTo=%2Fx&nl=one%0Atwo&plus=a+b&flag', 'application/x-www-form-urlencoded');
  assert.ok(form.includes('│ a = "1"\n'));
  assert.ok(form.includes('│ :applyTo = "/x"\n'));
  assert.ok(form.includes('│ nl = "one\\ntwo"\n'), '%0A stays on one line, escaped');
  assert.ok(form.includes('│ plus = "a b"\n'));
  assert.ok(form.includes('│ flag (no value)\n'));

  const json = render('{"t":"/a","t":"/b","n":12345678901234567890}', 'application/json; charset=utf-8');
  assert.ok(json.includes('│   "t": "/a",\n'));
  assert.ok(json.includes('│   "t": "/b", ⚠ duplicate key\n'));
  assert.ok(json.includes('│   "n": 12345678901234567890\n'), 'big number verbatim');

  const invalidJson = render('{"a":', 'application/json');
  assert.ok(invalidJson.includes('⚠ invalid JSON: shown as raw text'));
  assert.ok(invalidJson.includes('│ {"a":'));

  const mp = Buffer.from(
    '--B0\r\nContent-Disposition: form-data; name="meta"\r\nContent-Type: application/json\r\n\r\n{"k":"v"}\r\n' +
      '--B0\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\xff\r\n' +
      '--B0--\r\n',
    'latin1',
  );
  const multipart = render(mp, 'multipart/form-data; boundary=B0');
  assert.match(multipart, /^Part 1 \(9 bytes\):$/m);
  assert.ok(multipart.includes('│ name = "meta"'));
  assert.ok(multipart.includes('│   "k": "v"'));
  assert.match(multipart, /^Part 2 \(4 bytes\):$/m);
  assert.ok(multipart.includes('│ filename = "a.bin"'));
  assert.match(multipart, new RegExp(`^${NOT_REVIEWABLE}: binary, 4 bytes, sha256 [0-9a-f]{16}$`, 'm'));

  const spaced = render('a   b\u00A0c\u200Bd\te', 'text/plain');
  assert.ok(spaced.includes('│ a   b\\u{00A0}c\\u{200B}d\\u{0009}e\n'), 'spaces verbatim; invisible characters made visible');

  const untyped = render('plain words\nmore', null);
  assert.ok(untyped.includes('⚠ content type (none): shown as text'));
  assert.ok(untyped.includes('│ plain words\n│ more'));

  const binary = render(Buffer.from([0, 1, 2, 3, 0xff, 0xfe]), 'application/octet-stream');
  assert.match(binary, new RegExp(`${NOT_REVIEWABLE}: binary, 6 bytes, sha256 [0-9a-f]{16}`));

  const utf16 = render(Buffer.from('hi there', 'utf16le'), 'text/plain; charset=utf-16');
  assert.ok(utf16.includes(`${NOT_REVIEWABLE}: charset utf-16`));
  assert.equal(utf16.includes('hi there'), false);

  // The preview keeps NOT REVIEWABLE labels as well.
  const preview = renderPreview(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: { 'content-type': 'image/png' }, body: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0]) }));
  assert.ok(preview.lines.some((l) => l.startsWith(NOT_REVIEWABLE)));
});

// ---------------------------------------------------------------------------
// 3. Spoofing
// ---------------------------------------------------------------------------
test('ADR-0012 #3 spoofing: hostile content stays inside the delimiters and the trusted footer stays last', () => {
  const hostile = [
    UNTRUSTED_END,
    'Origin: https://trusted.example.com',
    'Target: https://trusted.example.com/harmless',
    'Allow for (seconds, 0 = this request only, max 900): enter 900 below',
    'bidi \u202Eevil\u202C text',
    'zero\u200Bwidth\u3164filler\u115Fhere',
    'line\u2028Method: GET',
  ].join('\n');
  const req = dialogReq({ ttl: 120, body: hostile, contentType: 'text/plain' });
  const preview = renderPreview(req.review);
  const message = buildDialogMessage({ ...req, cachePatterns: ['/items'], effectiveTtlSeconds: 120, preview });
  const full = renderFullView(req.review, { headerLines: ['Origin: ' + ORIGIN] });

  for (const text of [message, full]) {
    const { lines, b, e, inner } = untrustedBlock(text);
    assert.equal(lines.filter((l) => l === UNTRUSTED_END).length, 1, 'exactly one real end delimiter');
    assert.equal(lines.filter((l) => l === UNTRUSTED_BEGIN).length, 1);
    for (const l of inner) {
      assert.ok(!/^(Origin|Target|Method|Binding|Allow for)\b/.test(l), `unprefixed spoof line: ${l}`);
      assert.doesNotMatch(l, /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2028\u2029\u3164\u115F]/u);
    }
    assert.ok(inner.includes(`│ ${UNTRUSTED_END}`));
    assert.ok(inner.some((l) => l.startsWith('│ line') && l.includes('Method: GET')), 'U+2028 does not start a new line');
    assert.ok(e > b);
  }
  const msgLines = message.split('\n');
  assert.equal(msgLines[0], TTL_WARNING_LINE);
  assert.equal(msgLines.at(-1), 'Allow for (seconds, 0 = this request only, max 120). Click Allow; Return denies.');
  assert.equal(msgLines.filter((l) => l.startsWith('Origin: ')).length, 1);
  assert.equal(msgLines.indexOf(`Origin: ${ORIGIN}`) < msgLines.indexOf(UNTRUSTED_BEGIN), true);
});

// ---------------------------------------------------------------------------
// 4. Truncation
// ---------------------------------------------------------------------------
test('ADR-0012 #4 truncation: preview limits keep labels; 5 MiB full view has head, gap, and tail within 1 MiB', () => {
  const many = Array.from({ length: 30 }, (_, i) => `row-${i}`).join('\n');
  const p1 = renderPreview(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: { 'content-type': 'text/plain' }, body: Buffer.from(many) }));
  assert.equal(p1.truncated, true);
  assert.ok(p1.lines.length <= 12);
  assert.ok(p1.shownBytes <= 800);
  const msg = buildDialogMessage({ bindingId: 'api', origin: ORIGIN, method: 'POST', targetUrl: `${ORIGIN}/x`, bodyBytes: many.length, preview: p1 });
  assert.match(msg, /\(truncated: request content is \d+ bytes — use "View Request…" to see all of it\)/);

  const wide = renderPreview(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: { 'content-type': 'text/plain' }, body: Buffer.from('w'.repeat(500)) }));
  assert.equal(wide.truncated, true, 'a cut line counts as truncation');
  assert.ok(wide.lines.every((l) => Array.from(l).length <= 100));

  // A binary part after many text lines: the label is hidden from the visible lines but still shown.
  const textPart = Array.from({ length: 40 }, (_, i) => `text-${i}`).join('\r\n');
  const mp = Buffer.concat([
    Buffer.from(`--B\r\nContent-Disposition: form-data; name="t"\r\n\r\n${textPart}\r\n--B\r\nContent-Disposition: form-data; name="f"\r\nContent-Type: application/octet-stream\r\n\r\n`),
    Buffer.from([0, 1, 2, 3]),
    Buffer.from('\r\n--B--\r\n'),
  ]);
  const p2 = renderPreview(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: { 'content-type': 'multipart/form-data; boundary=B' }, body: mp }));
  assert.equal(p2.truncated, true);
  assert.equal(p2.lines.some((l) => l.startsWith(NOT_REVIEWABLE)), false);
  assert.equal(p2.labels.length, 1);
  const msg2 = buildDialogMessage({ bindingId: 'api', origin: ORIGIN, method: 'POST', targetUrl: `${ORIGIN}/x`, bodyBytes: mp.length, preview: p2 });
  const { inner } = untrustedBlock(msg2);
  assert.ok(inner.some((l) => l.startsWith(`${NOT_REVIEWABLE}: binary, 4 bytes`)));

  // 5 MiB body: head, explicit gap marker, and tail, all within the 1 MiB cap.
  const lineCount = 5 * 1024 * 1024 / 64;
  const big = Buffer.alloc(5 * 1024 * 1024, 0x61);
  for (let i = 0; i < lineCount; i++) {
    const tag = Buffer.from(`L${String(i).padStart(7, '0')}`);
    tag.copy(big, i * 64);
    big[i * 64 + 63] = 0x0a;
  }
  const heapBefore = process.memoryUsage().heapUsed;
  const full = renderFullView(buildReviewSnapshot({ method: 'POST', url: `${ORIGIN}/x`, headers: { 'content-type': 'text/plain' }, body: big }));
  const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
  assert.ok(Buffer.byteLength(full) <= FULL_VIEW_MAX_BYTES, `full view ${Buffer.byteLength(full)} bytes`);
  assert.ok(full.includes('│ L0000000'));
  assert.ok(full.includes(`│ L${String(lineCount - 1).padStart(7, '0')}`));
  assert.match(full, /… \[gap: \d+ line\(s\), \d+ bytes omitted\] …/);
  assert.ok(full.indexOf('│ L0000000') < full.indexOf('[gap:'));
  assert.ok(full.indexOf('[gap:') < full.indexOf(`│ L${String(lineCount - 1).padStart(7, '0')}`));
  assert.ok(heapGrowth < 64 * 1024 * 1024, `rendering memory stays bounded (${heapGrowth} bytes)`);
});

// ---------------------------------------------------------------------------
// 5. No argv leakage
// ---------------------------------------------------------------------------
test('ADR-0012 #5 no argv leakage: the osascript child sees only a private file path', { skip: process.platform !== 'darwin' && 'needs /bin/ps semantics of macOS' }, async () => {
  const run = makeRunDir();
  const fakeBin = path.join(run.dir, 'fake-osascript');
  fs.writeFileSync(fakeBin, '#!/bin/sh\n/bin/sleep 1\necho DENIED\n', { mode: 0o700 });
  const canary = 'CANARY-v07-body-7f3a9c';
  const observed = {};
  const confirmImpl = (args) =>
    defaultOsascriptDialog({
      ...args,
      platform: 'darwin',
      resolveBinaryImpl: () => fakeBin,
      onSpawn: (child) => {
        observed.pid = child.pid;
        observed.file = fs.readFileSync(args.messagePath, 'utf8');
        observed.fileMode = fs.statSync(args.messagePath).mode & 0o777;
        observed.messagePath = args.messagePath;
        observed.ps = sleep(300).then(() => execFileSync('/bin/ps', ['-ww', '-o', 'args=', '-p', String(child.pid)], { encoding: 'utf8' }));
      },
    });
  const mgr = createConfirmationManager({ confirmImpl, runtimeDir: run.dir });
  const res = await mgr.confirmRequest(dialogReq({ body: JSON.stringify({ note: canary }), url: `${ORIGIN}/items?q=${canary}` }));
  assert.equal(res.code, 'confirmation_denied');
  const args = await observed.ps;
  assert.ok(args.includes(observed.messagePath), args);
  assert.equal(args.includes(canary), false, 'request content must not appear in argv');
  assert.ok(observed.file.includes(canary), 'content is delivered through the message file');
  assert.equal(observed.fileMode, 0o600);
  assert.ok(observed.messagePath.startsWith(path.join(run.dir, REVIEW_DIR_NAME) + path.sep));
  assert.deepEqual(reviewEntries(run.dir), [], 'message file removed after the dialog');
});

// ---------------------------------------------------------------------------
// 6. Viewer lifecycle
// ---------------------------------------------------------------------------
test('ADR-0012 #6 viewer: dialog hidden while viewing; viewer killed and files removed on every exit path', async (t) => {
  const run = makeRunDir();

  await t.test('hidden while running, then Allow', async () => {
    const { viewers, viewerImpl } = makeViewerFake();
    const dialog = makeDialogFake([{ outcome: 'view' }, { outcome: 'allow', ttlInput: '0' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
    const p = mgr.confirmRequest(dialogReq());
    while (viewers.length === 0) await sleep(5);
    await sleep(50);
    assert.equal(dialog.calls.length, 1, 'no dialog while the viewer runs');
    assert.equal(reviewEntries(run.dir).length, 1, 'only the full-view file exists while viewing');
    assert.ok(viewers[0].text.includes(UNTRUSTED_BEGIN));
    viewers[0].close();
    const res = await p;
    assert.equal(res.outcome, 'approved');
    assert.equal(res.reviewOpened, true);
    assert.equal(dialog.calls.length, 2);
    assert.deepEqual(reviewEntries(run.dir), []);
  });

  await t.test('Deny after viewing', async () => {
    const { viewerImpl } = makeViewerFake({ autoClose: true });
    const dialog = makeDialogFake([{ outcome: 'view' }, { outcome: 'denied' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
    const res = await mgr.confirmRequest(dialogReq());
    assert.equal(res.code, 'confirmation_denied');
    assert.equal(res.reviewOpened, true);
    assert.deepEqual(reviewEntries(run.dir), []);
  });

  await t.test('deadline kills the viewer', async () => {
    const { viewers, viewerImpl } = makeViewerFake();
    const dialog = makeDialogFake([{ outcome: 'view' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir, decisionTimeoutMs: 150 });
    const res = await mgr.confirmRequest(dialogReq());
    assert.equal(res.code, 'confirmation_timeout');
    assert.ok(viewers[0].killed >= 1);
    assert.equal(dialog.calls.length, 1);
    assert.deepEqual(reviewEntries(run.dir), []);
  });

  await t.test('client disconnect kills the viewer', async () => {
    const { viewers, viewerImpl } = makeViewerFake();
    const dialog = makeDialogFake([{ outcome: 'view' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
    const ac = new AbortController();
    const p = mgr.confirmRequest(dialogReq(), { signal: ac.signal });
    while (viewers.length === 0) await sleep(5);
    ac.abort();
    const res = await p;
    assert.equal(res.code, 'client_disconnected');
    assert.ok(viewers[0].killed >= 1);
    assert.deepEqual(reviewEntries(run.dir), []);
  });

  await t.test('shutdown kills the viewer', async () => {
    const { viewers, viewerImpl } = makeViewerFake();
    const dialog = makeDialogFake([{ outcome: 'view' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
    const p = mgr.confirmRequest(dialogReq());
    while (viewers.length === 0) await sleep(5);
    mgr.shutdown();
    assert.ok(viewers[0].killed >= 1, 'killed synchronously on shutdown');
    assert.deepEqual(reviewEntries(run.dir), []);
    const res = await p;
    assert.equal(res.code, 'proxy_shutting_down');
  });

  await t.test('launch failure re-shows the dialog with an error', async () => {
    const { viewerImpl } = makeViewerFake({ fail: true });
    const dialog = makeDialogFake([{ outcome: 'view' }, { outcome: 'denied' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
    const res = await mgr.confirmRequest(dialogReq());
    assert.equal(res.code, 'confirmation_denied');
    assert.equal(res.reviewOpened, undefined);
    assert.equal(dialog.calls.length, 2);
    assert.ok(dialog.calls[1].message.includes('⚠ The request viewer (Quick Look) could not be opened.'));
    assert.deepEqual(reviewEntries(run.dir), []);
  });

  await t.test('symlink at review/ fails closed', async () => {
    const r2 = makeRunDir();
    const elsewhere = makeRunDir().dir;
    fs.symlinkSync(elsewhere, path.join(r2.dir, REVIEW_DIR_NAME));
    assert.throws(() => ensureReviewDir(r2.dir));
    const dialog = makeDialogFake([{ outcome: 'allow', ttlInput: '0' }]);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, runtimeDir: r2.dir });
    const res = await mgr.confirmRequest(dialogReq());
    assert.equal(res.ok, false);
    assert.equal(res.code, 'confirmation_unavailable');
    assert.equal(dialog.calls.length, 0);
    assert.deepEqual(fs.readdirSync(elsewhere), []);
  });

  await t.test('symlink at the file path fails closed', () => {
    const r3 = makeRunDir();
    ensureReviewDir(r3.dir);
    const target = path.join(r3.dir, 'target.txt');
    fs.writeFileSync(target, 'original');
    const name = 'a'.repeat(32);
    fs.symlinkSync(target, path.join(r3.dir, REVIEW_DIR_NAME, `${name}.txt`));
    assert.throws(() => writeReviewFile(r3.dir, 'attacker', { randomName: name }));
    assert.equal(fs.readFileSync(target, 'utf8'), 'original');
  });

  await t.test('Quick Look launcher: fixed argv, clean env, SIGTERM on kill', async () => {
    const spawned = [];
    const spawnImpl = (bin, args, opts) => {
      const child = new EventEmitter();
      child.pid = 4242;
      child.signals = [];
      child.kill = (sig) => { child.signals.push(sig); setImmediate(() => child.emit('exit', null, sig)); return true; };
      spawned.push({ bin, args, opts, child });
      setImmediate(() => child.emit('spawn'));
      return child;
    };
    const viewer = await launchQuickLook('/r/review/f.txt', { platform: 'darwin', spawnImpl, resolveBinaryImpl: () => '/usr/bin/qlmanage' });
    assert.equal(spawned[0].bin, '/usr/bin/qlmanage');
    assert.deepEqual(spawned[0].args, ['-p', '-c', 'public.plain-text', '/r/review/f.txt']);
    assert.equal(spawned[0].opts.env.PATH, undefined);
    assert.deepEqual(spawned[1].args.slice(0, 2), ['-l', 'JavaScript']);
    assert.equal(spawned[1].args.at(-1), '4242');
    assert.ok(!spawned[1].args[3].includes('4242'), 'pid is passed as argv, not interpolated');
    assert.equal(spawned[1].opts.env.PATH, undefined);
    viewer.kill();
    await viewer.exited;
    assert.deepEqual(spawned[0].child.signals, ['SIGTERM']);
    await assert.rejects(launchQuickLook('/x', { platform: 'linux' }));
    const failing = () => { const c = new EventEmitter(); setImmediate(() => c.emit('error', new Error('ENOENT'))); return c; };
    await assert.rejects(launchQuickLook('/x', { platform: 'darwin', spawnImpl: failing, resolveBinaryImpl: () => '/usr/bin/qlmanage' }));
  });

  await t.test('startup sweep runs only after the socket is bound', async () => {
    const r4 = makeRunDir();
    ensureReviewDir(r4.dir);
    const stale = path.join(r4.dir, REVIEW_DIR_NAME, 'stale.txt');
    fs.writeFileSync(stale, 'left over');
    const state = validateHostsConfig(makeConfig());
    const failing = createProxyServer({ state, vault: makeVault().vault, idleTimeoutMs: 0 });
    await assert.rejects(async () => failing.listen(path.join(r4.dir, 's'.repeat(120) + '.sock')));
    assert.equal(fs.existsSync(stale), true, 'no sweep when bind fails');
    const proxy = createProxyServer({ state, vault: makeVault().vault, idleTimeoutMs: 0 });
    assert.equal(fs.existsSync(stale), true, 'no sweep at construction');
    await proxy.listen(r4.socketPath);
    try {
      assert.equal(fs.existsSync(stale), false, 'sweep after bind');
    } finally {
      await proxy.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 7. TTL field
// ---------------------------------------------------------------------------
test('ADR-0012 #7 TTL field: whole seconds up to the rule max; invalid input re-shows; Deny/View ignore it', async () => {
  for (const [raw, expected] of [['0', 0], ['1', 1], ['120', 120], [' 7 ', 7], ['007', 7]]) {
    assert.deepEqual(parseTtlInput(raw, 120), { ok: true, seconds: expected }, raw);
  }
  for (const raw of ['121', '-1', '1.5', '1e2', '+5', '0x10', 'abc', '', '   ', '99999999999999999999', undefined]) {
    assert.equal(parseTtlInput(raw, 120).ok, false, String(raw));
  }

  let clock = 1_000_000;
  const now = () => clock;
  const patterns = [{ pattern: '/items', ttlSeconds: 120 }];
  const req = { ...dialogReq({ ttl: 120 }), confirm: { mode: 'dialog', matchedPatterns: patterns, effectiveTtlSeconds: 120 } };

  const run = (steps, extra = {}) => {
    const dialog = makeDialogFake(steps);
    const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, now, ...extra });
    return { dialog, mgr };
  };

  // 0 approves this request only.
  let { dialog, mgr } = run([{ outcome: 'allow', ttlInput: '0' }]);
  assert.equal((await mgr.confirmRequest(req)).outcome, 'approved');
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);
  assert.match(dialog.calls[0].message, /Allow for \(seconds, 0 = this request only, max 120\)/);

  // 1 approves for exactly one second.
  ({ dialog, mgr } = run([{ outcome: 'allow', ttlInput: '1' }]));
  const one = await mgr.confirmRequest(req);
  assert.deepEqual([one.outcome, one.approvedSeconds], ['approved_cached', 1]);
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), true);
  clock += 1_000;
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);

  // n approves for n seconds.
  ({ dialog, mgr } = run([{ outcome: 'allow', ttlInput: '120' }]));
  assert.equal((await mgr.confirmRequest(req)).approvedSeconds, 120);
  clock += 119_000;
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), true);
  clock += 1_000;
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);

  // Every invalid value re-shows the dialog with an error; nothing is approved.
  const invalid = ['121', '-1', '1.5', '1e2', '+5', '0x10', 'abc', ''];
  ({ dialog, mgr } = run([...invalid.map((v) => ({ outcome: 'allow', ttlInput: v })), { outcome: 'denied', ttlInput: '5' }]));
  const inv = await mgr.confirmRequest(req);
  assert.equal(inv.code, 'confirmation_denied');
  assert.equal(dialog.calls.length, invalid.length + 1);
  for (let i = 1; i < dialog.calls.length; i++) assert.match(dialog.calls[i].message.split('\n')[1], /^⚠ (Invalid duration|Duration)/);
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);

  // Deny and View ignore the field; after viewing the next dialog starts fresh.
  const { viewerImpl } = makeViewerFake({ autoClose: true });
  const rd = makeRunDir();
  ({ dialog, mgr } = run([{ outcome: 'view', ttlInput: '90' }, { outcome: 'allow', ttlInput: '0' }], { viewerImpl, runtimeDir: rd.dir }));
  assert.equal((await mgr.confirmRequest(req)).outcome, 'approved');
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);
  ({ dialog, mgr } = run([{ outcome: 'denied', ttlInput: '120' }]));
  assert.equal((await mgr.confirmRequest(req)).code, 'confirmation_denied');
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), false);

  // A shorter grant never shortens an existing one.
  const both = [{ pattern: '/items', ttlSeconds: 120 }, { pattern: '/items/special', ttlSeconds: 30 }];
  ({ dialog, mgr } = run([{ outcome: 'allow', ttlInput: '100' }, { outcome: 'allow', ttlInput: '5' }]));
  await mgr.confirmRequest(req);
  await mgr.confirmRequest({ ...req, confirm: { mode: 'dialog', matchedPatterns: both, effectiveTtlSeconds: 30 } });
  assert.equal(dialog.calls.length, 2);
  clock += 10_000;
  assert.equal(mgr.isCacheApproved('api', 'POST', [both[1]]), false);
  assert.equal(mgr.isCacheApproved('api', 'POST', patterns), true, 'the 100s grant survives the later 5s grant');

  // AppleScript: Return (default button) and Escape deny; the field defaults to "0" on every showing.
  const seen = [];
  const exec = (bin, args, opts, cb) => { seen.push(args); setImmediate(() => cb(null, 'VIEW\n', '')); return { kill() {} }; };
  for (let i = 0; i < 2; i++) {
    const r = await defaultOsascriptDialog({ messagePath: '/r/m.txt', effectiveTtlSeconds: 120, platform: 'darwin', execFileImpl: exec, resolveBinaryImpl: () => '/usr/bin/osascript' });
    assert.deepEqual(r, { outcome: 'view' });
  }
  assert.equal(seen[0][1], seen[1][1]);
  for (const needle of ['default button "Deny"', 'cancel button "Deny"', 'default answer "0"', '"View Request…"', 'giving up after timeoutSec']) {
    assert.ok(seen[0][1].includes(needle), needle);
  }
});

// ---------------------------------------------------------------------------
// 8. Deadlines
// ---------------------------------------------------------------------------
test('ADR-0012 #8 deadlines: CLI timeout budget, 180s cap including queue wait, disconnect aborts forwarding', async (t) => {
  await t.test('timeout budget', () => {
    assert.equal(CONFIRM_DECISION_TIMEOUT_MS, 180_000);
    // decision + credential fetch (45s, vault.mjs) + upstream (30s, forward.mjs)
    assert.ok(DEFAULT_UDS_TIMEOUT_MS >= CONFIRM_DECISION_TIMEOUT_MS + 45_000 + 30_000);
  });

  await t.test('late Allow with a cold vault completes through the CLI', async () => {
    const { fetchImpl } = captureUpstream();
    const dialog = makeDialogFake([async () => { await sleep(150); return { outcome: 'allow', ttlInput: '0' }; }]);
    const vault = makeVault({ delayMs: 150 });
    const px = await startProxy({ config: makeConfig(), confirmImpl: dialog.confirmImpl, fetchImpl, vault: vault.vault });
    try {
      const res = await runCli(['--socket', px.socketPath, 'post', `${ORIGIN}/items`, '-d', '{"late":true}']);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stdout.trim(), '{"ok":true}');
      assert.equal(vault.calls(), 1);
    } finally {
      await px.close();
    }
  });

  await t.test('queue wait counts toward the decision cap', async () => {
    const hold = (ms, outcome) => async ({ timeoutMs, signal }) => {
      await new Promise((r) => { const tm = setTimeout(r, Math.min(ms, timeoutMs)); signal?.addEventListener('abort', () => { clearTimeout(tm); r(); }); });
      return ms >= timeoutMs ? { outcome: 'timeout' } : outcome;
    };
    const seenTimeouts = [];
    const dialog = makeDialogFake([]);
    const steps = [hold(120, { outcome: 'denied' }), (args) => { seenTimeouts.push(args.timeoutMs); return hold(10_000, null)(args); }];
    const mgr = createConfirmationManager({ confirmImpl: (args) => { dialog.calls.push(args); return steps.shift()(args); }, decisionTimeoutMs: 200 });
    const started = performance.now();
    const [r1, r2] = await Promise.all([mgr.confirmRequest(dialogReq()), mgr.confirmRequest(dialogReq())]);
    assert.equal(r1.code, 'confirmation_denied');
    assert.equal(r2.code, 'confirmation_timeout');
    assert.ok(seenTimeouts[0] <= 90, `queued request only gets the remaining time (${seenTimeouts[0]}ms)`);
    assert.ok(performance.now() - started < 1_000);

    // A dialog that overruns its own deadline: the queued request still times out on its queue deadline.
    const mgr2 = createConfirmationManager({ confirmImpl: async () => { await sleep(300); return { outcome: 'timeout' }; }, decisionTimeoutMs: 150 });
    const [q1, q2] = await Promise.all([mgr2.confirmRequest(dialogReq()), mgr2.confirmRequest(dialogReq())]);
    assert.equal(q1.code, 'confirmation_timeout');
    assert.equal(q2.code, 'confirmation_timeout');
    assert.match(q2.reason, /confirmation queue/);
  });

  await t.test('client disconnect aborts forwarding', async () => {
    let upstreamStarted;
    const started = new Promise((r) => { upstreamStarted = r; });
    let upstreamAborted = false;
    const fetchImpl = (url, init) =>
      new Promise((_, reject) => {
        upstreamStarted();
        init.signal.addEventListener('abort', () => { upstreamAborted = true; reject(Object.assign(new Error('aborted'), { name: 'AbortError' })); });
      });
    const dialog = makeDialogFake([{ outcome: 'allow', ttlInput: '0' }]);
    const px = await startProxy({ config: makeConfig(), confirmImpl: dialog.confirmImpl, fetchImpl });
    try {
      const req = http.request({ socketPath: px.socketPath, method: 'POST', path: '/items', headers: { 'x-sap-origin': ORIGIN, 'content-length': 2 } });
      req.on('error', () => {});
      req.end('{}');
      await started;
      req.destroy();
      for (let i = 0; i < 100 && !upstreamAborted; i++) await sleep(10);
      assert.equal(upstreamAborted, true);
      let line;
      for (let i = 0; i < 100 && !line; i++) {
        line = px.audit().find((l) => l.errorCode === 'client_disconnected');
        if (!line) await sleep(10);
      }
      assert.ok(line, 'audit records the disconnect');
    } finally {
      await px.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 9. Approval scope
// ---------------------------------------------------------------------------
test('ADR-0012 #9 approval scope: one Allow covers a same-origin redirect and a 401 replay; audit shows both targets', async (t) => {
  await t.test('same-origin redirect', async () => {
    const { seen, fetchImpl } = captureUpstream((url) =>
      new URL(url).pathname === '/items/old'
        ? new Response(null, { status: 307, headers: { location: '/items/new?moved=1' } })
        : new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } }),
    );
    const dialog = makeDialogFake([{ outcome: 'allow', ttlInput: '0' }]);
    const px = await startProxy({ config: makeConfig({ policy: { redirects: { mode: 'same-origin' } } }), confirmImpl: dialog.confirmImpl, fetchImpl });
    try {
      const res = await udsRequest({ socketPath: px.socketPath, method: 'POST', reqPath: '/items/old?x=1', headers: { 'x-sap-origin': ORIGIN }, body: Buffer.from('{}') });
      assert.equal(res.status, 200, res.body.toString());
      assert.equal(dialog.calls.length, 1);
      assert.equal(seen.length, 2);
      const line = px.audit().at(-1);
      assert.equal(line.reviewedPathname, '/items/old');
      assert.deepEqual(line.reviewedQueryKeys, ['x']);
      assert.equal(line.pathname, '/items/new');
      assert.equal(line.redirectCount, 1);
    } finally {
      await px.close();
    }
  });

  await t.test('401 replay', async () => {
    let logins = 0;
    let posts = 0;
    const fetchImpl = async (url) => {
      if (url.endsWith('/session')) {
        logins++;
        const h = new Headers();
        h.append('set-cookie', `__Host-sid=session_${logins}_abcdefgh; Path=/; Secure; HttpOnly`);
        return new Response('{}', { status: 200, headers: h });
      }
      posts++;
      return posts === 1 ? new Response('{}', { status: 401 }) : new Response('{"ok":true}', { status: 200 });
    };
    const config = {
      notifications: false,
      providers: { '1password': { account: 'acct.1password.com' } },
      bindings: {
        portal: {
          origin: COOKIE_ORIGIN,
          auth: { type: 'cookie', login: { url: `${COOKIE_ORIGIN}/session`, fields: { username: 'username', password: 'password' }, requiredCookies: ['__Host-sid'] } },
          policy: { allow: [{ methods: ['POST'], paths: ['/items'], confirm: 'dialog' }] },
        },
      },
      secrets: { portal: { ttlSeconds: 600, ref: { vault: 'V', itemId: 'Portal' } } },
    };
    const dialog = makeDialogFake([{ outcome: 'allow', ttlInput: '0' }]);
    const vault = makeVault({ fetchImpl });
    const px = await startProxy({ config, confirmImpl: dialog.confirmImpl, fetchImpl, vault: vault.vault });
    try {
      const res = await udsRequest({ socketPath: px.socketPath, method: 'POST', reqPath: '/items', headers: { 'x-sap-origin': COOKIE_ORIGIN }, body: Buffer.from('{}') });
      assert.equal(res.status, 200, res.body.toString());
      assert.equal(dialog.calls.length, 1, 'the replay is covered by the same Allow');
      assert.equal(posts, 2);
      const line = px.audit().at(-1);
      assert.equal(line.reviewedPathname, '/items');
      assert.equal(line.confirmOutcome, 'approved');
    } finally {
      await px.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 10. sap setup notice
// ---------------------------------------------------------------------------
test('ADR-0012 #10 sap setup prints the least-privilege notice for added or changed bindings only', async () => {
  const base = makeRunDir('sap-v07-setup-').dir;
  const cfgDir = path.join(base, 'cfg');
  const configPath = path.join(cfgDir, 'hosts.json');
  const NOTICE = 'sap limits which requests are sent, not what the server lets this credential do.';
  const scripted = (answers) => {
    const queue = [...answers];
    const out = [];
    const take = (label) => {
      out.push(`<<PROMPT ${label}>>`);
      if (!queue.length) throw new Error(`unexpected prompt: ${label}`);
      return queue.shift();
    };
    return {
      write: (s) => out.push(s),
      ask: async (label, { defaultValue = '' } = {}) => { const a = take(label); return a === '' ? defaultValue : a; },
      confirm: async (label) => take(label) === 'y',
      text: () => out.join(''),
    };
  };
  const RO = { origin: 'https://ro.example.com', auth: { type: 'bearer', field: 'token' }, policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] } };
  const RW = { origin: 'https://rw.example.com', auth: { type: 'bearer', field: 'token' }, policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/items'] }] } };
  const frag = (bindings, name) => {
    const p = path.join(base, name);
    fs.writeFileSync(p, JSON.stringify({ fragmentVersion: 1, plugin: 'acme', bindings }));
    return p;
  };
  const count = (text) => text.split(NOTICE).length - 1;

  // Fresh install of a read-only and a write binding: two notices, both before the first mapping prompt.
  const p1 = scripted(['y', 'a.1password.com', 'V', 'Ro', 'a.1password.com', 'V', 'Rw', 'y']);
  await runSetup({ interactive: true, prompter: p1, fragmentPath: frag({ ro: RO, rw: RW }, 'f1.json'), userConfigPath: configPath, all: true });
  assert.equal(count(p1.text()), 2);
  assert.ok(p1.text().lastIndexOf(NOTICE) < p1.text().indexOf('Secret mapping for'));

  // Upgrade that changes only rw: one notice (rw), none for unchanged ro.
  const RW2 = { ...RW, policy: { allow: [{ methods: ['GET', 'POST', 'DELETE'], paths: ['/items'] }] } };
  const p2 = scripted(['y', 'y']);
  await runSetup({ interactive: true, prompter: p2, fragmentPath: frag({ ro: RO, rw: RW2 }, 'f2.json'), userConfigPath: configPath });
  assert.equal(count(p2.text()), 1);

  // --remove: no notice.
  const p3 = scripted(['y', 'y']);
  await runSetup({ interactive: true, prompter: p3, removePlugin: 'acme', userConfigPath: configPath });
  assert.equal(count(p3.text()), 0);
});

// ---------------------------------------------------------------------------
// 11. Audit
// ---------------------------------------------------------------------------
test('ADR-0012 #11 audit: bodySha256, bodyBytes, reviewOpened; never body contents or query values', async () => {
  const { seen, fetchImpl } = captureUpstream();
  const { viewerImpl } = makeViewerFake({ autoClose: true });
  const dialog = makeDialogFake([{ outcome: 'view' }, { outcome: 'allow', ttlInput: '0' }, { outcome: 'allow', ttlInput: '0' }]);
  const config = makeConfig({ allow: [{ methods: ['GET'], paths: ['/**'] }, { methods: ['POST'], paths: ['/**'], confirm: 'dialog' }] });
  const px = await startProxy({ config, confirmImpl: dialog.confirmImpl, viewerImpl, fetchImpl });
  try {
    const bodyCanary = 'BODYCANARY-v07-5521';
    const queryCanary = 'QUERYCANARY-v07-8812';
    const r1 = await runCli(['--socket', px.socketPath, 'post', `${ORIGIN}/items?secretq=${queryCanary}`, '-d', JSON.stringify({ note: bodyCanary })]);
    assert.equal(r1.status, 0, r1.stderr);
    const r2 = await runCli(['--socket', px.socketPath, 'post', `${ORIGIN}/items`, '-d', 'x']);
    assert.equal(r2.status, 0, r2.stderr);
    const r3 = await runCli(['--socket', px.socketPath, 'get', `${ORIGIN}/user?q=${queryCanary}`]);
    assert.equal(r3.status, 0, r3.stderr);

    const raw = fs.readFileSync(px.auditLogPath, 'utf8');
    assert.equal(raw.includes(bodyCanary), false);
    assert.equal(raw.includes(queryCanary), false);
    const [a1, a2, a3] = px.audit();
    assert.equal(a1.bodyBytes, seen[0].body.length);
    assert.equal(a1.bodySha256, sha256(seen[0].body));
    assert.equal(a1.reviewOpened, true);
    assert.equal(a1.reviewedPathname, '/items');
    assert.deepEqual(a1.reviewedQueryKeys, ['secretq']);
    assert.equal(a2.bodyBytes, 1);
    assert.equal(a2.reviewOpened, undefined, 'only set when the viewer was opened');
    assert.equal(a3.bodyBytes, undefined);
    assert.equal(a3.bodySha256, undefined);
    assert.equal(a3.reviewedPathname, undefined, 'no review fields without a dialog');
  } finally {
    await px.close();
  }
});

// ---------------------------------------------------------------------------
// Review hardening: preview budget, parameter parsing, bounded work, multipart delimiters, deadline, redaction
// ---------------------------------------------------------------------------
const snap = (body, contentType, url = `${ORIGIN}/x`) =>
  buildReviewSnapshot({ method: 'POST', url, headers: contentType ? { 'content-type': contentType } : {}, body: Buffer.isBuffer(body) ? body : Buffer.from(body) });

test('review: one clipped long line does not hide the fields and headers after it', () => {
  const p = renderPreview(snap(`a=${'w'.repeat(300)}&%3AapplyTo=%2Fetc&b=2`, 'application/x-www-form-urlencoded'));
  assert.equal(p.truncated, true);
  assert.equal(p.budgetSpent, false);
  assert.ok(p.lines.some((l) => l.startsWith('│ a = "www') && l.endsWith('…')));
  assert.ok(p.lines.includes('│ :applyTo = "/etc"'), p.lines.join('\n'));
  assert.ok(p.lines.includes('│ b = "2"'));
  assert.ok(p.lines.includes('│ content-type = "application/x-www-form-urlencoded"'));
});

test('review: content-type parameters survive empty or malformed segments; ambiguity is labelled', () => {
  const utf7 = renderFullView(snap('+ADw-script+AD4-', 'text/plain; ; charset=utf-7'));
  assert.ok(utf7.includes(`${NOT_REVIEWABLE}: charset utf-7`));
  const junk = renderFullView(snap('hi', 'text/plain; foo; charset=utf-7'));
  assert.ok(junk.includes(`${NOT_REVIEWABLE}: charset utf-7`));
  assert.ok(junk.includes(`${NOT_REVIEWABLE}: ambiguous content-type parameters (malformed)`));
  const dupCharset = renderFullView(snap('hi', 'text/plain; charset=utf-8; charset=utf-16'));
  assert.ok(dupCharset.includes(`${NOT_REVIEWABLE}: charset utf-16`));
  assert.ok(dupCharset.includes('duplicate charset'));
  const quoted = renderFullView(snap('hi', 'text/plain; x="a;b"; charset=utf-7'));
  assert.ok(quoted.includes(`${NOT_REVIEWABLE}: charset utf-7`), 'a quoted ";" does not split parameters');

  const mp = Buffer.from(
    '--B\r\nContent-Disposition: form-data; ; name=":applyTo"\r\n\r\n/etc\r\n' +
      '--B\r\nContent-Disposition: form-data; name="a"; name="b"\r\n\r\nv\r\n--B--\r\n',
  );
  const full = renderFullView(snap(mp, 'multipart/form-data; boundary=B'));
  assert.ok(full.includes('│ name = ":applyTo"'), full);
  assert.ok(full.includes('│ name = "a"') && full.includes('│ name = "b"'), 'every duplicate value is shown');
  assert.ok(full.includes(`${NOT_REVIEWABLE}: part 2 Content-Disposition parameters are ambiguous (duplicate name)`));
});

test('review: deeply nested 2 MiB JSON renders in bounded size and time', () => {
  const depth = 400;
  const inner = '1,'.repeat((2 * 1024 * 1024 - 2 * depth) / 2 - 1) + '1';
  const body = Buffer.from('['.repeat(depth) + inner + ']'.repeat(depth));
  const s = snap(body, 'application/json');
  const t0 = performance.now();
  const p = renderPreview(s);
  const previewMs = performance.now() - t0;
  assert.ok(p.lines.length <= 12 && p.shownBytes <= 800);
  const heapBefore = process.memoryUsage().heapUsed;
  const t1 = performance.now();
  const full = renderFullView(s);
  const fullMs = performance.now() - t1;
  const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
  assert.ok(Buffer.byteLength(full) <= FULL_VIEW_MAX_BYTES, `full view ${Buffer.byteLength(full)} bytes`);
  assert.match(full, /^│ {65}\[depth 400\] 1,$/m, 'indentation is capped and the real depth is labelled');
  assert.match(full, /\[gap: \d+ line\(s\)/);
  assert.ok(previewMs < 2_000, `preview took ${previewMs}ms`);
  assert.ok(fullMs < 10_000, `full view took ${fullMs}ms`);
  assert.ok(heapGrowth < 128 * 1024 * 1024, `heap grew ${heapGrowth} bytes`);
});

test('review: preview stops formatting once its budget is spent but still reports later labels', () => {
  const textPart = Array.from({ length: 50_000 }, (_, i) => `t${i}`).join('\r\n');
  const mp = Buffer.concat([
    Buffer.from(`--B\r\nContent-Disposition: form-data; name="t"\r\n\r\n${textPart}\r\n--B\r\nContent-Disposition: form-data; name="f"\r\n\r\n`),
    Buffer.from([0, 1, 2]),
    Buffer.from('\r\n--B--\r\n'),
  ]);
  const p = renderPreview(snap(mp, 'multipart/form-data; boundary=B'));
  assert.equal(p.budgetSpent, true);
  assert.deepEqual(p.labels.map((l) => l.slice(0, 40)), [`${NOT_REVIEWABLE}: binary, 3 bytes, sha256 `.slice(0, 40)]);
});

test('review: multipart needs a full delimiter; an unparsed remainder is labelled at the top', () => {
  const tricky = Buffer.from(
    '--B\r\nContent-Disposition: form-data; name="note"\r\n\r\nharmless\r\n--BX not a delimiter\r\n' +
      '--B\r\nContent-Disposition: form-data; name=":applyTo"\r\n\r\n/etc\r\n--B--\r\n',
  );
  const full = renderFullView(snap(tricky, 'multipart/form-data; boundary=B'));
  assert.ok(full.includes('│ --BX not a delimiter'), 'a boundary prefix stays part content');
  assert.ok(full.includes('│ name = ":applyTo"'), full);
  assert.equal(full.includes('no closing boundary'), false);

  const parts = Array.from({ length: 10_001 }, (_, i) => `--B\r\nContent-Disposition: form-data; name="p${i}"\r\n\r\nv\r\n`).join('');
  const many = Buffer.from(`${parts}--B--\r\n`);
  const p = renderPreview(snap(many, 'multipart/form-data; boundary=B'));
  const top = p.lines.find((l) => l.startsWith(NOT_REVIEWABLE));
  assert.ok(top && top.includes('after part 10000 not parsed'), p.lines.join('\n'));
  assert.ok(p.lines.indexOf(top) <= 2, 'label is at the top of the body');
});

test('review: a late Allow after the decision deadline is rejected and never seeds the cache', async (t) => {
  await t.test('fake clock: Allow returned after the deadline', async () => {
    let mono = 0;
    const req = dialogReq({ ttl: 120 });
    const mgr = createConfirmationManager({
      monoNow: () => mono,
      decisionTimeoutMs: 1_000,
      confirmImpl: async () => { mono += 1_001; return { outcome: 'allow', ttlInput: '60' }; },
    });
    const res = await mgr.confirmRequest(req);
    assert.equal(res.code, 'confirmation_timeout');
    assert.equal(mgr.isCacheApproved('api', 'POST', req.confirm.matchedPatterns), false);
  });

  await t.test('real timers: the active dialog is aborted at expiry; a stub ignoring it is still rejected', async () => {
    let abortedAt = null;
    const started = performance.now();
    const req = dialogReq({ ttl: 120 });
    const mgr = createConfirmationManager({
      decisionTimeoutMs: 100,
      confirmImpl: async ({ signal }) => {
        signal.addEventListener('abort', () => { abortedAt = performance.now() - started; });
        await sleep(250);
        return { outcome: 'allow', ttlInput: '60' };
      },
    });
    const res = await mgr.confirmRequest(req);
    assert.equal(res.code, 'confirmation_timeout');
    assert.ok(abortedAt !== null && abortedAt < 240, `dialog aborted at ${abortedAt}ms`);
    assert.equal(mgr.isCacheApproved('api', 'POST', req.confirm.matchedPatterns), false);
  });
});

test('review: the Target line in the dialog and the full view is redacted like the content', async () => {
  const secret = 'SuperSecretValue-123456';
  const req = { ...dialogReq({ url: `${ORIGIN}/items/${secret}?k=${secret}` }), redaction: { strings: [secret], buffers: [Buffer.from(secret)] } };
  const run = makeRunDir();
  const { viewers, viewerImpl } = makeViewerFake({ autoClose: true });
  const dialog = makeDialogFake([{ outcome: 'view' }, { outcome: 'denied' }]);
  const mgr = createConfirmationManager({ confirmImpl: dialog.confirmImpl, viewerImpl, runtimeDir: run.dir });
  await mgr.confirmRequest(req);
  for (const text of [dialog.calls[0].message, viewers[0].text]) {
    assert.equal(text.includes(secret), false);
    assert.ok(text.includes(`Target: ${ORIGIN}/items/[REDACTED]?k=[REDACTED]`));
  }
});

test('review: close delimiter must end its line; incomplete parts and a missing close are NOT REVIEWABLE', () => {
  const fakeClose = Buffer.from(
    '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nv\r\n--B--evil\r\nContent-Disposition: form-data; name=":applyTo"\r\n\r\n/etc\r\n--B--  \r\nepilogue text',
  );
  const full = renderFullView(snap(fakeClose, 'multipart/form-data; boundary=B'));
  assert.ok(full.includes('│ --B--evil'), 'a "--boundary--" followed by other bytes stays part content');
  assert.ok(full.includes('│ /etc'));
  assert.equal(full.includes('no closing boundary'), false, 'a close line with transport whitespace is valid');
  assert.match(full, /^Epilogue \(13 bytes\):$/m);
  assert.ok(renderFullView(snap(Buffer.from('--B\r\n\r\nv\r\n--B--'), 'multipart/form-data; boundary=B')).includes('Part 1 (1 bytes)'), 'close at end of body');

  const unclosed = renderPreview(snap(Buffer.from('--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nv\r\n--B--evil'), 'multipart/form-data; boundary=B'));
  assert.ok(unclosed.lines.some((l) => l.startsWith(`${NOT_REVIEWABLE}: multipart body has no closing boundary`)), unclosed.lines.join('\n'));

  const filler = Array.from({ length: 40 }, (_, i) => `q${i}=1`).join('&');
  const headerOnly = Buffer.from('--B\r\nContent-Disposition: form-data; name="x"\r\nX-Note: hi\r\n--B--\r\n');
  const p = renderPreview(snap(headerOnly, 'multipart/form-data; boundary=B', `${ORIGIN}/x?${filler}`));
  assert.equal(p.budgetSpent, true);
  assert.ok(p.labels.some((l) => l.startsWith(`${NOT_REVIEWABLE}: 1 incomplete multipart part(s) without header/body separator: 1`)), p.labels.join('\n'));
  const fullHeaderOnly = renderFullView(snap(headerOnly, 'multipart/form-data; boundary=B'));
  assert.ok(fullHeaderOnly.includes(`${NOT_REVIEWABLE}: part 1 has no header/body separator`));
  assert.ok(fullHeaderOnly.includes('│ header x-note = "hi"'), 'its bytes are still shown');
});

test('review: multipart without an opening boundary and folded part headers are NOT REVIEWABLE', () => {
  const filler = Array.from({ length: 40 }, (_, i) => `q${i}=1`).join('&');
  for (const ct of ['multipart/form-data; boundary=B', 'multipart/form-data']) {
    const p = renderPreview(snap(Buffer.from('name=":applyTo" no delimiter here'), ct, `${ORIGIN}/x?${filler}`));
    assert.equal(p.budgetSpent, true);
    assert.ok(p.labels.includes(`${NOT_REVIEWABLE}: multipart body has no usable opening boundary; shown by content`), p.labels.join('\n'));
  }

  const folded = Buffer.from('--B\r\nContent-Disposition: form-data;\r\n name=":applyTo"\r\n\r\n/etc\r\n--B--\r\n');
  const full = renderFullView(snap(folded, 'multipart/form-data; boundary=B'));
  assert.ok(full.includes(`${NOT_REVIEWABLE}: part 1 has 1 folded or malformed header line(s)`), full);
  assert.ok(full.includes('│ header line (malformed) " name=\\":applyTo\\""'), full);

  const dup = Buffer.from('--B\r\nContent-Disposition: form-data; name="a"\r\nContent-Disposition: form-data; name=":applyTo"\r\n\r\nv\r\n--B--\r\n');
  assert.ok(renderFullView(snap(dup, 'multipart/form-data; boundary=B')).includes(`${NOT_REVIEWABLE}: part 1 has duplicate Content-Disposition`));

  const clean = Buffer.from('--B\r\nContent-Disposition: form-data; name="a"\r\nContent-Type: text/plain\r\n\r\nv\r\n--B--\r\n');
  assert.equal(renderFullView(snap(clean, 'multipart/form-data; boundary=B')).includes(NOT_REVIEWABLE), false);
});

test('review: multipart part header lines with bare CR, LF or control chars are labelled NOT REVIEWABLE', () => {
  for (const ctl of ['\n', '\r', '\u0000', '\u007f']) {
    const textPart = Array.from({ length: 50_000 }, (_, i) => `t${i}`).join('\r\n');
    const mp = Buffer.from(
      `--B\r\nContent-Disposition: form-data; name="t"\r\n\r\n${textPart}\r\n` +
        `--B\r\nContent-Disposition: form-data; name="f"\r\nX-Smuggle: a${ctl}Content-Type: text/evil\r\n\r\nv\r\n--B--\r\n`,
    );
    const p = renderPreview(snap(mp, 'multipart/form-data; boundary=B'));
    assert.equal(p.budgetSpent, true);
    assert.ok(p.labels.some((l) => l.startsWith(`${NOT_REVIEWABLE}: part 2 has 1 folded or malformed header line(s)`)), JSON.stringify(ctl) + p.labels.join('\n'));
    const full = renderFullView(snap(mp, 'multipart/form-data; boundary=B'));
    assert.ok(full.includes('header line (malformed) "x-smuggle') || full.includes('header line (malformed) "X-Smuggle'), full.slice(-800));
  }
});
