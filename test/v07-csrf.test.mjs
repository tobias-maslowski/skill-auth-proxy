import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { validateHostsConfig } from '../src/proxy/config.mjs';
import { createCookieJar } from '../src/proxy/cookies.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { serializeOAuthBundle, stampOAuthBundle } from '../src/proxy/vault-items.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { forwardUpstream } from '../src/proxy/forward.mjs';
import { createCsrfManager } from '../src/proxy/csrf.mjs';
import { runSetup } from '../src/cli/setup.mjs';
import { runCsrfProbeCheck } from '../src/cli/doctor-csrf.mjs';
import { formUrlEncodeComponent, udsRequest } from '../src/shared/runtime.mjs';

const ORIGIN = 'https://aem.example.com';
const BEARER = 'bearer-secret-0123456789';
const TOKEN_PATH = '/libs/granite/csrf/token.json';
const TOKEN_1 = 'csrf+tok/one=AAAA:1111';
const TOKEN_2 = 'csrf+tok/two=BBBB:2222';
const H = { 'x-sap-origin': ORIGIN };

const tmpDirs = [];
test.after(() => {
  for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
});

function tmpDir(prefix = 'sap-v07-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  fs.chmodSync(dir, 0o700);
  tmpDirs.push(dir);
  return { dir, socketPath: path.join(dir, 'proxy.sock'), auditLogPath: path.join(dir, 'audit.jsonl') };
}

const CSRF_JSON = { source: { type: 'json', path: TOKEN_PATH, pointer: '/token' }, header: 'CSRF-Token' };

function makeConfig({ csrf = CSRF_JSON, auth = { type: 'bearer', field: 'token' }, extraAllow = [] } = {}) {
  return {
    notifications: false,
    providers: { '1password': { account: 'acct.1password.com' } },
    bindings: {
      aem: {
        origin: ORIGIN,
        auth,
        policy: {
          allow: [
            { methods: ['GET', 'HEAD', 'POST', 'PUT', 'DELETE'], paths: ['/content/**'] },
            { methods: ['POST'], paths: ['/confirm/**'], confirm: 'dialog', confirmTtlSeconds: 0 },
            ...extraAllow,
          ],
          deny: ['/content/denied/**'],
        },
        ...(csrf ? { csrf } : {}),
      },
    },
    secrets: { aem: { ref: { vault: 'V', itemId: 'AEM' } } },
  };
}

const bearerExecutor = async () => ({
  fields: [
    { label: 'sap_allowed_origin', value: ORIGIN },
    { label: 'token', value: BEARER },
  ],
});

function jsonRes(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...headers } });
}

/** Stub upstream: token endpoint hands out tokens in order; writes are answered by `onWrite`. */
function makeUpstream({ tokens = [TOKEN_1, TOKEN_2], onWrite = () => jsonRes({ ok: true }), tokenDelayMs = 0, onLogin = null } = {}) {
  const calls = { token: [], write: [], read: [], login: [] };
  let tokenIdx = 0;
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? 'GET';
    if (u.pathname === '/login' && onLogin) {
      calls.login.push({ url, init });
      return onLogin();
    }
    if (u.pathname === TOKEN_PATH) {
      calls.token.push({ url, init });
      if (tokenDelayMs) await new Promise((r) => setTimeout(r, tokenDelayMs));
      const tok = tokens[Math.min(tokenIdx++, tokens.length - 1)];
      return jsonRes({ token: tok });
    }
    if (method === 'GET' || method === 'HEAD') {
      calls.read.push({ url, init });
      return jsonRes({ read: true });
    }
    calls.write.push({ url, init, token: init.headers?.['csrf-token'] });
    return onWrite(init, calls.write.length);
  };
  return { fetchImpl, calls };
}

async function startDaemon({ config = makeConfig(), upstream = makeUpstream(), confirmImpl = async () => ({ outcome: 'allow', ttlInput: '0' }), executor = bearerExecutor, vaultFetch = null } = {}) {
  const { socketPath, auditLogPath } = tmpDir();
  const state = validateHostsConfig(config);
  const vault = createVaultResolver({ executors: { '1password': executor }, fetchImpl: vaultFetch ?? upstream.fetchImpl });
  let dialogs = 0;
  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath,
    fetchImpl: upstream.fetchImpl,
    confirmImpl: async (...a) => {
      dialogs++;
      return confirmImpl(...a);
    },
    idleTimeoutMs: 0,
  });
  await proxy.listen(socketPath);
  const req = (method, reqPath, { headers = {}, body = null } = {}) =>
    udsRequest({ socketPath, method, reqPath, headers: { ...H, ...headers }, body: body ? Buffer.from(body) : null });
  return { proxy, req, socketPath, auditLogPath, state, upstream, dialogs: () => dialogs };
}

function encodings(secret) {
  return [
    secret,
    Buffer.from(secret).toString('base64'),
    Buffer.from(secret).toString('base64url'),
    encodeURIComponent(secret),
    formUrlEncodeComponent(secret),
    JSON.stringify(secret).slice(1, -1).replaceAll('/', '\\/'),
  ];
}

function assertNoSecret(text, secrets, where) {
  for (const s of secrets) for (const e of encodings(s)) assert.ok(!text.includes(e), `${where} leaked ${e}`);
}

const errOf = (r) => JSON.parse(r.body.toString('utf8'));

// ---------------------------------------------------------------------------------------------
// 1. Ordering
test('ordering: policy-denied, confirmation-denied, GET and HEAD never fetch the token; writes inject it', async () => {
  const upstream = makeUpstream();
  const d = await startDaemon({ upstream, confirmImpl: async () => ({ outcome: 'denied' }) });
  try {
    assert.equal((await d.req('POST', '/content/denied/x', { body: '{}' })).status, 403);
    assert.equal((await d.req('POST', '/confirm/x', { body: '{}' })).status, 403);
    assert.equal((await d.req('POST', '/elsewhere', { body: '{}' })).status, 403);
    assert.equal((await d.req('GET', '/content/a')).status, 200);
    assert.equal((await d.req('HEAD', '/content/a')).status, 200);
    assert.equal(upstream.calls.token.length, 0);
    assert.equal(d.dialogs(), 1);

    const w = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(w.status, 200);
    assert.equal(upstream.calls.token.length, 1);
    const fetchInit = upstream.calls.token[0].init;
    assert.equal(upstream.calls.token[0].url, `${ORIGIN}${TOKEN_PATH}`);
    assert.equal(fetchInit.method, 'GET');
    assert.equal(fetchInit.redirect, 'manual');
    assert.equal(fetchInit.headers.authorization, `Bearer ${BEARER}`);
    assert.equal(upstream.calls.write[0].token, TOKEN_1);
    // Reads never carry the token.
    for (const r of upstream.calls.read) assert.equal(r.init.headers['csrf-token'], undefined);

    const auditText = fs.readFileSync(d.auditLogPath, 'utf8');
    const fetchEntries = auditText.trim().split('\n').map((l) => JSON.parse(l)).filter((e) => e.type === 'csrf_fetch');
    assert.equal(fetchEntries.length, 1);
    assert.equal(fetchEntries[0].bindingId, 'aem');
    assert.equal(fetchEntries[0].pathname, TOKEN_PATH);
    assert.equal(fetchEntries[0].status, 200);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// 2. Caller cannot set the header; the JSON token endpoint is not agent-reachable
test('caller CSRF header (any case, duplicated) is invalid_header; X-SAP-*, Cookie, Authorization stay forbidden', async () => {
  const upstream = makeUpstream();
  const d = await startDaemon({ upstream, config: makeConfig({ extraAllow: [{ methods: ['GET'], paths: ['/libs/**'] }] }) });
  try {
    for (const headers of [{ 'csrf-token': 'x' }, { 'CSRF-TOKEN': 'x' }, { 'Csrf-Token': ['a', 'b'] }]) {
      for (const method of ['POST', 'GET']) {
        const r = await d.req(method, '/content/a', { headers, body: method === 'POST' ? '{}' : null });
        assert.equal(r.status, 400, `${method} ${JSON.stringify(headers)}`);
        assert.equal(errOf(r).error, 'invalid_header');
        assert.equal(r.headers['x-skill-proxy-error'], '1');
      }
    }
    const tokenRead = await d.req('GET', TOKEN_PATH);
    assert.equal(tokenRead.status, 403);
    assert.equal(errOf(tokenRead).error, 'policy_denied');
    assert.equal(upstream.calls.token.length, 0);

    const w = await d.req('POST', '/content/a', {
      headers: { cookie: 'sid=evil', authorization: 'Bearer evil', 'x-forwarded-for': '1.2.3.4' },
      body: '{}',
    });
    assert.equal(w.status, 200);
    const sent = upstream.calls.write.at(-1).init.headers;
    assert.equal(sent.authorization, `Bearer ${BEARER}`);
    assert.equal(sent.cookie, undefined);
    assert.equal(sent['x-forwarded-for'], undefined);
    assert.equal(sent['csrf-token'], TOKEN_1);
    const sapHdr = await d.req('POST', '/content/a', { headers: { 'x-sap-binding': 'nope' }, body: '{}' });
    assert.ok(sapHdr.status >= 400);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// 3. Source types and fetch failures (manager-level)
function bindingWith(csrf, auth) {
  return validateHostsConfig(makeConfig({ csrf, auth })).bindings.aem;
}
const bearerCred = () => ({ type: 'bearer', headerName: 'authorization', headerValue: `Bearer ${BEARER}`, secrets: [BEARER] });

async function expectCsrfError(promise, code, re = null) {
  await assert.rejects(promise, (err) => {
    assert.equal(err.code, code);
    assert.equal(err.status, 502);
    assert.equal(err.remediation, 'Run: sap doctor --probe aem');
    if (re) assert.match(err.message, re);
    return true;
  });
}

test('json source: success, missing value, oversized, CTL, non-2xx, 3xx not followed, timeout, 64 KiB cap', async () => {
  const b = bindingWith(CSRF_JSON);
  const run = async (fetchImpl, opts = {}) => createCsrfManager({ fetchImpl, ...opts }).getToken(b, bearerCred());

  assert.equal(await run(async () => jsonRes({ token: TOKEN_1 })), TOKEN_1);
  await expectCsrfError(run(async () => jsonRes({ other: 1 })), 'csrf_token_missing');
  await expectCsrfError(run(async () => jsonRes({ token: '' })), 'csrf_token_missing');
  await expectCsrfError(run(async () => jsonRes({ token: 42 })), 'csrf_token_invalid');
  await expectCsrfError(run(async () => jsonRes({ token: 'x'.repeat(4097) })), 'csrf_token_invalid');
  await expectCsrfError(run(async () => jsonRes({ token: 'short' })), 'csrf_token_invalid');
  await expectCsrfError(run(async () => jsonRes({ token: 'abcd\u0001efghij' })), 'csrf_token_invalid');
  await expectCsrfError(run(async () => new Response('not json', { status: 200 })), 'csrf_token_invalid');
  await expectCsrfError(run(async () => jsonRes({ token: TOKEN_1 }, 500)), 'csrf_fetch_failed', /HTTP 500/);

  let redirectCalls = 0;
  await expectCsrfError(
    run(async (url, init) => {
      redirectCalls++;
      assert.equal(init.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location: `${ORIGIN}/elsewhere` } });
    }),
    'csrf_fetch_failed',
    /redirect 302/,
  );
  assert.equal(redirectCalls, 1);

  const hang = (url, init) =>
    new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  await expectCsrfError(run(hang, { fetchTimeoutMs: 30 }), 'csrf_fetch_failed', /timed out/);

  const big = JSON.stringify({ token: TOKEN_1, pad: 'x'.repeat(64 * 1024) });
  await expectCsrfError(run(async () => new Response(big, { status: 200 })), 'csrf_fetch_failed', /exceeds 65536/);
});

test('header source: success, missing, invalid; the token header is never forwarded to the caller', async () => {
  const csrf = {
    source: { type: 'header', path: '/sap/opu/odata/svc/', name: 'X-CSRF-Token', headers: { 'X-CSRF-Token': 'Fetch' } },
    header: 'X-CSRF-Token',
  };
  const b = bindingWith(csrf);
  let seen;
  const ok = createCsrfManager({
    fetchImpl: async (url, init) => {
      seen = { url, init };
      return new Response('{}', { status: 200, headers: { 'x-csrf-token': TOKEN_1 } });
    },
  });
  assert.equal(await ok.getToken(b, bearerCred()), TOKEN_1);
  assert.equal(seen.url, `${ORIGIN}/sap/opu/odata/svc/`);
  assert.equal(seen.init.headers['x-csrf-token'], 'Fetch');
  await expectCsrfError(createCsrfManager({ fetchImpl: async () => new Response('{}') }).getToken(b, bearerCred()), 'csrf_token_missing');
  await expectCsrfError(
    createCsrfManager({ fetchImpl: async () => new Response('{}', { headers: { 'x-csrf-token': 'tiny' } }) }).getToken(b, bearerCred()),
    'csrf_token_invalid',
  );

  const upstream = makeUpstream();
  const fetchImpl = async (url, init) => new Response('{}', { status: 200, headers: { 'x-csrf-token': TOKEN_2, 'x-other': 'ok' } });
  const d = await startDaemon({ config: makeConfig({ csrf }), upstream: { ...upstream, fetchImpl } });
  try {
    const r = await d.req('GET', '/content/a');
    assert.equal(r.status, 200);
    assert.equal(r.headers['x-csrf-token'], undefined);
    assert.equal(r.headers['x-other'], 'ok');
  } finally {
    await d.proxy.close();
  }
});

test('cookie source: reads the named jar cookie without any fetch; missing cookie fails closed', async () => {
  const csrf = { source: { type: 'cookie', name: 'XSRF-TOKEN' }, header: 'X-XSRF-TOKEN' };
  const auth = { type: 'cookie', login: { url: `${ORIGIN}/login`, fields: { username: 'username', password: 'password' } } };
  const b = bindingWith(csrf, auth);
  const jar = (value) => ({
    getPartitionMeta: () => ({ generation: 1, sessionExpiresAt: null }),
    getCookieValue: (id, origin, name) => (name === 'XSRF-TOKEN' ? value : null),
  });
  let fetches = 0;
  const mgr = createCsrfManager({ fetchImpl: async () => (fetches++, jsonRes({})) });
  assert.equal(await mgr.getToken(b, { type: 'cookie', cookieJar: jar(TOKEN_1) }), TOKEN_1);
  await expectCsrfError(createCsrfManager().getToken(b, { type: 'cookie', cookieJar: jar(null) }), 'csrf_token_missing');
  await expectCsrfError(createCsrfManager().getToken(b, { type: 'cookie', cookieJar: jar('a\tbcdefghij') }), 'csrf_token_invalid');
  assert.equal(fetches, 0);
});

// ---------------------------------------------------------------------------------------------
// 4. Scrubbing
test('scrubbing: active and retired tokens never appear in bodies, Location, errors, or audit.jsonl', async () => {
  let mode = 'echo';
  const upstream = makeUpstream({
    onWrite: (init, n) => {
      if (mode === 'refresh' && n === 2) return jsonRes({ error: 'csrf' }, 403);
      if (mode === 'throw') throw new Error(`socket hang up near ${TOKEN_1} and ${TOKEN_2}`);
      const all = [TOKEN_1, TOKEN_2].flatMap(encodings).join(' | ');
      return new Response(JSON.stringify({ echo: all, t1: TOKEN_1, t2: TOKEN_2 }), {
        status: mode === 'redirect' ? 302 : 200,
        headers: { location: `${ORIGIN}/done?t=${encodeURIComponent(TOKEN_1)}&r=${TOKEN_2}`, 'x-echo': TOKEN_1 },
      });
    },
  });
  const d = await startDaemon({ upstream });
  try {
    const first = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(first.status, 200);
    assert.equal(upstream.calls.write[0].token, TOKEN_1);
    assertNoSecret(first.body.toString('utf8') + JSON.stringify(first.headers), [TOKEN_1], 'active token');

    // 403 refresh retires TOKEN_1; TOKEN_2 becomes active; both stay scrubbed.
    mode = 'refresh';
    const refreshed = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(refreshed.status, 200);
    assert.equal(upstream.calls.write.at(-1).token, TOKEN_2);
    assertNoSecret(refreshed.body.toString('utf8') + JSON.stringify(refreshed.headers), [TOKEN_1, TOKEN_2], 'retired+active');

    mode = 'redirect';
    const redir = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(redir.status, 302);
    assertNoSecret(String(redir.headers.location) + redir.body.toString('utf8'), [TOKEN_1, TOKEN_2], 'redirect');

    mode = 'throw';
    const failed = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(failed.status, 502);
    assertNoSecret(failed.body.toString('utf8'), [TOKEN_1, TOKEN_2], 'error');

    // A read on the same binding is scrubbed too.
    const read = await d.req('GET', '/content/a');
    assert.equal(read.status, 200);
    assertNoSecret(fs.readFileSync(d.auditLogPath, 'utf8'), [TOKEN_1, TOKEN_2, BEARER], 'audit');
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// 5. Refresh & replay
test('refresh: one 403 triggers exactly one refetch and replay without a second confirmation dialog', async () => {
  const upstream = makeUpstream({ onWrite: (init) => (init.headers['csrf-token'] === TOKEN_1 ? jsonRes({ e: 1 }, 403) : jsonRes({ ok: true })) });
  const d = await startDaemon({ upstream });
  try {
    const r = await d.req('POST', '/confirm/x', { body: '{"a":1}' });
    assert.equal(r.status, 200);
    assert.equal(d.dialogs(), 1);
    assert.equal(upstream.calls.token.length, 2);
    assert.deepEqual(upstream.calls.write.map((w) => w.token), [TOKEN_1, TOKEN_2]);
    assert.equal(Buffer.from(upstream.calls.write[1].init.body).toString(), '{"a":1}');
  } finally {
    await d.proxy.close();
  }
});

test('refresh: a second 403 is returned and the cooldown prevents loops under concurrency', async () => {
  const upstream = makeUpstream({ tokens: [TOKEN_1, TOKEN_2, 'csrf-token-three-3333'], tokenDelayMs: 20, onWrite: () => jsonRes({ e: 1 }, 403) });
  const d = await startDaemon({ upstream });
  try {
    const results = await Promise.all(Array.from({ length: 5 }, () => d.req('POST', '/content/a', { body: '{}' })));
    for (const r of results) {
      assert.equal(r.status, 403);
      assert.equal(r.body.length > 0, true);
    }
    assert.equal(upstream.calls.token.length, 2);
    assert.equal(upstream.calls.write.length, 6);
    // Within the cooldown a further 403 is returned without another refetch.
    const again = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(again.status, 403);
    assert.equal(upstream.calls.token.length, 2);
    assert.equal(upstream.calls.write.length, 7);
  } finally {
    await d.proxy.close();
  }
});

test('refreshOnStatus: [] disables refetch and replay', async () => {
  const upstream = makeUpstream({ onWrite: () => jsonRes({ e: 1 }, 403) });
  const d = await startDaemon({ upstream, config: makeConfig({ csrf: { ...CSRF_JSON, refreshOnStatus: [] } }) });
  try {
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 403);
    assert.equal(upstream.calls.write.length, 1);
    assert.equal(upstream.calls.token.length, 1);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// 6. Singleflight
test('singleflight: N concurrent writes cause exactly one token fetch', async () => {
  const upstream = makeUpstream({ tokenDelayMs: 40 });
  const d = await startDaemon({ upstream });
  try {
    const results = await Promise.all(Array.from({ length: 8 }, () => d.req('PUT', '/content/a', { body: '{}' })));
    for (const r of results) assert.equal(r.status, 200);
    assert.equal(upstream.calls.token.length, 1);
    assert.equal(upstream.calls.write.length, 8);
    for (const w of upstream.calls.write) assert.equal(w.token, TOKEN_1);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// 7. Invalidation
test('invalidation: 401 and sap unlock drop the cached token', async () => {
  let fail401 = false;
  const upstream = makeUpstream({
    tokens: [TOKEN_1, TOKEN_2, 'csrf-token-three-3333'],
    onWrite: () => (fail401 ? jsonRes({ e: 1 }, 401) : jsonRes({ ok: true })),
  });
  const d = await startDaemon({ upstream });
  try {
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 200);
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 200);
    assert.equal(upstream.calls.token.length, 1);

    fail401 = true;
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 401);
    fail401 = false;
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 200);
    assert.equal(upstream.calls.token.length, 2);
    assert.equal(upstream.calls.write.at(-1).token, TOKEN_2);

    const unlock = await udsRequest({
      socketPath: d.socketPath,
      method: 'POST',
      reqPath: '/__unlock',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['aem'] })),
    });
    assert.equal(unlock.status, 200);
    assert.equal((await d.req('POST', '/content/a', { body: '{}' })).status, 200);
    assert.equal(upstream.calls.token.length, 3);
    assert.equal(upstream.calls.write.at(-1).token, 'csrf-token-three-3333');
  } finally {
    await d.proxy.close();
  }
});

test('invalidation: cookie re-login after a 401 refetches the token with the new session', async () => {
  let sid = 0;
  let writes = 0;
  const auth = { type: 'cookie', login: { url: `${ORIGIN}/login`, fields: { username: 'username', password: 'password' } } };
  const upstream = makeUpstream({
    onLogin: () => {
      sid++;
      const h = new Headers();
      h.append('set-cookie', `__Host-sid=session-value-${sid}-abcdef; Path=/; Secure; HttpOnly`);
      return new Response('{}', { status: 200, headers: h });
    },
    onWrite: () => (++writes === 1 ? jsonRes({ e: 1 }, 401) : jsonRes({ ok: true })),
  });
  const executor = async () => ({
    fields: [
      { label: 'sap_allowed_origin', value: ORIGIN },
      { label: 'username', value: 'svc-user' },
      { label: 'password', value: 'svc-password-123' },
    ],
  });
  const d = await startDaemon({ upstream, executor, config: makeConfig({ auth }) });
  try {
    const r = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r.status, 200);
    assert.equal(upstream.calls.login.length, 2);
    assert.equal(upstream.calls.token.length, 2);
    assert.match(upstream.calls.token[0].init.headers.cookie, /session-value-1-/);
    assert.match(upstream.calls.token[1].init.headers.cookie, /session-value-2-/);
    assert.deepEqual(upstream.calls.write.map((w) => w.token), [TOKEN_1, TOKEN_2]);
  } finally {
    await d.proxy.close();
  }
});

test('invalidation: a changed csrf config (reload) and an expired TTL force a refetch; old tokens stay scrubbed', async () => {
  let clock = 1_000_000;
  const tokens = [TOKEN_1, TOKEN_2, 'csrf-token-three-3333'];
  const urls = [];
  const mgr = createCsrfManager({
    now: () => clock,
    fetchImpl: async (url) => {
      urls.push(new URL(url).pathname);
      return jsonRes({ token: tokens[urls.length - 1] });
    },
  });
  const cred = bearerCred();
  const b1 = bindingWith({ ...CSRF_JSON, ttlSeconds: 60 });
  assert.equal(await mgr.getToken(b1, cred), TOKEN_1);
  assert.equal(await mgr.getToken(b1, cred), TOKEN_1);
  const b2 = bindingWith({ ...CSRF_JSON, ttlSeconds: 60, source: { ...CSRF_JSON.source, path: '/libs/other/token.json' } });
  assert.equal(await mgr.getToken(b2, cred), TOKEN_2);
  assert.deepEqual(urls, [TOKEN_PATH, '/libs/other/token.json']);
  clock += 61_000;
  assert.equal(await mgr.getToken(b2, cred), 'csrf-token-three-3333');
  const secrets = mgr.getSecrets();
  for (const t of tokens) assert.ok(secrets.includes(t));
  clock += 601_000;
  assert.ok(!mgr.getSecrets().includes(TOKEN_1));
});

// ---------------------------------------------------------------------------------------------
// 8. Schema & setup
test('schema: unknown keys, bad source.path, forbidden header, cookie source without cookie auth, bad ranges fail closed', () => {
  const bad = (csrf, re, extra = {}) => assert.throws(() => validateHostsConfig(makeConfig({ csrf, ...extra })), re);
  bad({ ...CSRF_JSON, extra: 1 }, /Unknown key "extra"/);
  bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, foo: 1 } }, /Unknown key "foo"/);
  bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, type: 'html' } }, /source.type/);
  for (const p of ['/libs/*/token.json', '/libs/**', '/token.json?x=1', '/token#frag', 'token.json', '/a/../b', '/a//b', '/a/%2e', '/a;b'])
    bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, path: p } }, /source.path/);
  bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, method: 'POST' } }, /source.method/);
  bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, pointer: 'token' } }, /pointer/);
  bad({ ...CSRF_JSON, source: { ...CSRF_JSON.source, headers: { Cookie: 'x' } } }, /forbids header/);
  for (const h of ['Authorization', 'Proxy-Authorization', 'Cookie', 'X-SAP-Origin', 'X-Forwarded-For', 'Content-Type', 'bad header'])
    bad({ ...CSRF_JSON, header: h }, /header/);
  bad({ ...CSRF_JSON, header: 'X-Api-Key' }, /forbidden/, { auth: { type: 'header', headerName: 'X-Api-Key', field: 'k' } });
  bad({ source: { type: 'cookie', name: 'XSRF-TOKEN' }, header: 'X-XSRF-TOKEN' }, /requires auth.type "cookie"/);
  for (const ttl of [29, 3601, 1.5, '300']) bad({ ...CSRF_JSON, ttlSeconds: ttl }, /ttlSeconds/);
  bad({ ...CSRF_JSON, methods: [] }, /methods/);
  bad({ ...CSRF_JSON, methods: ['GET'] }, /methods/);
  bad({ ...CSRF_JSON, refreshOnStatus: [401] }, /refreshOnStatus/);

  const ok = validateHostsConfig(makeConfig()).bindings.aem.csrf;
  assert.equal(ok.header, 'csrf-token');
  assert.deepEqual(ok.methods, ['POST', 'PUT', 'PATCH', 'DELETE']);
  assert.equal(ok.ttlSeconds, 300);
  assert.deepEqual(ok.refreshOnStatus, [403]);
  assert.equal(validateHostsConfig(makeConfig({ csrf: null })).bindings.aem.csrf, undefined);
});

function scripted(answers) {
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

test('setup: a fragment carrying csrf round-trips with the escalation shown on add and on header/path change', async () => {
  const { dir } = tmpDir('sap-v07-setup-');
  const userConfigPath = path.join(dir, 'cfg', 'hosts.json');
  const binding = {
    origin: ORIGIN,
    auth: { type: 'basic', usernameField: 'username', passwordField: 'password' },
    policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/content/**'] }] },
    csrf: CSRF_JSON,
  };
  const writeFrag = (b, name) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, JSON.stringify({ fragmentVersion: 1, plugin: 'aem-plugin', bindings: { aem: b } }));
    return p;
  };

  const p1 = scripted(['y', 'acct.1password.com', 'V', 'AEM', 'y']);
  await runSetup({ interactive: true, prompter: p1, fragmentPath: writeFrag(binding, 'v1.json'), userConfigPath });
  assert.match(p1.text(), /anti-CSRF token injection: header CSRF-Token from json GET \/libs\/granite\/csrf\/token\.json/);
  const raw = JSON.parse(fs.readFileSync(userConfigPath, 'utf8'));
  assert.deepEqual(raw.bindings.aem.csrf, CSRF_JSON);
  assert.equal(validateHostsConfig(raw).bindings.aem.csrf.header, 'csrf-token');

  const v2 = { ...binding, csrf: { ...CSRF_JSON, header: 'X-CSRF-Token', source: { ...CSRF_JSON.source, path: '/libs/new/token.json' } } };
  const p2 = scripted(['y', 'y']);
  await runSetup({ interactive: true, prompter: p2, fragmentPath: writeFrag(v2, 'v2.json'), userConfigPath });
  assert.match(p2.text(), /anti-CSRF token source changed: .*token\.json -> .*\/libs\/new\/token\.json/);
  assert.match(p2.text(), /anti-CSRF header changed: CSRF-Token -> X-CSRF-Token/);
  assert.equal(JSON.parse(fs.readFileSync(userConfigPath, 'utf8')).bindings.aem.csrf.header, 'X-CSRF-Token');
});

// ---------------------------------------------------------------------------------------------
// Diagnostics: sap doctor --probe exercises the token fetch (no write)
test('doctor --probe: /__csrf/probe reports csrf ok | <error> without performing a write', async () => {
  let tokenStatus = 200;
  const upstream = makeUpstream();
  const fetchImpl = async (url, init) => {
    if (new URL(url).pathname === TOKEN_PATH && tokenStatus !== 200) return jsonRes({}, tokenStatus);
    return upstream.fetchImpl(url, init);
  };
  const d = await startDaemon({ upstream: { ...upstream, fetchImpl } });
  try {
    const health = { ok: true };
    const okCheck = await runCsrfProbeCheck({ loadedState: d.state, bindings: ['aem'], socketPath: d.socketPath, health });
    assert.equal(okCheck.name, 'csrf_probe');
    assert.equal(okCheck.ok, true);
    assert.equal(okCheck.detail.aem.csrf, 'ok');

    tokenStatus = 500;
    const failCheck = await runCsrfProbeCheck({ loadedState: d.state, bindings: [], socketPath: d.socketPath, health });
    assert.equal(failCheck.ok, false);
    assert.equal(failCheck.detail.aem.csrf, 'csrf_fetch_failed');
    assert.equal(failCheck.detail.aem.remediation, 'Run: sap doctor --probe aem');
    assert.equal(upstream.calls.write.length, 0);

    const noCsrf = validateHostsConfig(makeConfig({ csrf: null }));
    assert.equal(await runCsrfProbeCheck({ loadedState: noCsrf, bindings: [], socketPath: d.socketPath, health }), null);

    const stopped = await runCsrfProbeCheck({ loadedState: d.state, bindings: [], socketPath: d.socketPath, health: null });
    assert.equal(stopped.error, 'daemon_unavailable');

    const gated = await udsRequest({ socketPath: d.socketPath, method: 'POST', reqPath: '/__csrf/probe', headers: H });
    assert.ok(gated.status >= 400);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Review fixes: shared replay budget, origin-wide token reservation, redirect hygiene, cookie source, disconnect
const COOKIE_AUTH = { type: 'cookie', login: { url: `${ORIGIN}/login`, fields: { username: 'username', password: 'password' } } };
const cookieExecutor = async () => ({
  fields: [
    { label: 'sap_allowed_origin', value: ORIGIN },
    { label: 'username', value: 'svc-user' },
    { label: 'password', value: 'svc-password-123' },
  ],
});
function loginWith(cookies) {
  let n = 0;
  return () => {
    n++;
    const h = new Headers();
    h.append('set-cookie', `__Host-sid=session-value-${n}-abcdef; Path=/; Secure; HttpOnly`);
    for (const c of cookies) h.append('set-cookie', c);
    return new Response('{}', { status: 200, headers: h });
  };
}
const auditEntries = (d) => fs.readFileSync(d.auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));

for (const [label, statuses, finalStatus, logins] of [
  ['403 then 401', [403, 401], 401, 1],
  ['401 then 403', [401, 403], 403, 2],
]) {
  test(`replay budget: ${label} sends the approved write at most twice (one replay in total)`, async () => {
    const upstream = makeUpstream({
      onLogin: loginWith([]),
      onWrite: (init, n) => jsonRes({ n }, statuses[n - 1] ?? 200),
    });
    const d = await startDaemon({ upstream, executor: cookieExecutor, config: makeConfig({ auth: COOKIE_AUTH }) });
    try {
      const r = await d.req('POST', '/confirm/x', { body: '{}' });
      assert.equal(r.status, finalStatus);
      assert.equal(upstream.calls.write.length, 2);
      assert.equal(upstream.calls.login.length, logins);
      assert.equal(d.dialogs(), 1);
    } finally {
      await d.proxy.close();
    }
  });
}

function twoBindingConfig(csrf, otherPolicy) {
  const cfg = makeConfig({ csrf });
  cfg.bindings.other = { origin: ORIGIN, auth: { type: 'bearer', field: 'token' }, policy: otherPolicy };
  cfg.secrets.other = { ref: { vault: 'V', itemId: 'OTHER' } };
  return cfg;
}

test('origin-wide reservation: another binding on the same origin cannot read the JSON token endpoint', async () => {
  const cfg = twoBindingConfig(CSRF_JSON, { allow: [{ methods: ['GET'], paths: ['/libs/**', '/content/**'] }] });
  const upstream = makeUpstream();
  const d = await startDaemon({ upstream, config: cfg });
  try {
    for (const p of [TOKEN_PATH, TOKEN_PATH.toUpperCase(), `${TOKEN_PATH}/`]) {
      const r = await d.req('GET', p, { headers: { 'x-sap-binding': 'other' } });
      assert.equal(r.status, 403, p);
      assert.equal(errOf(r).error, 'policy_denied');
    }
    assert.equal((await d.req('GET', '/content/a', { headers: { 'x-sap-binding': 'other' } })).status, 200);
    assert.equal(upstream.calls.token.length, 0);
  } finally {
    await d.proxy.close();
  }
});

test('header source: a token minted on any same-origin response is stripped and scrubbed from body, Location, and headers', async () => {
  const MINTED = 'minted-token-XYZ-987654';
  const csrf = {
    source: { type: 'header', path: '/sap/opu/odata/svc/', name: 'X-CSRF-Token', headers: { 'X-CSRF-Token': 'Fetch' } },
    header: 'X-CSRF-Token',
  };
  const cfg = twoBindingConfig(csrf, { allow: [{ methods: ['GET'], paths: ['/content/**'] }], allowHeaders: ['X-CSRF-Token'] });
  const fetchImpl = async () =>
    new Response(JSON.stringify({ echo: MINTED }), {
      status: 200,
      headers: { 'x-csrf-token': MINTED, 'x-echo': `t=${MINTED}`, location: `${ORIGIN}/x?t=${encodeURIComponent(MINTED)}` },
    });
  const d = await startDaemon({ config: cfg, upstream: { fetchImpl, calls: {} } });
  try {
    for (const b of ['aem', 'other']) {
      const r = await d.req('GET', '/content/a', { headers: { 'x-sap-binding': b, ...(b === 'other' ? { 'x-csrf-token': 'Fetch' } : {}) } });
      assert.equal(r.status, 200, b);
      assert.equal(r.headers['x-csrf-token'], undefined, b);
      assertNoSecret(r.body.toString('utf8') + JSON.stringify(r.headers), [MINTED], b);
    }
  } finally {
    await d.proxy.close();
  }
});

test('redirects: a POST->GET downgrade drops the CSRF header; 307 keeps it; audit pathname/query keys are scrubbed with finalMethod', async () => {
  const QTOKEN = 'plainCsrfToken12345';
  const cfg = makeConfig({ extraAllow: [{ methods: ['GET', 'POST'], paths: ['/next/**'] }] });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 2 };
  const upstream = makeUpstream({
    tokens: [QTOKEN],
    onWrite: (init, n) =>
      n === 1
        ? new Response(null, { status: 302, headers: { location: `/next/${BEARER}?${QTOKEN}=1` } })
        : n === 2
          ? new Response(null, { status: 307, headers: { location: '/next/done' } })
          : jsonRes({ ok: true }),
  });
  const d = await startDaemon({ upstream, config: cfg });
  try {
    const r = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r.status, 200);
    assert.equal(upstream.calls.write[0].token, QTOKEN);
    assert.equal(upstream.calls.read.length, 1);
    assert.equal(upstream.calls.read[0].init.headers['csrf-token'], undefined);

    const r2 = await d.req('POST', '/content/b', { body: '{}' });
    assert.equal(r2.status, 200);
    assert.deepEqual(upstream.calls.write.slice(1).map((w) => w.token), [QTOKEN, QTOKEN]);

    const entries = auditEntries(d).filter((e) => e.type !== 'csrf_fetch');
    const first = entries.find((e) => e.redirectCount === 1 && e.finalMethod === 'GET');
    assert.ok(first, JSON.stringify(entries));
    assert.equal(first.method, 'POST');
    assert.equal(first.pathname, '/next/[REDACTED]');
    assert.deepEqual(first.queryKeys, ['[REDACTED]']);
    assert.equal(entries.find((e) => e.pathname === '/next/done').finalMethod, 'POST');
    assertNoSecret(fs.readFileSync(d.auditLogPath, 'utf8'), [QTOKEN, BEARER], 'audit');
  } finally {
    await d.proxy.close();
  }
});

test('cookie source: uses the cookie sent for the outbound path and follows Set-Cookie rotation', async () => {
  const csrf = { source: { type: 'cookie', name: 'XSRF-TOKEN' }, header: 'X-XSRF-TOKEN' };
  const ROOT = 'xsrf-root-value-1111';
  const OTHER = 'xsrf-other-path-2222';
  const ROTATED = 'xsrf-rotated-value-3333';
  const seen = [];
  let writes = 0;
  const upstream = makeUpstream({
    onLogin: loginWith([`XSRF-TOKEN=${ROOT}; Path=/; Secure`, `XSRF-TOKEN=${OTHER}; Path=/other; Secure`]),
    onWrite: (init) => {
      seen.push(init.headers['x-xsrf-token']);
      const h = new Headers({ 'content-type': 'application/json' });
      if (++writes === 1) h.append('set-cookie', `XSRF-TOKEN=${ROTATED}; Path=/; Secure`);
      return new Response(JSON.stringify({ echo: [ROOT, ROTATED] }), { status: 200, headers: h });
    },
  });
  const d = await startDaemon({ upstream, executor: cookieExecutor, config: makeConfig({ csrf, auth: COOKIE_AUTH }) });
  try {
    const r1 = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r1.status, 200);
    const r2 = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r2.status, 200);
    assert.deepEqual(seen, [ROOT, ROTATED]);
    assertNoSecret(r2.body.toString('utf8'), [ROOT, ROTATED], 'cookie token');
    assert.equal(upstream.calls.token.length, 0);
  } finally {
    await d.proxy.close();
  }
});

test('S1: invalidation with no cached slot during a fetch discards its token; waiters refetch once', async () => {
  const b = bindingWith(CSRF_JSON);
  let n = 0;
  let release;
  const gate = new Promise((r) => (release = r));
  const mgr = createCsrfManager({
    fetchImpl: async () => {
      const tok = `session-token-${++n}-abcdef`;
      if (n <= 2) await gate;
      return jsonRes({ token: tok });
    },
  });
  const a = bearerCred();
  const c = bearerCred();
  const pa = mgr.getToken(b, a);
  const pc = mgr.getToken(b, c);
  await new Promise((r) => setImmediate(r));
  assert.equal(n, 2);
  assert.equal(mgr.invalidate(b.id), false);
  release();
  const got = await Promise.all([pa, pc]);
  assert.equal(n, 4);
  for (const t of got) assert.ok(!['session-token-1-abcdef', 'session-token-2-abcdef'].includes(t), t);
  assert.ok(mgr.getSecrets().includes('session-token-1-abcdef'));
  const last = got[1] === 'session-token-4-abcdef' ? c : a;
  assert.equal(await mgr.getToken(b, last), 'session-token-4-abcdef');
  assert.equal(n, 4);
});

test('S1: a stale cookie-session token fetch never ingests Set-Cookie or evicts the replacement session', async () => {
  const b = bindingWith(CSRF_JSON, COOKIE_AUTH);
  let generation = 1;
  const jar = {
    ingested: 0,
    evicted: 0,
    getPartitionMeta: () => ({ generation, sessionExpiresAt: null }),
    getCookieHeader: () => `__Host-sid=sid-${generation}`,
    ingestSetCookies() {
      this.ingested++;
    },
    evictPartition() {
      this.evicted++;
    },
  };
  const cred = { type: 'cookie', cookieJar: jar, secrets: [] };
  const sent = [];
  let release;
  const gate = new Promise((r) => (release = r));
  const mgr = createCsrfManager({
    fetchImpl: async (url, init) => {
      sent.push(init.headers.cookie);
      if (sent.length === 1) {
        await gate;
        return new Response('', { status: 401, headers: { 'set-cookie': '__Host-sid=stale; Path=/; Secure' } });
      }
      return jsonRes({ token: TOKEN_2 });
    },
  });
  const p = mgr.getToken(b, cred);
  await new Promise((r) => setImmediate(r));
  generation = 2;
  release();
  assert.equal(await p, TOKEN_2);
  assert.deepEqual(sent, ['__Host-sid=sid-1', '__Host-sid=sid-2']);
  assert.equal(jar.ingested, 0);
  assert.equal(jar.evicted, 0);

  // Twice stale: fail closed.
  let gen2Release;
  const mgr2 = createCsrfManager({
    fetchImpl: async () => {
      await new Promise((r) => (gen2Release = r));
      return jsonRes({ token: TOKEN_1 });
    },
  });
  const p2 = mgr2.getToken(b, cred);
  for (let i = 0; i < 2; i++) {
    await new Promise((r) => setImmediate(r));
    generation++;
    gen2Release();
  }
  await expectCsrfError(p2, 'csrf_fetch_failed', /session changed/);
});

test('disconnect: a detached waiter stops waiting; the shared fetch is cancelled only when no live waiter remains', async () => {
  const b = bindingWith(CSRF_JSON);
  const signals = [];
  let release;
  const mgr = createCsrfManager({
    fetchImpl: (url, init) =>
      new Promise((resolve, reject) => {
        signals.push(init.signal);
        init.signal.addEventListener('abort', () => reject(new Error('aborted')));
        release = () => resolve(jsonRes({ token: TOKEN_1 }));
      }),
  });
  const cred = bearerCred();
  const ac1 = new AbortController();
  const ac2 = new AbortController();
  const p1 = mgr.getToken(b, cred, { signal: ac1.signal });
  const p2 = mgr.getToken(b, cred, { signal: ac2.signal });
  await new Promise((r) => setImmediate(r));
  ac1.abort();
  await assert.rejects(p1, (e) => e.code === 'client_disconnected');
  assert.equal(signals[0].aborted, false);
  release();
  assert.equal(await p2, TOKEN_1);

  const mgr2 = createCsrfManager({
    fetchImpl: (url, init) =>
      new Promise((_, reject) => {
        signals.push(init.signal);
        init.signal.addEventListener('abort', () => reject(new Error('aborted')));
      }),
  });
  const ac3 = new AbortController();
  const p3 = mgr2.getToken(b, cred, { signal: ac3.signal });
  await new Promise((r) => setImmediate(r));
  ac3.abort();
  await assert.rejects(p3, (e) => e.code === 'client_disconnected');
  assert.equal(signals[1].aborted, true);
  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(mgr2.getToken(b, cred, { signal: aborted.signal }), (e) => e.code === 'client_disconnected');
  assert.equal(signals.length, 2);
});

// ---------------------------------------------------------------------------------------------
// Iteration 2 review fixes
function redirectingUpstream(base, laterStatus) {
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname.startsWith('/next/')) {
      base.calls.read.push({ url, init });
      return jsonRes({ later: true }, laterStatus);
    }
    return base.fetchImpl(url, init);
  };
  return { fetchImpl, calls: base.calls };
}
function redirectConfig(opts) {
  const cfg = makeConfig({ ...opts, extraAllow: [{ methods: ['GET'], paths: ['/next/**'] }] });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 2 };
  return cfg;
}

test('S2: a 403 on the GET hop after POST -> 303 never replays the POST or refreshes the token', async () => {
  const base = makeUpstream({ onWrite: () => new Response(null, { status: 303, headers: { location: '/next/x' } }) });
  const upstream = redirectingUpstream(base, 403);
  const d = await startDaemon({ upstream, config: redirectConfig() });
  try {
    const r = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r.status, 403);
    assert.equal(upstream.calls.write.length, 1);
    assert.equal(upstream.calls.token.length, 1);
    const e = auditEntries(d).find((x) => x.type !== 'csrf_fetch');
    assert.equal(e.finalMethod, 'GET');
  } finally {
    await d.proxy.close();
  }
});

test('S2: a 401 on the GET hop after POST -> 303 evicts the session but never replays the POST', async () => {
  const base = makeUpstream({
    onLogin: loginWith([]),
    onWrite: () => new Response(null, { status: 303, headers: { location: '/next/x' } }),
  });
  const upstream = redirectingUpstream(base, 401);
  const d = await startDaemon({ upstream, executor: cookieExecutor, config: redirectConfig({ auth: COOKIE_AUTH }) });
  try {
    const r = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r.status, 401);
    assert.equal(upstream.calls.write.length, 1);
    assert.equal(upstream.calls.login.length, 1);
    // Next request logs in again (the session was evicted).
    await d.req('GET', '/content/a');
    assert.equal(upstream.calls.login.length, 2);
  } finally {
    await d.proxy.close();
  }
});

test('header source: repeated token header fails closed on fetch; each repeated value is scrubbed on responses', async () => {
  const csrf = {
    source: { type: 'header', path: '/sap/opu/odata/svc/', name: 'X-CSRF-Token', headers: { 'X-CSRF-Token': 'Fetch' } },
    header: 'X-CSRF-Token',
  };
  const A = 'first-minted-token-AAAA';
  const B = 'second-minted-token-BBB';
  const twoHeaders = (body = '') => {
    const h = new Headers({ location: `${ORIGIN}/x?a=${A}&b=${B}` });
    h.append('x-csrf-token', A);
    h.append('x-csrf-token', B);
    return new Response(body, { status: 200, headers: h });
  };
  const b = bindingWith(csrf);
  await expectCsrfError(createCsrfManager({ fetchImpl: async () => twoHeaders() }).getToken(b, bearerCred()), 'csrf_token_invalid', /multiple/);

  const d = await startDaemon({ config: makeConfig({ csrf }), upstream: { fetchImpl: async () => twoHeaders(`echo ${A} and ${B}`), calls: {} } });
  try {
    const r = await d.req('GET', '/content/a');
    assert.equal(r.status, 200);
    assert.equal(r.headers['x-csrf-token'], undefined);
    assertNoSecret(r.body.toString('utf8') + JSON.stringify(r.headers), [A, B], 'repeated header');
  } finally {
    await d.proxy.close();
  }
});

test('redirect notify: the upstream-derived hop pathname is scrubbed before it reaches the notifier', async () => {
  const cfg = makeConfig({ csrf: null, extraAllow: [{ methods: ['GET'], paths: ['/next/**'], confirm: 'notify' }] });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 1 };
  const binding = validateHostsConfig(cfg).bindings.aem;
  const notes = [];
  const fetchImpl = async (url) =>
    new URL(url).pathname.startsWith('/next/')
      ? jsonRes({ ok: true })
      : new Response(null, { status: 302, headers: { location: `/next/${BEARER}` } });
  const r = await forwardUpstream({
    routed: { binding, method: 'GET', upstreamUrl: `${ORIGIN}/content/a`, pathname: '/content/a', queryKeys: [], forwardHeaders: {}, isGraphql: false },
    cred: bearerCred(),
    fetchImpl,
    confirmationManager: { sendNotification: async (n) => notes.push(n) },
  });
  assert.equal(r.status, 200);
  assert.equal(notes.length, 1);
  assert.equal(notes[0].message, `${ORIGIN}/next/[REDACTED]`);
  assert.equal(r.finalPathname, '/next/[REDACTED]');
});

test('disconnect: the last detaching waiter makes the flight unjoinable, so a new caller starts a fresh fetch', async () => {
  const b = bindingWith(CSRF_JSON);
  let n = 0;
  const mgr = createCsrfManager({
    fetchImpl: (url, init) => {
      n++;
      if (n === 1) {
        return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
      }
      return Promise.resolve(jsonRes({ token: TOKEN_2 }));
    },
  });
  const ac = new AbortController();
  const p1 = mgr.getToken(b, bearerCred(), { signal: ac.signal });
  await new Promise((r) => setImmediate(r));
  ac.abort();
  assert.equal(mgr.getPendingCount(), 0);
  const cred = bearerCred();
  assert.equal(await mgr.getToken(b, cred), TOKEN_2);
  await assert.rejects(p1, (e) => e.code === 'client_disconnected');
  assert.equal(n, 2);
});

test('cookies use the encoded wire pathname (percent-encoding, trailing-slash default-path) for matching and ingestion', async () => {
  const csrf = { source: { type: 'cookie', name: 'XSRF-TOKEN' }, header: 'X-XSRF-TOKEN' };
  const SPACED = 'xsrf-spaced-path-4444';
  const DEFAULTED = 'xsrf-default-path-5555';
  const ROOT = 'xsrf-root-path-6666';
  const seen = [];
  const upstream = makeUpstream({
    onLogin: loginWith([`XSRF-TOKEN=${ROOT}; Path=/; Secure`, `XSRF-TOKEN=${SPACED}; Path=/content/a%20b; Secure`]),
    onWrite: (init, n) => {
      seen.push(init.headers['x-xsrf-token']);
      // No Path attribute: default-path of the wire path "/content/dir/" is "/content/dir" (decoded would give "/content").
      return n === 2 ? jsonRes({ ok: true }, 200, { 'set-cookie': `XSRF-TOKEN=${DEFAULTED}; Secure` }) : jsonRes({ ok: true });
    },
  });
  const d = await startDaemon({ upstream, executor: cookieExecutor, config: makeConfig({ csrf, auth: COOKIE_AUTH }) });
  try {
    assert.equal((await d.req('POST', '/content/a%20b', { body: '{}' })).status, 200);
    assert.equal((await d.req('POST', '/content/dir/', { body: '{}' })).status, 200);
    assert.equal((await d.req('POST', '/content/other', { body: '{}' })).status, 200);
    assert.equal((await d.req('POST', '/content/dir/x', { body: '{}' })).status, 200);
    assert.deepEqual(seen, [SPACED, ROOT, ROOT, DEFAULTED]);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Iteration 3 review fixes
test('S1: a session replaced while a 401 token-fetch body is being cancelled is not evicted', async () => {
  const b = bindingWith(CSRF_JSON, COOKIE_AUTH);
  let generation = 1;
  const jar = {
    evicted: 0,
    getPartitionMeta: () => ({ generation, sessionExpiresAt: null }),
    getCookieHeader: () => `__Host-sid=sid-${generation}`,
    ingestSetCookies() {},
    evictPartition() {
      this.evicted++;
    },
  };
  const cred = { type: 'cookie', cookieJar: jar, secrets: [] };
  let n = 0;
  const mgr = createCsrfManager({
    fetchImpl: async () => {
      if (++n > 1) return jsonRes({ token: TOKEN_2 });
      const body = new ReadableStream({
        cancel: async () => {
          await new Promise((r) => setImmediate(r));
          generation++; // concurrent re-login during the cancel await
        },
      });
      return new Response(body, { status: 401 });
    },
  });
  assert.equal(await mgr.getToken(b, cred), TOKEN_2);
  assert.equal(jar.evicted, 0);
  assert.equal(n, 2);
});

test('audit: target pathname and query keys are scrubbed on non-redirect success and on denials', async () => {
  const d = await startDaemon({ config: makeConfig({ csrf: null }) });
  try {
    assert.equal((await d.req('GET', `/content/${BEARER}?${BEARER}=1`)).status, 200);
    assert.equal((await d.req('GET', `/content/denied/${BEARER}`)).status, 403);
    const log = fs.readFileSync(d.auditLogPath, 'utf8');
    assertNoSecret(log, [BEARER], 'audit');
    const entries = auditEntries(d);
    assert.equal(entries[0].pathname, '/content/[REDACTED]');
    assert.deepEqual(entries[0].queryKeys, ['[REDACTED]']);
    assert.equal(entries[1].decision, 'deny');
    assert.equal(entries[1].pathname, '/content/denied/[REDACTED]');
  } finally {
    await d.proxy.close();
  }
});

test('307 redirect hop returning 403 does NOT replay hop 0 even when Set-Cookie rotates the CSRF cookie', async () => {
  const csrf = { source: { type: 'cookie', name: 'XSRF-TOKEN' }, header: 'X-XSRF-TOKEN' };
  const ROOT = 'xsrf-root-value-7777';
  const NEXT1 = 'xsrf-next-value-8881';
  const NEXT2 = 'xsrf-next-value-8882';
  const cfg = makeConfig({ csrf, auth: COOKIE_AUTH, extraAllow: [{ methods: ['POST'], paths: ['/next/**'] }] });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 1 };
  const base = makeUpstream({ onLogin: loginWith([`XSRF-TOKEN=${ROOT}; Path=/; Secure`, `XSRF-TOKEN=${NEXT1}; Path=/next; Secure`]) });
  const sent = [];
  let nextHits = 0;
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/content/a') {
      sent.push(['a', init.headers['x-xsrf-token']]);
      return new Response(null, { status: 307, headers: { location: '/next/b' } });
    }
    if (u.pathname === '/next/b') {
      sent.push(['b', init.headers['x-xsrf-token']]);
      if (++nextHits === 1) return jsonRes({ e: 1 }, 403, { 'set-cookie': `XSRF-TOKEN=${NEXT2}; Path=/next; Secure` });
      return jsonRes({ ok: true });
    }
    return base.fetchImpl(url, init);
  };
  const d = await startDaemon({ upstream: { fetchImpl, calls: base.calls }, executor: cookieExecutor, config: cfg });
  try {
    const r = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r.status, 403, 'must not replay non-idempotent POST from hop 0 after a 307 redirect');
    assert.deepEqual(sent, [['a', ROOT], ['b', NEXT1]]);
  } finally {
    await d.proxy.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Iteration 4 review fixes
test('cookie 401 on a stale session: a healthy replacement survives, no extra login, the replay reuses it', async () => {
  let inFlight;
  const aSent = new Promise((r) => (inFlight = r));
  let releaseA;
  const aGate = new Promise((r) => (releaseA = r));
  const cookies = [];
  let aCalls = 0;
  const base = makeUpstream({ onLogin: loginWith([]) });
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/content/a') {
      cookies.push(['a', init.headers.cookie]);
      if (++aCalls === 1) {
        inFlight();
        await aGate;
        return jsonRes({ e: 'stale' }, 401);
      }
      return jsonRes({ ok: 'a' });
    }
    if (u.pathname === '/content/b') {
      cookies.push(['b', init.headers.cookie]);
      return init.headers.cookie.includes('session-value-1-') ? jsonRes({ e: 1 }, 401) : jsonRes({ ok: 'b' });
    }
    return base.fetchImpl(url, init);
  };
  const d = await startDaemon({ upstream: { fetchImpl, calls: base.calls }, executor: cookieExecutor, config: makeConfig({ csrf: null, auth: COOKIE_AUTH }) });
  try {
    const pa = d.req('POST', '/content/a', { body: '{}' });
    await aSent;
    const rb = await d.req('POST', '/content/b', { body: '{}' });
    assert.equal(rb.status, 200);
    assert.equal(base.calls.login.length, 2);
    releaseA();
    const ra = await pa;
    assert.equal(ra.status, 200);
    assert.equal(base.calls.login.length, 2, 'no extra login for the stale 401');
    assert.match(cookies.at(-1)[1], /session-value-2-/);
    assert.equal(cookies.filter(([k]) => k === 'a').length, 2);
    // The replacement session is still in use.
    assert.equal((await d.req('POST', '/content/b', { body: '{}' })).status, 200);
    assert.equal(base.calls.login.length, 2);
  } finally {
    await d.proxy.close();
  }
});

test('refresh wraps a shared singleflight error per request; other waiters see the original message', async () => {
  const b = bindingWith(CSRF_JSON);
  let n = 0;
  let started;
  const fetchStarted = new Promise((r) => (started = r));
  let release;
  const gate = new Promise((r) => (release = r));
  const mgr = createCsrfManager({
    fetchImpl: async () => {
      if (++n === 1) return jsonRes({ token: TOKEN_1 });
      started();
      await gate;
      return jsonRes({}, 500);
    },
  });
  const cred = bearerCred();
  await mgr.getToken(b, cred);
  const routed = { binding: b, method: 'POST', upstreamUrl: `${ORIGIN}/content/a`, pathname: '/content/a', queryKeys: [] };
  const pf = mgr.forward({ routed, cred }, async () => ({ status: 403, finalMethod: 'POST', headers: {}, body: Buffer.alloc(0) }));
  await fetchStarted;
  const pw = mgr.getToken(b, cred);
  release();
  await assert.rejects(pf, (e) => e.code === 'csrf_fetch_failed' && /already sent/.test(e.message));
  await assert.rejects(pw, (e) => e.code === 'csrf_fetch_failed' && !/already sent/.test(e.message) && /HTTP 500/.test(e.message));
});

test('redirect hops: a TTL cache hit covers a hop only via the hop\'s own cached patterns', async () => {
  const cfg = makeConfig({
    csrf: null,
    extraAllow: [{ methods: ['POST'], paths: ['/cached/**'], confirm: 'dialog', confirmTtlSeconds: 300 }],
  });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 2 };
  const writes = [];
  const upstream = {
    calls: { write: writes },
    fetchImpl: async (url, init = {}) => {
      const u = new URL(url);
      writes.push(u.pathname);
      if (u.pathname === '/cached/to-b') return new Response(null, { status: 307, headers: { location: '/confirm/b' } });
      if (u.pathname === '/cached/to-a') return new Response(null, { status: 307, headers: { location: '/cached/landing' } });
      return jsonRes({ ok: true });
    },
  };
  const d = await startDaemon({ upstream, config: cfg, confirmImpl: async () => ({ outcome: 'allow', ttlInput: '300' }) });
  try {
    assert.equal((await d.req('POST', '/cached/prime', { body: '{}' })).status, 200);
    assert.equal(d.dialogs(), 1);
    const r = await d.req('POST', '/cached/to-b', { body: '{}' });
    assert.equal(r.status, 403);
    assert.equal(errOf(r).error, 'redirect_confirmation_required');
    assert.ok(!writes.includes('/confirm/b'), 'uncached dialog hop must not be sent');
    const ok = await d.req('POST', '/cached/to-a', { body: '{}' });
    assert.equal(ok.status, 200);
    assert.ok(writes.includes('/cached/landing'));
    assert.equal(d.dialogs(), 1, 'no further dialogs');
  } finally {
    await d.proxy.close();
  }
});

test('token endpoint 401: onAuthRejected receives binding+cred for non-cookie auth, no write is sent', async () => {
  const b = bindingWith(CSRF_JSON);
  const seen = [];
  const cred = bearerCred();
  const mgr = createCsrfManager({ fetchImpl: async () => new Response('no', { status: 401 }), onAuthRejected: (bb, c) => seen.push([bb.id, c]) });
  await expectCsrfError(mgr.getToken(b, cred), 'csrf_fetch_failed');
  assert.equal(seen.length, 1);
  assert.equal(seen[0][0], 'aem');
  assert.equal(seen[0][1], cred);
});

test('token endpoint 401 (static auth): daemon evicts the cached credential so the next request re-resolves', async () => {
  const base = makeUpstream();
  let tokenCalls = 0;
  const upstream = {
    calls: base.calls,
    fetchImpl: async (url, init) => {
      if (new URL(url).pathname === TOKEN_PATH && ++tokenCalls === 1) return new Response('no', { status: 401 });
      return base.fetchImpl(url, init);
    },
  };
  let resolves = 0;
  const executor = async (...a) => {
    resolves++;
    return bearerExecutor(...a);
  };
  const d = await startDaemon({ upstream, executor });
  try {
    const r1 = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r1.status, 502);
    assert.equal(errOf(r1).error, 'csrf_fetch_failed');
    assert.equal(base.calls.write.length, 0, 'no write, no replay');
    const before = resolves;
    const r2 = await d.req('POST', '/content/a', { body: '{}' });
    assert.equal(r2.status, 200);
    assert.ok(resolves > before, 'credential re-resolved after token-endpoint 401');
    assert.equal(base.calls.write.length, 1);
  } finally {
    await d.proxy.close();
  }
});

test('doctor csrf probe: Hardened Profile remediation re-runs the installer instead of sap restart', async () => {
  const loadedState = { bindings: { aem: { csrf: CSRF_JSON } }, configHash: 'h1' };
  const down = { loadedState, bindings: [], socketPath: '/nonexistent', health: null, ensureDaemon: async () => null };
  assert.equal((await runCsrfProbeCheck(down)).remediation, 'Run: sap restart');
  assert.equal((await runCsrfProbeCheck({ ...down, hardened: true })).remediation, 'Run: sudo sap install --hardened');
  const stale = { ...down, health: { ok: true, hardened: true, configHash: 'h0' } };
  const r = await runCsrfProbeCheck(stale);
  assert.equal(r.error, 'config_not_active');
  assert.equal(r.remediation, 'Run: sudo sap install --hardened, then re-run: sap doctor --probe');
});

test('cookie 401 on a stale session with CSRF: the replacement session\'s cached token survives', async () => {
  let inFlight;
  const aSent = new Promise((r) => (inFlight = r));
  let releaseA;
  const aGate = new Promise((r) => (releaseA = r));
  let aCalls = 0;
  const aTokens = [];
  const base = makeUpstream({ onLogin: loginWith([]) });
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/content/a') {
      aTokens.push(init.headers['csrf-token']);
      if (++aCalls === 1) {
        inFlight();
        await aGate;
        return jsonRes({ e: 'stale' }, 401);
      }
      return jsonRes({ ok: 'a' });
    }
    if (u.pathname === '/content/b') {
      return init.headers.cookie.includes('session-value-1-') ? jsonRes({ e: 1 }, 401) : jsonRes({ ok: 'b' });
    }
    return base.fetchImpl(url, init);
  };
  const d = await startDaemon({ upstream: { fetchImpl, calls: base.calls }, executor: cookieExecutor, config: makeConfig({ auth: COOKIE_AUTH }) });
  try {
    const pa = d.req('POST', '/content/a', { body: '{}' });
    await aSent;
    assert.equal((await d.req('POST', '/content/b', { body: '{}' })).status, 200);
    assert.equal(base.calls.login.length, 2);
    const tokensAfterB = base.calls.token.length;
    releaseA();
    assert.equal((await pa).status, 200);
    assert.equal(base.calls.login.length, 2);
    assert.equal(base.calls.token.length, tokensAfterB, 'stale 401 did not drop the replacement session token');
    assert.equal(aTokens.length, 2);
    assert.notEqual(aTokens[1], aTokens[0]);
    assert.equal((await d.req('POST', '/content/b', { body: '{}' })).status, 200);
    assert.equal(base.calls.token.length, tokensAfterB);
  } finally {
    await d.proxy.close();
  }
});

test('static 401 eviction is scoped to the credential that was sent (identity + per-credential cooldown)', async () => {
  const values = ['static-token-AAAAAAAA', 'static-token-BBBBBBBB'];
  let fetches = 0;
  const executor = async () => ({
    fields: [
      { label: 'sap_allowed_origin', value: ORIGIN },
      { label: 'token', value: values[Math.min(fetches++, values.length - 1)] },
    ],
  });
  const vault = createVaultResolver({ executors: { '1password': executor }, fetchImpl: async () => jsonRes({}) });
  const b = bindingWith(null);
  const credA = await vault.resolveCredentials(b);
  assert.ok(credA.secrets.includes(values[0]));
  assert.equal(vault.evictOn401('aem', { expectedCredential: credA }), true);
  const credB = await vault.resolveCredentials(b);
  assert.ok(credB.secrets.includes(values[1]));
  assert.equal(fetches, 2);
  // A delayed 401 for A never evicts B.
  assert.equal(vault.evictOn401('aem', { expectedCredential: credA }), false);
  assert.equal(await vault.resolveCredentials(b), credB);
  assert.equal(fetches, 2);
  // B's own first 401, inside A's cooldown, evicts B.
  assert.equal(vault.evictOn401('aem', { expectedCredential: credB }), true);
  await vault.resolveCredentials(b);
  assert.equal(fetches, 3);
  // Repeated 401 for the same credential identity within its window is rate-limited.
  const credB2 = await vault.resolveCredentials(b);
  assert.equal(vault.evictOn401('aem', { expectedCredential: credB2 }), false);
});

test('scrubbing: session cookies minted during a CSRF fetch or pre-replay attempt are scrubbed from the final response', async () => {
  const CSRF_MINTED = 'csrf-minted-session-cookie-9999';
  const REPLAY_MINTED = 'replay-minted-session-cookie-8888';
  let writeAttempts = 0;
  const base = makeUpstream({ onLogin: loginWith([]) });
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === TOKEN_PATH) {
      return jsonRes({ token: TOKEN_1 }, 200, {
        'set-cookie': `SID=${CSRF_MINTED}; Path=/; Secure; HttpOnly`,
      });
    }
    if (u.pathname === '/content/echo-csrf-cookie') {
      // Echoes the cookie minted during the CSRF fetch without setting Set-Cookie on this response.
      return jsonRes({ echoed: init.headers.cookie });
    }
    if (u.pathname === '/content/echo-replay-cookie') {
      writeAttempts++;
      if (writeAttempts === 1) {
        return jsonRes({ e: 'stale' }, 403, {
          'set-cookie': `SID=${REPLAY_MINTED}; Path=/; Secure; HttpOnly`,
        });
      }
      // Replay attempt echoes the cookie rotated during Attempt 1 without setting Set-Cookie itself.
      return jsonRes({ echoed: init.headers.cookie });
    }
    return base.fetchImpl(url, init);
  };
  const d = await startDaemon({
    upstream: { fetchImpl, calls: base.calls },
    executor: cookieExecutor,
    config: makeConfig({ auth: COOKIE_AUTH }),
  });
  try {
    const r1 = await d.req('POST', '/content/echo-csrf-cookie', { body: '{}' });
    assert.equal(r1.status, 200);
    assert.equal(r1.body.toString('utf8').includes(CSRF_MINTED), false, 'cookie minted on CSRF fetch must be scrubbed');

    const r2 = await d.req('POST', '/content/echo-replay-cookie', { body: '{}' });
    assert.equal(r2.status, 200);
    assert.equal(writeAttempts, 2);
    assert.equal(r2.body.toString('utf8').includes(REPLAY_MINTED), false, 'cookie rotated on pre-replay 403 must be scrubbed');
  } finally {
    await d.proxy.close();
  }
});

test('overlapping CSRF fetches across credential rotation retire displaced tokens and reject stale non-cookie fetches', async () => {
  const b = bindingWith(CSRF_JSON);
  let release1;
  const gate1 = new Promise((r) => (release1 = r));
  let release2;
  const gate2 = new Promise((r) => (release2 = r));
  let calls = 0;

  // 1. Even without isCurrentCredential, overwriting slots always retires the displaced token.
  const mgr1 = createCsrfManager({
    fetchImpl: async () => {
      const idx = ++calls;
      if (idx === 1) { await gate1; return jsonRes({ token: TOKEN_1 }); }
      await gate2;
      return jsonRes({ token: TOKEN_2 });
    },
  });
  const cred1 = bearerCred('secret-cred-1111');
  const cred2 = bearerCred('secret-cred-2222');
  const p1 = mgr1.getToken(b, cred1);
  const p2 = mgr1.getToken(b, cred2);
  release1();
  assert.equal(await p1, TOKEN_1);
  release2();
  assert.equal(await p2, TOKEN_2);
  const secrets = mgr1.getSecrets();
  assert.ok(secrets.includes(TOKEN_1), 'displaced token from overlapping fetch must be retired, not dropped');
  assert.ok(secrets.includes(TOKEN_2), 'active token must be in getSecrets()');

  // 2. With isCurrentCredential, an in-flight fetch for a rotated-out non-cookie cred is discarded & retired.
  let activeCred = cred1;
  let releaseStale;
  const staleGate = new Promise((r) => (releaseStale = r));
  let fetchCount = 0;
  const mgr2 = createCsrfManager({
    isCurrentCredential: (_binding, cred) => cred === activeCred,
    fetchImpl: async () => {
      fetchCount++;
      if (fetchCount === 1) {
        await staleGate;
        return jsonRes({ token: TOKEN_1 });
      }
      return jsonRes({ token: TOKEN_2 });
    },
  });
  const stalePromise = mgr2.getToken(b, cred1);
  // Rotate active credential to cred2 while cred1's CSRF fetch is in flight.
  activeCred = cred2;
  assert.equal(await mgr2.getToken(b, cred2), TOKEN_2);
  releaseStale();
  await assert.rejects(stalePromise, (e) => e.code === 'csrf_fetch_failed' && e.staleSession === true);
  assert.equal(fetchCount, 2, 'stale non-cookie cred must not wastefully retry with itself');
  // cred2's slot must remain intact, and TOKEN_1 must still be retired for scrubbing.
  assert.equal(await mgr2.getToken(b, cred2), TOKEN_2);
  assert.equal(fetchCount, 2);
  assert.ok(mgr2.getSecrets().includes(TOKEN_1), 'discarded stale token stays scrubbed');
});

test('307/308 redirect hop returning 401 evicts credentials but never replays a non-idempotent POST from hop 0', async () => {
  const cfg = makeConfig({ csrf: null, auth: COOKIE_AUTH, extraAllow: [{ methods: ['POST'], paths: ['/next/**'] }] });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 2 };
  const base = makeUpstream({ onLogin: loginWith([]) });
  let step1Calls = 0;
  let step2Calls = 0;
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/content/step1') {
      step1Calls++;
      return new Response(null, { status: 308, headers: { location: '/next/step2' } });
    }
    if (u.pathname === '/next/step2') {
      step2Calls++;
      return jsonRes({ error: 'unauthorized' }, 401);
    }
    return base.fetchImpl(url, init);
  };
  const d = await startDaemon({ upstream: { fetchImpl, calls: base.calls }, executor: cookieExecutor, config: cfg });
  try {
    const r = await d.req('POST', '/content/step1', { body: '{}' });
    assert.equal(r.status, 401);
    assert.equal(step1Calls, 1, 'POST /content/step1 must NOT be executed twice after 308 -> 401');
    assert.equal(step2Calls, 1);
    assert.equal(base.calls.login.length, 1, 'no re-login replay should occur after a 308 redirect hop');
  } finally {
    await d.proxy.close();
  }
});

test('token endpoint 401 (OAuth): marks revoked access token rejected so the next request refreshes and succeeds', async () => {
  const TOKEN_URL = 'https://auth.example.com/oauth/token';
  const cfg = makeConfig({
    auth: {
      type: 'oauth',
      clientId: 'cli-test',
      authorizationUrl: 'https://auth.example.com/oauth/authorize',
      tokenUrl: TOKEN_URL,
      tokenField: 'oauth_tokens',
      scopes: ['read', 'write'],
    },
    csrf: CSRF_JSON,
  });
  const state = validateHostsConfig(cfg);
  const binding = state.bindings.aem;
  const OLD_ACCESS = 'oauth-access-revoked-111111';
  const NEW_ACCESS = 'oauth-access-fresh-22222222';
  const REFRESH_TOK = 'oauth-refresh-token-33333333';
  const nowMs = Date.now();
  let storedTokenJson = serializeOAuthBundle(
    stampOAuthBundle(
      {
        v: 1,
        access_token: OLD_ACCESS,
        refresh_token: REFRESH_TOK,
        token_type: 'Bearer',
        expires_at: nowMs + 3600_000, // unexpired!
        issued_at: nowMs,
        scope: null,
      },
      binding,
    ),
  );

  let refreshCalls = 0;
  let writeCalls = 0;
  const oauthProvider = Object.freeze({
    id: '1password',
    mayPromptUser: false,
    validateProviderConfig: (c) => c,
    validateSecretRef: (r) => r,
    getLockKeys: () => ({ authKey: 'a', itemKey: 'oauth-item' }),
    fetchItem: async () => ({
      explicitOriginValues: [`${ORIGIN} https://auth.example.com`],
      fallbackUrls: [],
      fields: [{ label: 'oauth_tokens', value: storedTokenJson }],
    }),
    writeItem: async (_ref, update) => {
      storedTokenJson = update.fields.oauth_tokens;
    },
  });
  const providers = Object.assign(Object.create(null), { '1password': oauthProvider });

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (url === TOKEN_URL) {
      refreshCalls++;
      return jsonRes({
        access_token: NEW_ACCESS,
        refresh_token: REFRESH_TOK,
        token_type: 'Bearer',
        expires_in: 3600,
      });
    }
    if (u.pathname === TOKEN_PATH) {
      if (init.headers.authorization === `Bearer ${OLD_ACCESS}`) {
        return new Response('revoked', { status: 401 });
      }
      assert.equal(init.headers.authorization, `Bearer ${NEW_ACCESS}`);
      return jsonRes({ token: TOKEN_1 });
    }
    if (u.pathname === '/content/a') {
      writeCalls++;
      assert.equal(init.headers.authorization, `Bearer ${NEW_ACCESS}`);
      assert.equal(init.headers['csrf-token'], TOKEN_1);
      return jsonRes({ ok: true });
    }
    return new Response('not found', { status: 404 });
  };

  const vault = createVaultResolver({ providers, fetchImpl, state });
  const { socketPath: sock } = tmpDir('sap-oauth-csrf-');
  const proxy = createProxyServer({ state, vault, fetchImpl, idleTimeoutMs: 0 });
  await proxy.listen(sock);
  try {
    const r1 = await udsRequest({
      socketPath: sock,
      method: 'POST',
      reqPath: '/content/a',
      headers: { ...H, 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    });
    assert.equal(r1.status, 502);
    assert.equal(JSON.parse(r1.body.toString('utf8')).error, 'csrf_fetch_failed');
    assert.equal(writeCalls, 0);

    // Next request must refresh the unexpired-but-revoked access_token and succeed!
    const r2 = await udsRequest({
      socketPath: sock,
      method: 'POST',
      reqPath: '/content/a',
      headers: { ...H, 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    });
    assert.equal(r2.status, 200);
    assert.equal(refreshCalls, 1, 'OAuth token refresh must run after CSRF endpoint 401');
    assert.equal(writeCalls, 1);
  } finally {
    await proxy.close();
  }
});

test('daemon-wired cookie session rotation (G1 -> G2) refetches CSRF token for G2 instead of failing 502', async () => {
  const cfg = makeConfig({ auth: COOKIE_AUTH, csrf: CSRF_JSON });
  const state = validateHostsConfig(cfg);
  const binding = state.bindings.aem;

  let loginNum = 0;
  let csrfCalls = 0;
  let releaseFirstCsrf;
  const firstCsrfGate = new Promise((r) => (releaseFirstCsrf = r));
  let firstCsrfEntered;
  const firstCsrfEnteredPromise = new Promise((r) => (firstCsrfEntered = r));
  const writeTokens = [];
  const writeCookies = [];

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/login') {
      loginNum++;
      const sid = loginNum === 1 ? 'sess-gen1-aaaaaaaa' : 'sess-gen2-bbbbbbbb';
      return new Response('ok', {
        status: 200,
        headers: { 'set-cookie': `sid=${sid}; Path=/; HttpOnly; Secure` },
      });
    }
    if (u.pathname === TOKEN_PATH) {
      csrfCalls++;
      if (csrfCalls === 1) {
        assert.match(init.headers.cookie || '', /sid=sess-gen1-aaaaaaaa/);
        firstCsrfEntered();
        await firstCsrfGate;
        return jsonRes({ token: TOKEN_1 });
      }
      assert.match(init.headers.cookie || '', /sid=sess-gen2-bbbbbbbb/);
      return jsonRes({ token: TOKEN_2 });
    }
    if (u.pathname === '/content/a') {
      writeTokens.push(init.headers['csrf-token']);
      writeCookies.push(init.headers.cookie);
      return jsonRes({ ok: true });
    }
    return new Response('not found', { status: 404 });
  };

  const vault = createVaultResolver({ executors: { '1password': cookieExecutor }, fetchImpl, state });
  const { socketPath: sock } = tmpDir('sap-cookie-rot-csrf-');
  const proxy = createProxyServer({ state, vault, fetchImpl, idleTimeoutMs: 0 });
  await proxy.listen(sock);
  try {
    // 1. Start POST /content/a under G1; pause its CSRF fetch mid-flight.
    const req1 = udsRequest({
      socketPath: sock,
      method: 'POST',
      reqPath: '/content/a',
      headers: { ...H, 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    });
    await firstCsrfEnteredPromise;

    // Rotate cookie session G1 -> G2 while req1's CSRF fetch is in flight.
    await vault.resolveCredentials(binding, { force: true });
    assert.equal(loginNum, 2);

    // Release G1's CSRF fetch: getToken() discards G1's token, refetches with G2, and succeeds.
    releaseFirstCsrf();
    const r1 = await req1;
    assert.equal(r1.status, 200, `expected 200 after G1->G2 CSRF refetch, got ${r1.status}: ${r1.body.toString('utf8')}`);
    assert.equal(csrfCalls, 2);
    assert.deepEqual(writeTokens, [TOKEN_2]);
    assert.match(writeCookies[0], /sid=sess-gen2-bbbbbbbb/);
  } finally {
    await proxy.close();
  }
});

test('cookie-auth CSRF fetch fails fast without sending unauthenticated GETs when partition is evicted or pending 2FA', async () => {
  const b = bindingWith(CSRF_JSON, COOKIE_AUTH);
  const jar = createCookieJar();
  jar.initSession(b.id, ORIGIN, { sessionExpiresAt: Date.now() + 600_000 });
  jar.ingestSetCookies(b.id, ORIGIN, ['sid=active-session-1234; Path=/; HttpOnly; Secure']);
  const cred = { type: 'cookie', cookieJar: jar };

  let fetchCalls = 0;
  const mgr = createCsrfManager({
    fetchImpl: async () => {
      fetchCalls++;
      return jsonRes({ token: TOKEN_1 });
    },
  });

  // 1. Evicted partition: startGeneration === null -> fail fast, 0 upstream fetches.
  jar.evictPartition(b.id, ORIGIN);
  await assert.rejects(() => mgr.getToken(b, cred), (e) => e.code === 'csrf_fetch_failed' && !e.staleSession);
  assert.equal(fetchCalls, 0, 'must not fire unauthenticated CSRF GETs when cookie partition is evicted');

  // 2. Pending 2FA partition: startGeneration === null -> fail fast, 0 upstream fetches.
  jar.initSession(b.id, ORIGIN, { sessionExpiresAt: Date.now() + 600_000, pending: true });
  jar.ingestSetCookies(b.id, ORIGIN, ['sid=pending-2fa-5678; Path=/; HttpOnly; Secure'], { includePending: true });
  await assert.rejects(() => mgr.getToken(b, cred), (e) => e.code === 'csrf_fetch_failed' && !e.staleSession);
  assert.equal(fetchCalls, 0, 'must not fire unauthenticated CSRF GETs while 2FA partition is pending');
});

test('CSRF fetch caps retired raw Set-Cookie candidates so one response cannot flush the shared retired ring buffer', async () => {
  const b1 = bindingWith(CSRF_JSON, COOKIE_AUTH);
  const b2 = { ...bindingWith(CSRF_JSON, COOKIE_AUTH), id: 'other-binding' };
  const jar = createCookieJar();
  jar.initSession(b1.id, ORIGIN, { sessionExpiresAt: Date.now() + 600_000 });
  jar.ingestSetCookies(b1.id, ORIGIN, ['sid=active-session-1234; Path=/; HttpOnly; Secure']);
  jar.initSession(b2.id, ORIGIN, { sessionExpiresAt: Date.now() + 600_000 });
  jar.ingestSetCookies(b2.id, ORIGIN, ['sid=other-session-5678; Path=/; HttpOnly; Secure']);

  const SENTINEL_TOKEN = 'sentinel-retired-csrf-token-99999';
  let call = 0;
  const mgr = createCsrfManager({
    fetchImpl: async () => {
      call++;
      if (call === 1) return jsonRes({ token: SENTINEL_TOKEN });
      const headers = new Headers({ 'content-type': 'application/json' });
      for (let i = 0; i < 80; i++) {
        headers.append('set-cookie', `c${i}=cookie-secret-val-${String(i).padStart(4, '0')}; Path=/; HttpOnly; Secure`);
      }
      return new Response(JSON.stringify({ token: TOKEN_2 }), { status: 200, headers });
    },
  });

  // Seed SENTINEL_TOKEN into the shared retired ring buffer via b2.
  assert.equal(await mgr.getToken(b2, { type: 'cookie', cookieJar: jar }), SENTINEL_TOKEN);
  mgr.invalidate(b2.id);
  assert.ok(mgr.getSecrets().includes(SENTINEL_TOKEN));

  // Fetch for b1 receives 80 Set-Cookie headers (160 raw candidates > MAX_RETIRED_TOKENS=128).
  assert.equal(await mgr.getToken(b1, { type: 'cookie', cookieJar: jar }), TOKEN_2);
  const secrets = mgr.getSecrets();
  assert.ok(
    secrets.includes(SENTINEL_TOKEN),
    'a single CSRF response with many Set-Cookie headers must not flush prior retired tokens',
  );
  assert.ok(secrets.includes('cookie-secret-val-0000'), 'leading Set-Cookie candidates are still retired');
});

test('OAuth 401 on non-replayable 308 redirect hop marks revoked access token rejected so next request refreshes immediately', async () => {
  const TOKEN_URL = 'https://auth.example.com/oauth/token';
  const cfg = makeConfig({
    auth: {
      type: 'oauth',
      clientId: 'cli-test',
      authorizationUrl: 'https://auth.example.com/oauth/authorize',
      tokenUrl: TOKEN_URL,
      tokenField: 'oauth_tokens',
      scopes: ['read', 'write'],
    },
    csrf: null,
    extraAllow: [{ methods: ['POST'], paths: ['/next/**'] }],
  });
  cfg.bindings.aem.policy.redirects = { mode: 'same-origin', maxHops: 2 };
  const state = validateHostsConfig(cfg);
  const binding = state.bindings.aem;

  const OLD_ACCESS = 'oauth-access-revoked-aaaa1111';
  const NEW_ACCESS = 'oauth-access-fresh-bbbb2222';
  const REFRESH_TOK = 'oauth-refresh-token-cccc3333';
  const nowMs = Date.now();
  let storedTokenJson = serializeOAuthBundle(
    stampOAuthBundle(
      {
        v: 1,
        access_token: OLD_ACCESS,
        refresh_token: REFRESH_TOK,
        token_type: 'Bearer',
        expires_at: nowMs + 3600_000, // unexpired!
        issued_at: nowMs,
        scope: null,
      },
      binding,
    ),
  );

  let refreshCalls = 0;
  let step1Calls = 0;
  let step2Calls = 0;
  let nextReqCalls = 0;
  const oauthProvider = Object.freeze({
    id: '1password',
    mayPromptUser: false,
    validateProviderConfig: (c) => c,
    validateSecretRef: (r) => r,
    getLockKeys: () => ({ authKey: 'a', itemKey: 'oauth-redirect-item' }),
    fetchItem: async () => ({
      explicitOriginValues: [`${ORIGIN} https://auth.example.com`],
      fallbackUrls: [],
      fields: [{ label: 'oauth_tokens', value: storedTokenJson }],
    }),
    writeItem: async (_ref, update) => {
      storedTokenJson = update.fields.oauth_tokens;
    },
  });
  const providers = Object.assign(Object.create(null), { '1password': oauthProvider });

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (url === TOKEN_URL) {
      refreshCalls++;
      return jsonRes({
        access_token: NEW_ACCESS,
        refresh_token: REFRESH_TOK,
        token_type: 'Bearer',
        expires_in: 3600,
      });
    }
    if (u.pathname === '/content/step1') {
      step1Calls++;
      return new Response(null, { status: 308, headers: { location: '/next/step2' } });
    }
    if (u.pathname === '/next/step2') {
      step2Calls++;
      return jsonRes({ error: 'unauthorized' }, 401);
    }
    if (u.pathname === '/content/a') {
      nextReqCalls++;
      assert.equal(
        init.headers.authorization,
        `Bearer ${NEW_ACCESS}`,
        'next request must use refreshed token immediately without an extra 401 round-trip',
      );
      return jsonRes({ ok: true });
    }
    return new Response('not found', { status: 404 });
  };

  const vault = createVaultResolver({ providers, fetchImpl, state });
  const { socketPath: sock } = tmpDir('sap-oauth-308-401-');
  const proxy = createProxyServer({ state, vault, fetchImpl, idleTimeoutMs: 0 });
  await proxy.listen(sock);
  try {
    const r1 = await udsRequest({
      socketPath: sock,
      method: 'POST',
      reqPath: '/content/step1',
      headers: { ...H, 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    });
    assert.equal(r1.status, 401);
    assert.equal(step1Calls, 1, 'POST /content/step1 must not be replayed after 308 -> 401');
    assert.equal(step2Calls, 1);
    assert.equal(refreshCalls, 0);

    const r2 = await udsRequest({
      socketPath: sock,
      method: 'POST',
      reqPath: '/content/a',
      headers: { ...H, 'content-type': 'application/json' },
      body: Buffer.from('{}'),
    });
    assert.equal(r2.status, 200);
    assert.equal(refreshCalls, 1, 'next request must refresh immediately using rejected-token marker');
    assert.equal(nextReqCalls, 1);
  } finally {
    await proxy.close();
  }
});
