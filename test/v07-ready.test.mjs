// ADR-0010: binding readiness pre-flight (`sap ready`, GET /__ready).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { validateHostsConfig, routeRequest } from '../src/proxy/router.mjs';
import { createVaultResolver, VaultError } from '../src/proxy/vault.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { NEGATIVE_CACHE_MS, oauthConfigFingerprint } from '../src/proxy/vault-items.mjs';
import { udsRequest } from '../src/shared/runtime.mjs';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../src/shared/version.mjs';
import { makeTempFixture, runCli } from './helpers/common.mjs';

const ALLOW = { allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] };
const OAUTH_AUTH = {
  type: 'oauth',
  clientId: 'cid-svc',
  authorizationUrl: 'https://api.svc.test/authorize',
  tokenUrl: 'https://api.svc.test/token',
};

const CONFIG = {
  notifications: true,
  providers: { '1password': { account: 'my.1password.com' } },
  bindings: {
    gh: { origin: 'https://api.github.com', auth: { type: 'bearer', field: 'token' }, policy: ALLOW },
    basic: { origin: 'https://basic.example.test', auth: { type: 'basic', usernameField: 'username', passwordField: 'password' }, policy: ALLOW },
    hdr: { origin: 'https://hdr.example.test', auth: { type: 'header', headerName: 'x-api-key', field: 'token' }, policy: ALLOW },
    'oauth-a': { origin: 'https://api.svc.test', auth: OAUTH_AUTH, policy: ALLOW },
    'oauth-b': { origin: 'https://api2.svc.test', auth: OAUTH_AUTH, policy: ALLOW },
    portal: {
      origin: 'https://portal.example.test',
      auth: { type: 'cookie', login: { url: 'https://portal.example.test/session', fields: { username: 'username', password: 'password' } } },
      policy: ALLOW,
    },
    'multi-a': { origin: 'https://multi.example.test', auth: { type: 'bearer', field: 'token' }, policy: ALLOW },
    'multi-b': { origin: 'https://multi.example.test', auth: { type: 'bearer', field: 'token' }, policy: ALLOW },
  },
  secrets: {
    gh: { ref: { vault: 'V', itemId: 'uuid-gh' } },
    basic: { ref: { vault: 'V', itemId: 'uuid-basic' } },
    hdr: { ref: { vault: 'V', itemId: 'uuid-hdr' } },
    'oauth-a': { ttlSeconds: 600, ref: { vault: 'V', itemId: 'uuid-oauth' } },
    'oauth-b': { ttlSeconds: 600, ref: { vault: 'V', itemId: 'uuid-oauth' } },
    portal: { ref: { vault: 'V', itemId: 'uuid-portal' } },
    'multi-a': { ref: { vault: 'V', itemId: 'uuid-multi-a' } },
    'multi-b': { ref: { vault: 'V', itemId: 'uuid-multi-b' } },
  },
};

// Non-ambiguous origin + binding pairs covering every auth type.
const SINGLE = [
  ['gh', 'https://api.github.com', 'bearer'],
  ['basic', 'https://basic.example.test', 'basic'],
  ['hdr', 'https://hdr.example.test', 'header'],
  ['oauth-a', 'https://api.svc.test', 'oauth'],
  ['portal', 'https://portal.example.test', 'cookie'],
];

const originField = (value) => ({ label: 'sap_allowed_origin', value });
const item = (id, origin, fields) => ({ id, title: id, fields: [originField(origin), ...fields] });

function oauthTokenField(state, clock) {
  return {
    label: 'oauth_token',
    type: 'CONCEALED',
    value: JSON.stringify({
      v: 1,
      access_token: 'at_ready_test_123456',
      refresh_token: 'rt_ready_test_123456',
      token_type: 'Bearer',
      issued_at: clock,
      expires_at: clock + 3_600_000,
      cfg: oauthConfigFingerprint(state.bindings['oauth-a']),
    }),
  };
}

function makeItems(state, clock, { oauthToken = true } = {}) {
  return {
    'uuid-gh': item('uuid-gh', 'https://api.github.com', [{ label: 'token', value: 'ghp_ready_secret_1234' }]),
    'uuid-basic': item('uuid-basic', 'https://basic.example.test', [
      { label: 'username', value: 'svc-user' },
      { label: 'password', value: 'basic_pw_secret_1234' },
    ]),
    'uuid-hdr': item('uuid-hdr', 'https://hdr.example.test', [{ label: 'token', value: 'hdr_key_secret_1234' }]),
    'uuid-oauth': item('uuid-oauth', 'https://api.svc.test, https://api2.svc.test', oauthToken ? [oauthTokenField(state, clock)] : []),
    'uuid-portal': item('uuid-portal', 'https://portal.example.test', [
      { label: 'username', value: 'portal-user' },
      { label: 'password', value: 'portal_pw_secret_1234' },
    ]),
    'uuid-multi-a': item('uuid-multi-a', 'https://multi.example.test', [{ label: 'token', value: 'multi_a_secret_1234' }]),
    'uuid-multi-b': item('uuid-multi-b', 'https://multi.example.test', [{ label: 'token', value: 'multi_b_secret_1234' }]),
  };
}

// Minimal 1Password CLI double: `item get` and `item edit` (stdin JSON), with an optional injected failure.
function createOpStore(initial) {
  const items = new Map(Object.entries(initial).map(([k, v]) => [k, structuredClone(v)]));
  const store = {
    calls: 0,
    failGet: null,
    items,
    executor: async (args, opts = {}) => {
      store.calls++;
      const it = items.get(args[2]);
      if (args[0] === 'item' && args[1] === 'get') {
        if (store.failGet) throw store.failGet;
        if (!it) throw new VaultError('op_failed', '1Password item not found in configured vault', 502);
        return structuredClone(it);
      }
      if (args[0] === 'item' && args[1] === 'edit') {
        const raw = Buffer.isBuffer(opts.stdin) ? opts.stdin.toString('utf8') : opts.stdin;
        items.set(args[2], JSON.parse(raw));
        return structuredClone(items.get(args[2]));
      }
      throw new Error(`Unexpected op command: ${args.join(' ')}`);
    },
    setFields(id, fields) {
      items.set(id, { ...items.get(id), fields: structuredClone(fields) });
    },
  };
  return store;
}

async function startProxy({ oauthToken = true, portalStatus = 200, state: givenState = null, store: givenStore = null } = {}) {
  const fx = makeTempFixture(CONFIG, 'sap-v07-');
  const state = givenState ?? validateHostsConfig(structuredClone(CONFIG));
  const clock = { t: 1_000_000 };
  const store = givenStore ?? createOpStore(makeItems(state, clock.t, { oauthToken }));
  const counts = { fetch: 0, notify: 0, confirm: 0, resolve: 0 };
  const fetchImpl = async (url) => {
    counts.fetch++;
    if (url === 'https://portal.example.test/session') {
      const h = new Headers();
      if (portalStatus === 200) h.append('set-cookie', 'sid=portal_session_cookie_1234; Path=/; Secure; HttpOnly');
      return new Response('{}', { status: portalStatus, headers: h });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock.t,
    fetchImpl,
    state,
    onBeforeInteractiveFetch: () => { counts.notify++; },
  });
  for (const m of ['resolveCredentials', 'preflightOAuthBinding', 'verifyOAuthBinding', 'verifyCookieBinding', 'storeOAuthTokens']) {
    const orig = vault[m];
    vault[m] = (...args) => { counts.resolve++; return orig(...args); };
  }
  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl,
    confirmImpl: async () => { counts.confirm++; return { approved: true }; },
    notifyImpl: async () => { counts.notify++; return { ok: true }; },
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  const parse = (res) => ({ status: res.status, headers: res.headers, json: JSON.parse(res.body.toString('utf8')) });
  const ctx = {
    fx,
    state,
    store,
    vault,
    clock,
    counts,
    snapshot: () => ({ ...counts, op: store.calls }),
    readyPath: (origin, binding = null) =>
      `/__ready?origin=${encodeURIComponent(origin)}${binding ? `&binding=${encodeURIComponent(binding)}` : ''}`,
    raw: async (reqPath, { method = 'GET', headers = {}, body = null } = {}) =>
      parse(await udsRequest({ socketPath: fx.socketPath, method, reqPath, headers, body })),
    ready: (origin, binding = null, headers = {}) => ctx.raw(ctx.readyPath(origin, binding), { headers }),
    request: (origin, binding = null, reqPath = '/x') =>
      ctx.raw(reqPath, { headers: { 'x-sap-origin': origin, ...(binding ? { 'x-sap-binding': binding } : {}) } }),
    close: async () => {
      await proxy.close();
      fx.cleanup();
    },
  };
  return ctx;
}

const delta = (before, after) => Object.fromEntries(Object.keys(after).map((k) => [k, after[k] - before[k]]));
const ZERO = { fetch: 0, notify: 0, confirm: 0, resolve: 0, op: 0 };

test('ADR-0010 TR-1: ready never invokes providers, fetch, prompts, or credential resolution (all auth types, cold and warm)', async () => {
  const p = await startProxy();
  try {
    const targets = [...SINGLE, ['multi-a', 'https://multi.example.test', 'bearer', 'multi-a']];
    for (const [id, origin, authType, b = null] of targets) {
      let before = p.snapshot();
      const cold = await p.ready(origin, b);
      assert.deepEqual(delta(before, p.snapshot()), ZERO, `${id} cold peek must be side-effect free`);
      assert.equal(cold.status, 200);
      assert.deepEqual(cold.json, { ready: true, bindingId: id, origin, authType, state: 'cold' });

      const warmUp = await p.request(origin, b);
      assert.equal(warmUp.status, 200, `${id} warm-up request: ${JSON.stringify(warmUp.json)}`);
      assert.ok(p.snapshot().op > before.op, 'warm-up must have used the vault (spies are live)');

      before = p.snapshot();
      const warm = await p.ready(origin, b);
      assert.deepEqual(delta(before, p.snapshot()), ZERO, `${id} warm peek must be side-effect free`);
      assert.deepEqual(warm.json, { ready: true, bindingId: id, origin, authType, state: 'warm' });
    }
    assert.ok(p.counts.notify > 0, 'notification spy must be wired (cold resolutions notify)');

    // OAuth refresh path: token inside leeway is warm until positiveCache expiry, then cold without refreshing.
    p.clock.t += 3_590_000;
    const before = p.snapshot();
    const r = await p.ready('https://api.svc.test');
    assert.equal(r.json.state, 'cold');
    assert.deepEqual(delta(before, p.snapshot()), ZERO);
  } finally {
    await p.close();
  }
});

test('ADR-0010 TR-2: loginRequired outlives NEGATIVE_CACHE_MS and is cleared by login (slot-wide), success, unlock, and restart', async () => {
  const p = await startProxy({ oauthToken: false });
  const tokenFields = () => [originField('https://api.svc.test, https://api2.svc.test'), oauthTokenField(p.state, p.clock.t)];
  const noTokenFields = [originField('https://api.svc.test, https://api2.svc.test')];
  try {
    for (const [id, origin] of [['oauth-a', 'https://api.svc.test'], ['oauth-b', 'https://api2.svc.test']]) {
      const req = await p.request(origin);
      assert.equal(req.status, 401);
      assert.equal(req.json.error, 'auth_required');
      const r = await p.ready(origin);
      assert.deepEqual(r.json, req.json);
      assert.equal(r.json.remediation, `Run: sap login ${id}`);
    }

    // 1. Survives the 30s negativeCache window.
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    assert.equal((await p.ready('https://api.svc.test')).json.error, 'auth_required');
    assert.equal((await p.ready('https://api2.svc.test')).json.error, 'auth_required');

    // 2. sap login (storeOAuthTokens) clears the marker for every binding sharing the token slot.
    await p.vault.storeOAuthTokens(p.state.bindings['oauth-a'], {
      v: 1,
      access_token: 'at_login_ready_1234',
      refresh_token: 'rt_login_ready_1234',
      token_type: 'Bearer',
      issued_at: p.clock.t,
      expires_at: p.clock.t + 3_600_000,
      scope: null,
    });
    assert.equal((await p.ready('https://api.svc.test')).json.state, 'warm');
    assert.equal((await p.ready('https://api2.svc.test')).json.state, 'cold');

    // 3. A successful resolution clears it.
    p.store.setFields('uuid-oauth', noTokenFields);
    assert.equal((await p.request('https://api2.svc.test')).json.error, 'auth_required');
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    assert.equal((await p.ready('https://api2.svc.test')).json.error, 'auth_required');
    p.store.setFields('uuid-oauth', tokenFields());
    assert.equal((await p.request('https://api2.svc.test')).status, 200);
    assert.equal((await p.ready('https://api2.svc.test')).json.state, 'warm');

    // 4. An OAuth binding whose positiveCache entry expired reports cold.
    p.clock.t += 601_000;
    assert.equal((await p.ready('https://api.svc.test')).json.state, 'cold');
    assert.equal((await p.ready('https://api2.svc.test')).json.state, 'cold');

    // 5. sap unlock clears it (here the unlock itself fails on a locked vault: cached for 30s, then cold).
    p.store.setFields('uuid-oauth', noTokenFields);
    assert.equal((await p.request('https://api.svc.test')).json.error, 'auth_required');
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    assert.equal((await p.ready('https://api.svc.test')).json.error, 'auth_required');
    p.store.failGet = new VaultError('op_failed', '1Password is locked', 502, 'Unlock 1Password and run: sap unlock');
    const unlock = await p.raw('/__unlock', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['oauth-a'] })),
    });
    assert.equal(unlock.status, 502);
    const afterUnlock = await p.ready('https://api.svc.test');
    assert.equal(afterUnlock.json.error, 'op_failed');
    const reqAfterUnlock = await p.request('https://api.svc.test');
    const { reason: _r1, ...readyRest } = afterUnlock.json;
    const { reason: _r2, ...reqRest } = reqAfterUnlock.json;
    assert.deepEqual(readyRest, reqRest);
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    assert.equal((await p.ready('https://api.svc.test')).json.state, 'cold');

    // 6. Config reload restarts the daemon; the marker is never persisted.
    p.store.failGet = null;
    assert.equal((await p.request('https://api.svc.test')).json.error, 'auth_required');
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    assert.equal((await p.ready('https://api.svc.test')).json.error, 'auth_required');
  } finally {
    await p.close();
  }
  const restarted = await startProxy({ store: p.store });
  try {
    assert.equal((await restarted.ready('https://api.svc.test')).json.state, 'cold');
  } finally {
    await restarted.close();
  }
});

test('ADR-0010 TR-3: not-ready states return the same error body as the equivalent request', async () => {
  const p = await startProxy({ oauthToken: false, portalStatus: 401 });
  try {
    p.store.items.delete('uuid-gh');
    p.store.setFields('uuid-hdr', [originField('https://evil.example.test'), { label: 'token', value: 'hdr_key_secret_1234' }]);

    const cases = [
      ['host_not_configured', 'https://nope.example.test', null, 404],
      ['unknown_binding', 'https://api.github.com', 'ghost', 404],
      ['origin_mismatch', 'https://basic.example.test', 'gh', 400],
      ['ambiguous_binding', 'https://multi.example.test', null, 409],
      ['auth_required', 'https://api.svc.test', null, 401],
      ['op_failed', 'https://api.github.com', null, 502],
      ['origin_mismatch', 'https://hdr.example.test', null, 403],
      ['cookie_login_rejected', 'https://portal.example.test', null, 502],
    ];
    for (const [code, origin, b, status] of cases) {
      const req = await p.request(origin, b);
      const r = await p.ready(origin, b);
      assert.equal(r.status, status, `${code}: ${JSON.stringify(r.json)}`);
      assert.equal(r.json.error, code);
      assert.equal(r.headers['x-skill-proxy-error'], '1');
      const { reason: readyReason, ...readyRest } = r.json;
      const { reason: reqReason, ...reqRest } = req.json;
      assert.deepEqual(readyRest, reqRest, `${code} must match the request error body (except the fixed reason)`);
      assert.equal(typeof readyReason, 'string');
      assert.ok(readyReason.length > 0 && typeof reqReason === 'string');
      if (['host_not_configured', 'unknown_binding', 'ambiguous_binding'].includes(code) || b === 'gh') {
        assert.equal(readyReason, reqReason, `${code}: router reasons are identical`);
      }
      assert.equal(r.json.ready, undefined);
    }
    // Vault-cached reasons are fixed text: values read from the vault item are never echoed.
    const mismatch = await p.ready('https://hdr.example.test');
    assert.equal(mismatch.json.error, 'origin_mismatch');
    assert.doesNotMatch(mismatch.json.reason, /evil/);
    assert.deepEqual((await p.ready('https://multi.example.test')).json.candidates, ['multi-a', 'multi-b']);

    // Transient vault failures fall back to cold after NEGATIVE_CACHE_MS; auth_required does not.
    p.clock.t += NEGATIVE_CACHE_MS + 1_000;
    for (const origin of ['https://api.github.com', 'https://hdr.example.test', 'https://portal.example.test']) {
      assert.equal((await p.ready(origin)).json.state, 'cold', origin);
    }
    assert.equal((await p.ready('https://api.svc.test')).json.error, 'auth_required');
  } finally {
    await p.close();
  }
});

test('ADR-0010 TR-4: sap ready exit codes and zero-stdout contract', async () => {
  const p = await startProxy({ oauthToken: false });
  const sock = p.fx.socketPath;
  try {
    const ok = await runCli(['--socket', sock, 'ready', 'https://api.github.com/repos/x?page=2']);
    assert.equal(ok.status, 0, ok.stderr);
    assert.deepEqual(JSON.parse(ok.stdout), { ready: true, bindingId: 'gh', origin: 'https://api.github.com', authType: 'bearer', state: 'cold' });

    const bAfter = await runCli(['--socket', sock, 'ready', 'https://multi.example.test', '-b', 'multi-b']);
    assert.equal(bAfter.status, 0, bAfter.stderr);
    assert.equal(JSON.parse(bAfter.stdout).bindingId, 'multi-b');
    const bBefore = await runCli(['--socket', sock, '-b', 'multi-a', 'ready', 'https://multi.example.test']);
    assert.equal(JSON.parse(bBefore.stdout).bindingId, 'multi-a');

    await p.request('https://api.svc.test');
    const notReady = [
      [['ready', 'https://nope.example.test'], 'host_not_configured'],
      [['ready', 'https://multi.example.test'], 'ambiguous_binding'],
      [['-b', 'ghost', 'ready', 'https://api.github.com'], 'unknown_binding'],
      [['-b', 'gh', 'ready', 'https://basic.example.test'], 'origin_mismatch'],
      [['ready', 'https://api.svc.test'], 'auth_required'],
    ];
    for (const [args, code] of notReady) {
      const r = await runCli(['--socket', sock, ...args]);
      assert.equal(r.status, 1, `${code}: ${r.stderr}`);
      assert.equal(r.stdout, '', `${code} must write 0 stdout bytes`);
      const err = JSON.parse(r.stderr);
      assert.equal(err.error, code);
      assert.equal(typeof err.remediation, 'string');
    }

    for (const args of [['ready'], ['ready', 'http://api.github.com'], ['ready', 'https://a.test', 'https://b.test'], ['ready', '--bogus', 'https://a.test']]) {
      const r = await runCli(['--socket', sock, ...args]);
      assert.equal(r.status, 2, args.join(' '));
      assert.equal(r.stdout, '');
      assert.ok(JSON.parse(r.stderr).error);
    }
  } finally {
    await p.close();
  }
});

test('ADR-0010 TR-5: router parity between ready and real requests over an origin × binding corpus', async () => {
  const p = await startProxy();
  try {
    const origins = [
      ...new Set(Object.values(p.state.bindings).map((b) => b.origin)),
      'https://nope.example.test',
      'https://api.github.com:8443',
    ];
    const bindingIds = [null, ...Object.keys(p.state.bindings), 'ghost'];
    for (const origin of origins) {
      for (const b of bindingIds) {
        const headers = { 'x-sap-origin': origin, ...(b ? { 'x-sap-binding': b } : {}) };
        const routed = routeRequest({ method: 'GET', url: '/', headers }, p.state);
        const r = await p.ready(origin, b);
        const label = `${origin} -b ${b}`;
        if (routed.ok) {
          assert.equal(r.status, 200, label);
          assert.equal(r.json.bindingId, routed.binding.id, label);
          continue;
        }
        const req = await p.request(origin, b, '/');
        assert.deepEqual(r.json, req.json, label);
        assert.equal(r.json.error, routed.error, label);
        assert.equal(r.json.remediation, routed.remediation, label);
      }
    }
  } finally {
    await p.close();
  }
});

test('ADR-0010 TR-6: /__ready rejects X-SAP-* headers and malformed parameters; no side effects under concurrent load', async () => {
  const p = await startProxy();
  try {
    const before = p.snapshot();
    const gh = encodeURIComponent('https://api.github.com');
    for (const headers of [{ 'x-sap-binding': 'gh' }, { 'x-sap-whatever': '1' }]) {
      const r = await p.raw(p.readyPath('https://api.github.com'), { headers });
      assert.equal(r.status, 400);
      assert.equal(r.json.error, 'missing_origin', 'X-SAP-* requests are never treated as /__ready');
      assert.equal(r.json.ready, undefined);
    }

    const badQueries = [
      '/__ready',
      '/__ready?',
      '/__ready?origin=',
      '/__ready?origin',
      `/__ready?foo=1&origin=${gh}`,
      `/__ready?ORIGIN=${gh}`,
      `/__ready?origin=${gh}&`,
      `/__ready?origin=${gh}&origin=${gh}`,
      `/__ready?origin=${gh}&binding=gh&binding=gh`,
      '/__ready?origin=https://api.github.com',
      '/__ready?origin=%ZZ',
      `/__ready?origin=${encodeURIComponent('https://API.github.com')}`,
      `/__ready?origin=${encodeURIComponent('https://api.github.com:443')}`,
      `/__ready?origin=${encodeURIComponent('https://api.github.com/')}`,
      `/__ready?origin=${encodeURIComponent('https://api.github.com/user')}`,
      `/__ready?origin=${encodeURIComponent('http://api.github.com')}`,
      `/__ready?origin=${encodeURIComponent('https://u:p@api.github.com')}`,
      `/__ready?origin=${gh}&binding=`,
      `/__ready?origin=${gh}&binding=${encodeURIComponent('bad id')}`,
      `/__ready?binding=gh`,
    ];
    for (const q of badQueries) {
      const r = await p.raw(q);
      assert.equal(r.status, 400, q);
      assert.equal(r.json.error, 'invalid_ready_query', q);
    }
    const withBody = await p.raw(p.readyPath('https://api.github.com'), { body: Buffer.from('x') });
    assert.equal(withBody.status, 400);
    assert.equal(withBody.json.error, 'invalid_request');

    const load = [];
    for (let i = 0; i < 30; i++) {
      const [id, origin] = SINGLE[i % SINGLE.length];
      load.push(p.ready(origin).then((r) => assert.equal(r.json.bindingId, id)));
      load.push(p.ready('https://multi.example.test').then((r) => assert.equal(r.json.error, 'ambiguous_binding')));
      load.push(p.ready('https://nope.example.test').then((r) => assert.equal(r.json.error, 'host_not_configured')));
    }
    await Promise.all(load);
    assert.deepEqual(delta(before, p.snapshot()), ZERO);
  } finally {
    await p.close();
  }
});

test('ADR-0010 TR-7: a daemon without /__ready maps to daemon_upgrade_required in both profiles', async () => {
  const fx = makeTempFixture(CONFIG, 'sap-v07-old-');
  try {
    for (const hardened of [false, true]) {
      for (const legacy of ['not_found', 'missing_origin']) {
        const server = http.createServer((req, res) => {
          const send = (status, obj, extra = {}) => {
            const body = JSON.stringify(obj);
            res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...extra });
            res.end(body);
          };
          if (req.url === '/__health') {
            return send(200, { ok: true, pid: process.pid, version: SAP_VERSION, protocolVersion: SAP_PROTOCOL_VERSION, hardened, bindings: [] });
          }
          if (legacy === 'not_found') return send(404, { error: 'not_found' });
          return send(400, { error: 'missing_origin', reason: 'Missing required X-SAP-Origin header', status: 400 }, { 'x-skill-proxy-error': '1' });
        });
        const prev = process.umask(0o177);
        await new Promise((resolve) => server.listen(fx.socketPath, resolve));
        process.umask(prev);
        try {
          const r = await runCli(['--socket', fx.socketPath, 'ready', 'https://api.github.com']);
          assert.equal(r.status, 1, r.stderr);
          assert.equal(r.stdout, '');
          const err = JSON.parse(r.stderr);
          assert.equal(err.error, 'daemon_upgrade_required');
          assert.equal(err.remediation, hardened ? 'Run: sudo sap install --hardened' : 'Run: sap restart');
        } finally {
          await new Promise((resolve) => server.close(resolve));
        }
      }
    }
  } finally {
    fx.cleanup();
  }
});
