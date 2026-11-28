import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { routeRequest, validateHostsConfig } from '../src/proxy/router.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { createConfirmationManager } from '../src/proxy/confirm.mjs';
import { createVaultResolver, VaultError } from '../src/proxy/vault.mjs';
import { forwardUpstream } from '../src/proxy/forward.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { formUrlEncodeComponent, udsRequest } from '../src/shared/runtime.mjs';
import { SAP_VERSION } from '../src/shared/version.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAP_BIN = process.env.SAP_BIN ? path.resolve(ROOT, process.env.SAP_BIN) : path.join(ROOT, 'bin/sap');

// Dynamic loader so every test in this suite runs and reports individual TDD Red failures
// before src/proxy/cookies.mjs is created, while still validating exact module exports.
async function loadCookiesModule() {
  return import('../src/proxy/cookies.mjs');
}

function makeTempFixture(configObj) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v05-cookies-'));
  const runDir = path.join(root, 'run');
  const cfgDir = path.join(root, 'cfg');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(cfgDir, 0o700);
  const configPath = path.join(cfgDir, 'hosts.json');
  fs.writeFileSync(configPath, JSON.stringify(configObj, null, 2), { mode: 0o600 });
  fs.chmodSync(configPath, 0o600);
  const socketPath = path.join(runDir, 'proxy.sock');
  const auditLogPath = path.join(runDir, 'audit.jsonl');
  return {
    root,
    runDir,
    cfgDir,
    configPath,
    socketPath,
    auditLogPath,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

function makeCookieConfig(
  loginOverrides = {},
  {
    bindingId = 'internal-portal',
    origin = 'https://portal.internal.example.com',
    secretTtlSeconds = 600,
    allow = [{ methods: ['GET', 'POST'], paths: ['/api/v1/**', '/public/**'] }],
    deny = ['/api/v1/admin/**'],
    extraPolicy = {},
    notifications = false,
    extraBindings = {},
  } = {},
) {
  return {
    notifications,
    providers: { '1password': { account: 'acme.1password.com' } },
    bindings: {
      [bindingId]: {
        origin,
        secret: { vault: 'Engineering', itemId: 'Portal-Service-Account' },
        secretTtlSeconds,
        auth: {
          type: 'cookie',
          login: {
            url: `${origin}/api/v1/session`,
            fields: {
              username: 'username',
              password: 'password',
            },
            ...loginOverrides,
          },
        },
        policy: {
          allow,
          deny,
          ...extraPolicy,
        },
      },
      ...extraBindings,
    },
  };
}

function makeVaultItem({
  id = 'uuid-portal-1',
  title = 'Portal-Service-Account',
  origin = 'https://portal.internal.example.com',
  username = 'tobi',
  password = 'SuperSecretPassword!99',
  extraFields = [],
  urls = undefined,
} = {}) {
  const fields = [];
  if (origin !== null) {
    fields.push({ id: 'origin', label: 'sap_allowed_origin', value: origin });
  }
  if (username !== null) {
    fields.push({ id: 'username', label: 'username', value: username });
  }
  if (password !== null) {
    fields.push({ id: 'password', label: 'password', type: 'CONCEALED', value: password });
  }
  fields.push(...extraFields);
  return {
    id,
    title,
    ...(urls ? { urls } : {}),
    fields,
  };
}

function createMockOpExecutor(itemMap, { delayMs = 0, onCall = null } = {}) {
  const calls = [];
  const executor = async (args, opts = {}) => {
    calls.push({ args: args.slice(), hasSignal: Boolean(opts?.signal) });
    if (onCall) await onCall(args, opts);
    if (delayMs > 0) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, delayMs);
        opts?.signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(new Error('aborted'));
        });
      });
    }
    if (args[0] === 'item' && args[1] === 'get') {
      const key = args[2];
      const item = itemMap[key];
      if (!item) {
        throw new VaultError('op_failed', `Item "${key}" not found`, 502);
      }
      return structuredClone(item);
    }
    throw new Error(`Unexpected op args: ${args.join(' ')}`);
  };
  return { executor, calls };
}

function makeResponseWithSetCookies(body, { status = 200, headers = {}, setCookies = [] } = {}) {
  const h = new Headers(headers);
  for (const sc of setCookies) {
    h.append('set-cookie', sc);
  }
  return new Response(body, { status, headers: h });
}

function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SAP_BIN, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) =>
      resolve({
        status,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      }),
    );
  });
}

function hasJq() {
  return spawnSync('jq', ['--version'], { encoding: 'utf8' }).status === 0;
}

function mockProvidersWithOp(doctorFn = () => ({ binary: '/usr/local/bin/op', version: '2.30.0' })) {
  return Object.assign(Object.create(null), PROVIDERS, {
    '1password': Object.freeze({
      ...PROVIDERS['1password'],
      doctorCheck: doctorFn,
    }),
  });
}

// ============================================================================
// TC-01: Schema validation — valid auth.type="cookie" & policy.redirects
// ============================================================================
test('TC-01 router.mjs: valid auth.type="cookie", policy.redirects, defaults, and v0.1-v0.4 backward compatibility', () => {
  // 1. Minimal cookie auth config & defaults
  const minimal = validateHostsConfig(makeCookieConfig());
  const minBinding = minimal.bindings['internal-portal'];
  assert.deepEqual(minBinding.auth, {
    type: 'cookie',
    login: {
      url: 'https://portal.internal.example.com/api/v1/session',
      method: 'POST',
      format: 'json',
      fields: { username: 'username', password: 'password' },
      extraParams: {},
      headers: {},
      successStatuses: [200, 201, 204, 302, 303],
      requiredCookies: [],
    },
  });
  assert.equal(minBinding.policy.redirects, null);

  // 2. Full cookie auth config with form format, extraParams, custom headers, deduplicated statuses & cookies
  const full = validateHostsConfig(
    makeCookieConfig(
      {
        method: 'POST',
        format: 'form',
        fields: { user: 'username', pass: 'password' },
        extraParams: { remember: false, tenantId: 42, mode: 'compact' },
        headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' },
        successStatuses: [302, 200, 302, 303],
        requiredCookies: ['__Host-sid', 'csrf_tok', '__Host-sid'],
      },
      {
        extraPolicy: {
          redirects: { mode: 'same-origin' },
        },
      },
    ),
  );
  const fullBinding = full.bindings['internal-portal'];
  assert.equal(fullBinding.auth.login.format, 'form');
  assert.deepEqual(fullBinding.auth.login.extraParams, { remember: false, tenantId: 42, mode: 'compact' });
  assert.deepEqual(fullBinding.auth.login.headers, {
    'x-requested-with': 'XMLHttpRequest',
    accept: 'application/json',
  });
  assert.deepEqual(fullBinding.auth.login.successStatuses, [302, 200, 303]);
  assert.deepEqual(fullBinding.auth.login.requiredCookies, ['__Host-sid', 'csrf_tok']);
  assert.deepEqual(fullBinding.policy.redirects, { mode: 'same-origin', maxHops: 3 });

  // 3. policy.redirects variants: off (undefined or 0 maxHops) -> null; same-origin maxHops 1..5
  const offDefault = validateHostsConfig(makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'off' } } }));
  assert.equal(offDefault.bindings['internal-portal'].policy.redirects, null);

  const offZero = validateHostsConfig(makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'off', maxHops: 0 } } }));
  assert.equal(offZero.bindings['internal-portal'].policy.redirects, null);

  for (const maxHops of [1, 2, 3, 4, 5]) {
    const cfg = validateHostsConfig(
      makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'same-origin', maxHops } } }),
    );
    assert.deepEqual(cfg.bindings['internal-portal'].policy.redirects, { mode: 'same-origin', maxHops });
  }

  // 4. Backward compatibility with v0.1-v0.4 auth types (bearer, basic, header, oauth)
  const legacy = validateHostsConfig({
    providers: { '1password': { account: 'acme.1password.com' } },
    bindings: {
      b1: {
        origin: 'https://api.example.com',
        secret: { vault: 'Eng', itemId: 'I1' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/v1/**'] }] },
      },
      b2: {
        origin: 'https://basic.example.com',
        secret: { vault: 'Eng', itemId: 'I2' },
        auth: { type: 'basic', usernameField: 'u', passwordField: 'p' },
        policy: { allow: [{ methods: ['GET'], paths: ['/v1/**'] }], redirects: { mode: 'same-origin', maxHops: 2 } },
      },
    },
  });
  assert.equal(legacy.bindings.b1.policy.redirects, null);
  assert.deepEqual(legacy.bindings.b2.policy.redirects, { mode: 'same-origin', maxHops: 2 });
});

// ============================================================================
// TC-02: Schema validation — adversarial rejections
// ============================================================================
test('TC-02 router.mjs: adversarial schema rejections for auth.type="cookie" and policy.redirects', () => {
  // 1. Unknown keys in auth, auth.login, and policy.redirects
  const badAuthExtra = makeCookieConfig();
  badAuthExtra.bindings['internal-portal'].auth.extraKey = true;
  assert.throws(() => validateHostsConfig(badAuthExtra), /Unknown key/);

  assert.throws(() => validateHostsConfig(makeCookieConfig({ unknownLoginKey: 1 })), /Unknown key/);
  assert.throws(
    () => validateHostsConfig(makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'same-origin', followCrossOrigin: true } } })),
    /Unknown key/,
  );

  // 2. Missing / non-object login
  const noLogin = makeCookieConfig();
  delete noLogin.bindings['internal-portal'].auth.login;
  assert.throws(() => validateHostsConfig(noLogin));

  // 3. Cross-origin, non-https, or non-canonical login.url
  const badUrls = [
    'https://other.internal.example.com/api/v1/session',
    'https://portal.internal.example.com:8443/api/v1/session',
    'http://portal.internal.example.com/api/v1/session',
    'https://PORTAL.internal.example.com/api/v1/session',
    'https://portal.internal.example.com:443/api/v1/session',
    'https://user:pass@portal.internal.example.com/api/v1/session',
    'https://portal.internal.example.com/api/v1/session#frag',
    'https://portal.internal.example.com/api/../session',
    'https://portal.internal.example.com//session',
  ];
  for (const url of badUrls) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ url })), `Expected throw for login.url=${url}`);
  }

  // 4. login.method & login.format constraints
  for (const method of ['GET', 'PUT', 'PATCH', 'DELETE', 'post']) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ method })), `Expected throw for method=${method}`);
  }
  for (const format of ['xml', 'multipart', 'JSON', '']) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ format })), `Expected throw for format=${format}`);
  }

  // 5. login.fields constraints (empty, >8, sap_allowed_origin, prototype keys, control chars, >128 chars)
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: {} })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: null })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { a: '1', b: '2', c: '3', d: '4', e: '5', f: '6', g: '7', h: '8', i: '9' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { origin: 'sap_allowed_origin' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { 'bad\nkey': 'password' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { password: 'bad\x00field' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { ['k'.repeat(129)]: 'password' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ fields: { password: 'v'.repeat(129) } })));
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const raw = JSON.parse(
      JSON.stringify(makeCookieConfig()).replace('"username":"username"', `"${protoKey}":"username"`),
    );
    assert.throws(() => validateHostsConfig(raw), `Expected throw for fields key=${protoKey}`);
  }

  // 6. login.extraParams constraints (collision, non-primitive, >16 keys, >512 chars, control chars, prototype keys)
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { password: 'override' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { nested: { a: 1 } } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { arr: [1] } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { nil: null } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { num: Number.NaN } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { num: Number.POSITIVE_INFINITY } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { str: 'a'.repeat(513) } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: { str: 'bad\r\nval' } })));
  const seventeenParams = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`p${i}`, i]));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ extraParams: seventeenParams })));
  const protoExtra = makeCookieConfig();
  protoExtra.bindings['internal-portal'].auth.login.extraParams = JSON.parse('{"__proto__":"x"}');
  assert.throws(() => validateHostsConfig(protoExtra));

  // 7. login.headers constraints (forbidden headers, content-type, invalid names, control chars, >16, >1024)
  for (const badHdr of ['Content-Type', 'content-type', 'Cookie', 'Authorization', 'Host', 'X-SAP-Origin', 'X-Forwarded-For', 'Proxy-Authorization', 'Bad Header']) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ headers: { [badHdr]: 'val' } })), `Expected throw for header=${badHdr}`);
  }
  assert.throws(() => validateHostsConfig(makeCookieConfig({ headers: { 'X-Custom': 'val\r\ninjected' } })));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ headers: { 'X-Custom': 'x'.repeat(1025) } })));
  const seventeenHeaders = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`X-H-${i}`, 'ok']));
  assert.throws(() => validateHostsConfig(makeCookieConfig({ headers: seventeenHeaders })));

  // 8. login.successStatuses constraints
  for (const badStatuses of [[], [401], [403], [500], [300], [304], [200.5], ['200'], Array.from({ length: 17 }, (_, i) => 200 + i)]) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ successStatuses: badStatuses })), `Expected throw for successStatuses=${JSON.stringify(badStatuses)}`);
  }

  // 9. login.requiredCookies constraints
  for (const badCookies of [[''], ['bad name'], ['a;b'], ['a=b'], ['a\nb'], ['c'.repeat(257)], Array.from({ length: 17 }, (_, i) => `c${i}`)]) {
    assert.throws(() => validateHostsConfig(makeCookieConfig({ requiredCookies: badCookies })), `Expected throw for requiredCookies=${JSON.stringify(badCookies)}`);
  }

  // 10. policy.redirects constraints
  for (const badRedirects of [
    null,
    [],
    {},
    { mode: 'all' },
    { mode: 'cross-origin' },
    { mode: 'off', maxHops: 1 },
    { mode: 'same-origin', maxHops: 0 },
    { mode: 'same-origin', maxHops: 6 },
    { mode: 'same-origin', maxHops: -1 },
    { mode: 'same-origin', maxHops: 1.5 },
    { mode: 'same-origin', maxHops: '3' },
  ]) {
    assert.throws(
      () => validateHostsConfig(makeCookieConfig({}, { extraPolicy: { redirects: badRedirects } })),
      `Expected throw for policy.redirects=${JSON.stringify(badRedirects)}`,
    );
  }
});

// ============================================================================
// TC-03: Cookie Jar — isolation, getSetCookie() date commas, OWS trim, ordering
// ============================================================================
test('TC-03 cookies.mjs: (bindingId, origin) isolation, getSetCookie() date commas, OWS trimming, and longest-path-first ordering', async () => {
  const { createCookieJar } = await loadCookiesModule();
  const retired = [];
  let clock = 100_000;
  const jar = createCookieJar({
    now: () => clock,
    onRetireSecret: (secrets) => retired.push(...secrets),
  });

  const origin = 'https://portal.internal.example.com';

  // 1. Strict (bindingId, origin) isolation across two bindings sharing one origin
  jar.initSession('portal-a', origin, { sessionExpiresAt: clock + 600_000 });
  jar.initSession('portal-b', origin, { sessionExpiresAt: clock + 600_000 });

  const resA = makeResponseWithSetCookies(null, {
    status: 200,
    setCookies: [
      '__Host-sid=  secretSessionValueAAA  ; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2099 07:28:00 GMT',
      'sub=  \tapiSubCookie1234\t ; Path=/api/v1; Secure; Expires=Thu, 22 Oct 2099 07:28:00 GMT',
    ],
  });
  const resB = makeResponseWithSetCookies(null, {
    status: 200,
    setCookies: ['__Host-sid=secretSessionValueBBB; Path=/; Secure; HttpOnly'],
  });

  const ingA = jar.ingestSetCookies('portal-a', origin, resA.headers.getSetCookie(), { reqPathname: '/api/v1/login' });
  const ingB = jar.ingestSetCookies('portal-b', origin, resB.headers.getSetCookie(), { reqPathname: '/api/v1/login' });
  assert.equal(ingA.accepted, 2);
  assert.equal(ingB.accepted, 1);

  // Longest path first (/api/v1 before /), trimmed OWS values, zero cross-binding leakage
  assert.equal(
    jar.getCookieHeader('portal-a', origin, '/api/v1/reports'),
    'sub=apiSubCookie1234; __Host-sid=secretSessionValueAAA',
  );
  assert.equal(jar.getCookieHeader('portal-b', origin, '/api/v1/reports'), '__Host-sid=secretSessionValueBBB');
  assert.equal(jar.getCookieHeader('portal-a', 'https://other.example.com', '/api/v1/reports'), null);

  // 2. Tie-break by oldest createdSeq, and overwrite preserves original createdSeq while retiring outgoing value
  jar.ingestSetCookies(
    'portal-b',
    origin,
    ['second=secondCookieVal99; Path=/; Secure'],
    { reqPathname: '/' },
  );
  assert.equal(
    jar.getCookieHeader('portal-b', origin, '/'),
    '__Host-sid=secretSessionValueBBB; second=secondCookieVal99',
  );
  jar.ingestSetCookies(
    'portal-b',
    origin,
    ['__Host-sid=rotatedSessionVal999; Path=/; Secure'],
    { reqPathname: '/' },
  );
  // __Host-sid keeps its original createdSeq ahead of "second"
  assert.equal(
    jar.getCookieHeader('portal-b', origin, '/'),
    '__Host-sid=rotatedSessionVal999; second=secondCookieVal99',
  );
  assert.ok(retired.includes('secretSessionValueBBB'));
  assert.ok(retired.includes('__Host-sid=secretSessionValueBBB'));
});

// ============================================================================
// TC-04: Cookie Jar — adversarial Set-Cookie rejections & raw secret extraction
// ============================================================================
test('TC-04 cookies.mjs: rejects missing Secure, duplicate attributes, Domain widening, case-insensitive __Host-/__Secure- violations, and control/path injection', async () => {
  const { createCookieJar, extractRawSetCookieSecrets } = await loadCookiesModule();
  const clock = 100_000;
  const jar = createCookieJar({ now: () => clock });
  const origin = 'https://portal.internal.example.com';
  jar.initSession('portal', origin, { sessionExpiresAt: clock + 600_000 });

  const rejectedHeaders = [
    // Missing Secure
    'sid=insecureCookie12345; Path=/; HttpOnly',
    // Duplicate Domain, Path, Max-Age, Expires (parser differential smuggling)
    'sid=dupDomainCookie1234; Path=/; Secure; Domain=evil.com; Domain=portal.internal.example.com',
    'sid=dupDomainSame12345; Path=/; Secure; Domain=portal.internal.example.com; domain=portal.internal.example.com',
    'sid=dupPathCookie123456; Path=/admin; Path=/; Secure',
    'sid=dupMaxAgeCookie1234; Path=/; Secure; Max-Age=60; Max-Age=3600',
    'sid=dupExpiresCookie123; Path=/; Secure; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Expires=Thu, 22 Oct 2099 07:28:00 GMT',
    // Domain widening / leading dot / empty / subdomain
    'sid=dotDomainCookie1234; Path=/; Secure; Domain=.portal.internal.example.com',
    'sid=parentDomain1234567; Path=/; Secure; Domain=internal.example.com',
    'sid=subDomainCookie1234; Path=/; Secure; Domain=sub.portal.internal.example.com',
    'sid=emptyDomainCookie12; Path=/; Secure; Domain=',
    // Case-insensitive __Host- prefix rules (no Domain allowed, Path must be "/")
    '__Host-sid=hostWithDomain12345; Path=/; Secure; Domain=portal.internal.example.com',
    '__hOsT-sid=hostMixedCaseDom123; Path=/; Secure; Domain=portal.internal.example.com',
    '__HOST-sid=hostNoPath123456789; Secure',
    '__hOsT-sid=hostSubPath12345678; Path=/api; Secure',
    '__hOsT-sid=hostNoSecure1234567; Path=/',
    // Case-insensitive __Secure- prefix without Secure
    '__sEcUrE-sid=secureMissingFlag12; Path=/',
    // Malformed syntax / control chars / invalid Path
    'missingEqualsSignOnly; Path=/; Secure',
    'bad name=badNameCookie12345; Path=/; Secure',
    'sid=crlfVal1234\r\nX-Injected: 1; Path=/; Secure',
    'sid=nullByte1234\x00val; Path=/; Secure',
    'sid=badPathDots1234567; Path=/api/../admin; Secure',
    'sid=badPathSlash123456; Path=/api//v1; Secure',
    'sid=badPathBack1234567; Path=/api\\v1; Secure',
    'sid=badPathRel12345678; Path=api/v1; Secure',
  ];

  const res = jar.ingestSetCookies('portal', origin, rejectedHeaders, { reqPathname: '/api/v1/login' });
  assert.equal(res.accepted, 0, `Expected 0 accepted cookies, got ${res.accepted}`);
  assert.equal(res.rejected, rejectedHeaders.length);
  assert.equal(jar.getCookieHeader('portal', origin, '/'), null);

  // Exact Domain=<hostname> (no leading dot) on non-__Host- cookie IS accepted as host-only
  const okExactDomain = jar.ingestSetCookies(
    'portal',
    origin,
    [
      'exact_dom=exactHostCookie1234; Path=/; Secure; Domain=PORTAL.internal.example.com',
      '__hOsT-ok=mixedHostPrefixOk12; Path=/; Secure',
      '__sEcUrE-ok=mixedSecurePrefixOk; Path=/api; Secure',
    ],
    { reqPathname: '/api/v1/login' },
  );
  assert.equal(okExactDomain.accepted, 3);
  assert.equal(
    jar.getCookieHeader('portal', origin, '/api/v1'),
    '__sEcUrE-ok=mixedSecurePrefixOk; exact_dom=exactHostCookie1234; __hOsT-ok=mixedHostPrefixOk12',
  );

  // extractRawSetCookieSecrets extracts >=8B values & name=value even from rejected headers (and skips <8B)
  const rawSecrets = extractRawSetCookieSecrets([
    'sid=insecureCookie12345; Path=/; HttpOnly',
    'short=abc; Path=/; Secure',
    '  tok =  paddedSecretVal99  ; Domain=.evil.com',
  ]);
  assert.ok(rawSecrets.includes('insecureCookie12345'));
  assert.ok(rawSecrets.includes('sid=insecureCookie12345'));
  assert.ok(rawSecrets.includes('paddedSecretVal99'));
  assert.ok(rawSecrets.includes('tok=paddedSecretVal99'));
  assert.equal(rawSecrets.includes('abc'), false);
});

// ============================================================================
// TC-05: Cookie Jar — RFC 6265 Path boundaries, Max-Age/Expires, TTL clamp, & caps
// ============================================================================
test('TC-05 cookies.mjs: RFC 6265 §5.1.4 Path matching, Max-Age/Expires deletion, mid-TTL expiry, TTL clamp, and 4096B/32/8192B caps', async () => {
  const { createCookieJar, pathMatches } = await loadCookiesModule();
  // 1. Slash-boundary Path matching
  assert.equal(pathMatches('/api', '/api'), true);
  assert.equal(pathMatches('/api/v1', '/api'), true);
  assert.equal(pathMatches('/api-admin', '/api'), false);
  assert.equal(pathMatches('/api_v2', '/api'), false);
  assert.equal(pathMatches('/anything', '/'), true);
  assert.equal(pathMatches('/api/v1/x', '/api/v1/'), true);

  let clock = 1_000_000;
  const retired = [];
  const jar = createCookieJar({
    now: () => clock,
    onRetireSecret: (s) => retired.push(...s),
  });
  const origin = 'https://portal.internal.example.com';
  // session TTL = 600s
  jar.initSession('portal', origin, { sessionExpiresAt: clock + 600_000 });

  // 2. Default-path calculation & non-matching subpath returns null
  jar.ingestSetCookies('portal', origin, ['scoped=scopedCookieVal999; Secure'], { reqPathname: '/api/v1/session' });
  assert.equal(jar.getCookieHeader('portal', origin, '/api/v1/reports'), 'scoped=scopedCookieVal999');
  assert.equal(jar.getCookieHeader('portal', origin, '/api/v1-other'), null);
  assert.equal(jar.getCookieHeader('portal', origin, '/public/info'), null);

  // 3. Max-Age precedence over Expires, malformed Max-Age/Expires rejection, and deletion + retirement
  const badExpiry = jar.ingestSetCookies(
    'portal',
    origin,
    [
      'bad1=badMaxAgeVal12345; Path=/; Secure; Max-Age=abc',
      'bad2=badExpiresVal1234; Path=/; Secure; Expires=not-a-valid-date',
    ],
    { reqPathname: '/' },
  );
  assert.equal(badExpiry.accepted, 0);
  assert.equal(badExpiry.rejected, 2);

  // Max-Age=10 overrides past Expires
  jar.ingestSetCookies(
    'portal',
    origin,
    ['short_lived=shortLivedCookie99; Path=/; Secure; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=10'],
    { reqPathname: '/' },
  );
  assert.equal(jar.hasValidSession('portal', origin, ['short_lived']), true);

  // Max-Age=0 deletes scoped cookie immediately and retires its secret
  jar.ingestSetCookies('portal', origin, ['scoped=deleted; Path=/api/v1; Secure; Max-Age=0'], { reqPathname: '/api/v1/logout' });
  assert.equal(jar.getCookieHeader('portal', origin, '/api/v1/reports'), 'short_lived=shortLivedCookie99');
  assert.ok(retired.includes('scopedCookieVal999'));
  assert.ok(retired.includes('scoped=scopedCookieVal999'));

  // Negative Max-Age and past Expires (without Max-Age) also delete existing cookies and retire secrets
  jar.ingestSetCookies(
    'portal',
    origin,
    [
      'neg_del=negDeletedVal9999; Path=/; Secure',
      'exp_del=expDeletedVal9999; Path=/; Secure',
    ],
    { reqPathname: '/' },
  );
  jar.ingestSetCookies(
    'portal',
    origin,
    [
      'neg_del=x; Path=/; Secure; Max-Age=-5',
      'exp_del=x; Path=/; Secure; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    ],
    { reqPathname: '/' },
  );
  const afterDelHdr = jar.getCookieHeader('portal', origin, '/');
  assert.equal(afterDelHdr.includes('neg_del='), false);
  assert.equal(afterDelHdr.includes('exp_del='), false);
  assert.ok(retired.includes('negDeletedVal9999'));
  assert.ok(retired.includes('expDeletedVal9999'));

  // 4. Mid-TTL expiry triggers hasValidSession() === false (even though sessionExpiresAt is 600s away)
  clock += 11_000;
  assert.equal(jar.hasValidSession('portal', origin, ['short_lived']), false);
  assert.equal(jar.hasValidSession('portal', origin, []), false);
  assert.ok(retired.includes('shortLivedCookie99'));

  // 5. Cookie lifetime clamped to sessionExpiresAt (secretTtlSeconds)
  jar.initSession('portal-ttl', origin, { sessionExpiresAt: clock + 60_000 });
  jar.ingestSetCookies(
    'portal-ttl',
    origin,
    ['long_cookie=clampedCookieVal99; Path=/; Secure; Max-Age=999999'],
    { reqPathname: '/' },
  );
  assert.equal(jar.hasValidSession('portal-ttl', origin), true);
  clock += 60_001;
  assert.equal(jar.hasValidSession('portal-ttl', origin), false);
  assert.equal(jar.getCookieHeader('portal-ttl', origin, '/'), null);

  // 6. > 4096B Set-Cookie rejected
  jar.initSession('portal-caps', origin, { sessionExpiresAt: clock + 600_000 });
  const oversized = `big=${'x'.repeat(4097)}; Path=/; Secure`;
  const overRes = jar.ingestSetCookies('portal-caps', origin, [oversized], { reqPathname: '/' });
  assert.equal(overRes.accepted, 0);
  assert.equal(overRes.rejected, 1);

  // 7. 32-cookie cap evicts oldest createdSeq and retires its secret
  for (let i = 0; i < 33; i++) {
    jar.ingestSetCookies(
      'portal-caps',
      origin,
      [`c${i}=cookieVal_${String(i).padStart(4, '0')}; Path=/; Secure`],
      { reqPathname: '/' },
    );
  }
  const hdr32 = jar.getCookieHeader('portal-caps', origin, '/');
  assert.equal(hdr32.includes('c0='), false, 'Oldest cookie c0 should have been evicted at cap 32');
  assert.equal(hdr32.includes('c1='), true);
  assert.equal(hdr32.includes('c32='), true);
  assert.ok(retired.includes('cookieVal_0000'));

  // 8. > 8192B serialized Cookie header throws 502 cookie_header_too_large
  jar.initSession('portal-hdr-cap', origin, { sessionExpiresAt: clock + 600_000 });
  for (let i = 0; i < 5; i++) {
    jar.ingestSetCookies(
      'portal-hdr-cap',
      origin,
      [`big${i}=${'a'.repeat(2000)}; Path=/; Secure`],
      { reqPathname: '/' },
    );
  }
  assert.throws(
    () => jar.getCookieHeader('portal-hdr-cap', origin, '/'),
    (err) => err.status === 502 && err.code === 'cookie_header_too_large',
  );
});

// ============================================================================
// TC-06: Declarative login (JSON & form), vault-origin, short username, soft-fail guards
// ============================================================================
test('TC-06 vault.mjs: declarative cookie login (JSON & form), origin_mismatch, short username floor, & soft-fail guards', async () => {
  const origin = 'https://portal.internal.example.com';

  // 1. Vault-origin mismatch aborts with 403 origin_mismatch and 0 login POSTs
  {
    const cfg = validateHostsConfig(makeCookieConfig());
    const binding = cfg.bindings['internal-portal'];
    const op = createMockOpExecutor({
      'Portal-Service-Account': makeVaultItem({ origin: 'https://wrong.example.com' }),
    });
    let loginCalls = 0;
    const vault = createVaultResolver({
      executors: { '1password': op.executor },
      fetchImpl: async () => {
        loginCalls++;
        return makeResponseWithSetCookies('{}', { status: 200 });
      },
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 403 && err.code === 'origin_mismatch',
    );
    assert.equal(loginCalls, 0);
  }

  // 2. All-short vault fields (< 8B) fail with 502 secret_too_short (0 login POSTs)
  {
    const cfg = validateHostsConfig(makeCookieConfig());
    const binding = cfg.bindings['internal-portal'];
    const op = createMockOpExecutor({
      'Portal-Service-Account': makeVaultItem({ username: 'tobi', password: 'short' }),
    });
    let loginCalls = 0;
    const vault = createVaultResolver({
      executors: { '1password': op.executor },
      fetchImpl: async () => {
        loginCalls++;
        return makeResponseWithSetCookies('{}', { status: 200 });
      },
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'secret_too_short',
    );
    assert.equal(loginCalls, 0);
  }

  // 3. 200 JSON login with short username ("tobi") + >=8B password + extraParams + headers
  {
    const cfg = validateHostsConfig(
      makeCookieConfig({
        format: 'json',
        extraParams: { remember: false },
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
        requiredCookies: ['__Host-sid'],
      }),
    );
    const binding = cfg.bindings['internal-portal'];
    const op = createMockOpExecutor({
      'Portal-Service-Account': makeVaultItem({ username: 'tobi', password: 'Password>=8Bytes!' }),
    });
    const loginReqs = [];
    const auditEvents = [];
    const vault = createVaultResolver({
      executors: { '1password': op.executor },
      audit: (e) => auditEvents.push(e),
      fetchImpl: async (url, init) => {
        loginReqs.push({ url, method: init.method, headers: init.headers, body: init.body, redirect: init.redirect });
        return makeResponseWithSetCookies(
          JSON.stringify({ ok: true, csrfToken: 'csrf_login_tok_987654' }),
          {
            status: 200,
            headers: { 'content-type': 'application/json' },
            setCookies: ['__Host-sid=jsonSessionCookie9999; Path=/; Secure; HttpOnly'],
          },
        );
      },
    });
    const cred = await vault.resolveCredentials(binding);
    assert.equal(cred.type, 'cookie');
    assert.equal(cred.headerName, null);
    assert.equal(cred.headerValue, null);
    assert.equal(cred.originSource, 'sap_allowed_origin');
    assert.equal(loginReqs.length, 1);
    assert.equal(loginReqs[0].url, `${origin}/api/v1/session`);
    assert.equal(loginReqs[0].method, 'POST');
    assert.equal(loginReqs[0].redirect, 'manual');
    assert.equal(loginReqs[0].headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(loginReqs[0].headers['x-requested-with'], 'XMLHttpRequest');
    assert.equal(loginReqs[0].headers.cookie, undefined);
    assert.deepEqual(JSON.parse(loginReqs[0].body), {
      remember: false,
      username: 'tobi',
      password: 'Password>=8Bytes!',
    });
    assert.ok(cred.secrets.includes('jsonSessionCookie9999'));
    assert.ok(cred.secrets.includes('__Host-sid=jsonSessionCookie9999'));
    assert.ok(cred.secrets.includes('csrf_login_tok_987654'));
    assert.ok(cred.secrets.includes('Password>=8Bytes!'));
    const loginAudit = auditEvents.find((e) => e.pathname === '/__cookie/login');
    assert.ok(loginAudit);
    assert.deepEqual(loginAudit.cookie, { event: 'login', status: 200, cookieCount: 1 });
  }

  // 4. 302 form login (redirect: 'manual', harvests Set-Cookie on 302 without following)
  {
    const cfg = validateHostsConfig(
      makeCookieConfig({
        format: 'form',
        extraParams: { remember: false, scope: 1 },
        successStatuses: [302, 303],
      }),
    );
    const binding = cfg.bindings['internal-portal'];
    const op = createMockOpExecutor({
      'Portal-Service-Account': makeVaultItem({ username: 'tobi', password: 'FormPassword!9876' }),
    });
    let captured;
    const vault = createVaultResolver({
      executors: { '1password': op.executor },
      fetchImpl: async (url, init) => {
        captured = { url, headers: init.headers, body: init.body, redirect: init.redirect };
        return makeResponseWithSetCookies(null, {
          status: 302,
          headers: { location: '/dashboard' },
          setCookies: ['sid=formSessionVal_9999; Path=/; Secure; HttpOnly'],
        });
      },
    });
    const cred = await vault.resolveCredentials(binding);
    assert.equal(captured.redirect, 'manual');
    assert.equal(captured.headers['content-type'], 'application/x-www-form-urlencoded');
    const parsedForm = new URLSearchParams(captured.body);
    assert.equal(parsedForm.get('username'), 'tobi');
    assert.equal(parsedForm.get('password'), 'FormPassword!9876');
    assert.equal(parsedForm.get('remember'), 'false');
    assert.equal(parsedForm.get('scope'), '1');
    assert.equal(cred.cookieJar.getCookieHeader(binding.id, origin, '/api/v1/reports'), 'sid=formSessionVal_9999');
  }

  // 5. Soft-fail & failure guards: no cookies, missing/empty required cookie, weak <8B cookie, 401 rejected, 500 failed, >64KiB body, timeout
  const opValid = createMockOpExecutor({ 'Portal-Service-Account': makeVaultItem() });

  // 5a. No Set-Cookie -> 502 cookie_login_no_cookies
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () => new Response('{"ok":true}', { status: 200 }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'cookie_login_no_cookies',
    );
  }

  // 5b. Empty-valued requiredCookie -> 502 cookie_login_missing_cookie
  {
    const binding = validateHostsConfig(makeCookieConfig({ requiredCookies: ['__Host-sid'] })).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () =>
        makeResponseWithSetCookies('{}', {
          status: 200,
          setCookies: [
            '__Host-sid=; Path=/; Secure',
            'other=otherValidCookie123; Path=/; Secure',
          ],
        }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'cookie_login_missing_cookie',
    );
  }

  // 5c. Soft-fail 200 setting only <8B cookie -> 502 cookie_login_weak_cookie
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () =>
        makeResponseWithSetCookies('<html>Invalid password</html>', {
          status: 200,
          setCookies: ['locale=en; Path=/; Secure'],
        }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'cookie_login_weak_cookie',
    );
  }

  // 5d. Unexpected status 401 -> 502 cookie_login_rejected (and raw Set-Cookie on failed login is retired for scrubbing)
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () =>
        makeResponseWithSetCookies('RAW_SENSITIVE_BODY_LEAK', {
          status: 401,
          setCookies: ['err_sid=failedLoginCookie99; Path=/; Secure'],
        }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) =>
        err instanceof VaultError &&
        err.status === 502 &&
        err.code === 'cookie_login_rejected' &&
        !err.message.includes('RAW_SENSITIVE_BODY_LEAK') &&
        !err.message.includes('failedLoginCookie99'),
    );
    assert.ok(vault.getAllActiveSecrets().includes('failedLoginCookie99'));
  }

  // 5e. Unexpected status 500 -> 502 cookie_login_failed
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () => new Response('stack trace', { status: 500 }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'cookie_login_failed',
    );
  }

  // 5f. > 64 KiB login response body -> 502 cookie_login_response_too_large (body cancelled)
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    let cancelled = false;
    let chunks = 0;
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      fetchImpl: async () =>
        new Response(
          new ReadableStream({
            pull(c) {
              if (chunks < 20) {
                chunks++;
                c.enqueue(new Uint8Array(8 * 1024).fill(0x41));
              } else {
                c.close();
              }
            },
            cancel() {
              cancelled = true;
            },
          }),
          {
            status: 200,
            headers: { 'set-cookie': 'sid=bigBodySessionVal99; Path=/; Secure' },
          },
        ),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 502 && err.code === 'cookie_login_response_too_large',
    );
    assert.equal(cancelled, true);
  }

  // 5g. Login timeout -> 504 cookie_login_timeout
  {
    const binding = validateHostsConfig(makeCookieConfig()).bindings['internal-portal'];
    const vault = createVaultResolver({
      executors: { '1password': opValid.executor },
      cookieLoginTimeoutMs: 30,
      fetchImpl: (_url, { signal }) =>
        new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        }),
    });
    await assert.rejects(
      () => vault.resolveCredentials(binding),
      (err) => err instanceof VaultError && err.status === 504 && err.code === 'cookie_login_timeout',
    );
  }
});

// ============================================================================
// TC-07: Singleflight 10-way cold login, zero authLocks deadlock, & mid-TTL re-login
// ============================================================================
test('TC-07 vault.mjs: 10 concurrent cold requests execute 1 op fetch + 1 login POST without holding authLocks, and mid-TTL Max-Age triggers re-login', async () => {
  const cfg = validateHostsConfig(
    makeCookieConfig(
      { requiredCookies: ['__Host-sid'] },
      {
        secretTtlSeconds: 600,
        extraBindings: {
          sibling: {
            origin: 'https://sibling.example.com',
            secret: { vault: 'Engineering', itemId: 'Sibling-Token' },
            auth: { type: 'bearer', field: 'token' },
            policy: { allow: [{ methods: ['GET'], paths: ['/v1/**'] }] },
          },
        },
      },
    ),
  );
  const cookieBinding = cfg.bindings['internal-portal'];
  const siblingBinding = cfg.bindings.sibling;

  let clock = 1_000_000;
  let releaseLogin;
  let loginStarted;
  const loginStartedPromise = new Promise((r) => { loginStarted = r; });
  let loginCalls = 0;

  const op = createMockOpExecutor({
    'Portal-Service-Account': makeVaultItem(),
    'Sibling-Token': {
      id: 'uuid-sib',
      title: 'Sibling-Token',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://sibling.example.com' },
        { label: 'token', value: 'sib_tok_1234567890' },
      ],
    },
  });

  const vault = createVaultResolver({
    executors: { '1password': op.executor },
    now: () => clock,
    fetchImpl: async () => {
      loginCalls++;
      if (loginCalls === 1) {
        loginStarted();
        await new Promise((r) => { releaseLogin = r; });
      }
      return makeResponseWithSetCookies('{}', {
        status: 200,
        setCookies: [`__Host-sid=sessionTokenRound_${loginCalls}; Path=/; Secure; Max-Age=2`],
      });
    },
  });

  // Launch 10 concurrent cold requests for the cookie binding
  const pendingTen = Array.from({ length: 10 }, () => vault.resolveCredentials(cookieBinding));
  await loginStartedPromise;
  assert.ok(vault.getPendingCount() >= 1, 'pendingLocks must be > 0 while login POST is in flight');

  // While cookie login POST is blocked on network I/O, sibling binding on the SAME 1Password account
  // must NOT deadlock on authLocks!
  const sibCred = await vault.resolveCredentials(siblingBinding);
  assert.equal(sibCred.headerValue, 'Bearer sib_tok_1234567890');

  releaseLogin();
  const results = await Promise.all(pendingTen);
  assert.equal(results.length, 10);
  assert.equal(loginCalls, 1, '10 concurrent cold requests must trigger exactly 1 POST login.url');
  const portalOpCalls = op.calls.filter((c) => c.args[2] === 'Portal-Service-Account');
  assert.equal(portalOpCalls.length, 1, '10 concurrent cold requests must trigger exactly 1 op item get');

  // Mid-TTL Max-Age=2 expires inside 600s secretTtlSeconds -> next call triggers re-login automatically
  clock += 3_000;
  const refreshed = await vault.resolveCredentials(cookieBinding);
  assert.equal(loginCalls, 2);
  assert.equal(
    refreshed.cookieJar.getCookieHeader(cookieBinding.id, cookieBinding.origin, '/api/v1/reports'),
    '__Host-sid=sessionTokenRound_2',
  );
});

// ============================================================================
// TC-08: End-to-end cookie proxy, caller Cookie strip, Set-Cookie* strip, multi-encoding scrub, & audit hygiene
// ============================================================================
test('TC-08 daemon.mjs & forward.mjs: cookie attachment/omission, Set-Cookie* strip, multi-encoding scrubbing (active/retired/rejected/JSON tokens), & audit hygiene', async () => {
  const cfg = makeCookieConfig({ requiredCookies: ['sid'] });
  const fx = makeTempFixture(cfg);
  const state = validateHostsConfig(cfg);
  const password = 'VaultPass/Secret&"1<2>';
  const loginCsrf = 'csrf/LoginToken&"999';
  const activeSid = 'sidActive/Val&"12345';
  const rotatedSid = 'sidRotated/Val&"6789';
  const rejectedCookieVal = 'rejectedInsecure/Val&"88';

  const op = createMockOpExecutor({
    'Portal-Service-Account': makeVaultItem({ username: 'tobi', password }),
  });

  const upstreamSeen = [];
  let reportCalls = 0;

  const fetchImpl = async (url, init) => {
    upstreamSeen.push({ url, method: init.method, headers: { ...init.headers } });
    if (url.endsWith('/api/v1/session')) {
      return makeResponseWithSetCookies(
        JSON.stringify({
          ok: true,
          token: 'topLevelLoginTok999',
          meta: { csrfToken: loginCsrf },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
          setCookies: [`sid=${activeSid}; Path=/api/v1; Secure; HttpOnly`],
        },
      );
    }
    if (url.endsWith('/public/ping')) {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    reportCalls++;
    if (reportCalls === 1) {
      // Rotate sid + return a REJECTED non-Secure cookie + Set-Cookie2 + echo secrets in all encodings!
      const composite = `sid=${activeSid}`;
      const secretsToEcho = [password, loginCsrf, activeSid, composite, rotatedSid, rejectedCookieVal, 'topLevelLoginTok999'];
      const lines = [];
      for (const s of secretsToEcho) {
        const b = Buffer.from(s, 'utf8');
        lines.push(`raw=${s}`);
        lines.push(`b64=${b.toString('base64')}`);
        lines.push(`b64url=${b.toString('base64url')}`);
        lines.push(`url=${encodeURIComponent(s)}`);
        lines.push(`form=${formUrlEncodeComponent(s)}`);
        lines.push(`json=${JSON.stringify(s).slice(1, -1)}`);
      }
      return makeResponseWithSetCookies(lines.join('\n'), {
        status: 200,
        headers: {
          'content-type': 'text/plain',
          'x-echo-cookie': activeSid,
          'x-echo-rejected': rejectedCookieVal,
          'set-cookie2': 'legacy=oldCookieVal12345; Version=1',
        },
        setCookies: [
          `sid=${rotatedSid}; Path=/api/v1; Secure; HttpOnly`,
          `bad_insecure=${rejectedCookieVal}; Path=/api/v1`,
        ],
      });
    }
    // 2nd report call returns 302 echoing retired activeSid & rotatedSid in Location
    return makeResponseWithSetCookies(`body=${activeSid}`, {
      status: 302,
      headers: { location: `https://evil.example/cb?old=${encodeURIComponent(activeSid)}&cur=${rotatedSid}` },
    });
  };

  const vault = createVaultResolver({
    executors: { '1password': op.executor },
    fetchImpl,
    state,
  });
  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath: fx.auditLogPath,
    fetchImpl,
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);

  try {
    // 1. Proxied request to /api/v1/reports with hostile caller Cookie header
    const r1 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/api/v1/reports',
      headers: {
        'x-sap-origin': 'https://portal.internal.example.com',
        cookie: 'hostile_caller_cookie=evil1234',
      },
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers['set-cookie'], undefined);
    assert.equal(r1.headers['set-cookie2'], undefined);
    assert.equal(r1.headers['x-echo-cookie'], '[REDACTED]');
    assert.equal(r1.headers['x-echo-rejected'], '[REDACTED]');

    // Verify caller's Cookie was stripped and only jar's Cookie was sent
    const reportReq1 = upstreamSeen.find((r) => r.url.endsWith('/api/v1/reports'));
    assert.equal(reportReq1.headers.cookie, `sid=${activeSid}`);

    // Every echoed encoding line must be redacted
    const bodyText = r1.body.toString('utf8');
    for (const line of bodyText.split('\n')) {
      assert.ok(line.endsWith('=[REDACTED]'), `Secret leaked in response line: ${line}`);
    }

    // 2. Request to /public/ping where Path=/api/v1 cookie does NOT match -> Cookie header omitted cleanly (never undefined)
    const rPub = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/public/ping',
      headers: { 'x-sap-origin': 'https://portal.internal.example.com' },
    });
    assert.equal(rPub.status, 200);
    const pubReq = upstreamSeen.find((r) => r.url.endsWith('/public/ping'));
    assert.equal(Object.hasOwn(pubReq.headers, 'cookie'), false, 'Cookie header must be omitted when no cookies match path');
    assert.equal(Object.hasOwn(pubReq.headers, 'undefined'), false, 'Must never emit "undefined" header key');

    // 3. Second report call receives rotated sid (NOT rejected insecure cookie) and scrubs retired + active secrets in 302 Location
    const r2 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/api/v1/reports',
      headers: { 'x-sap-origin': 'https://portal.internal.example.com' },
    });
    assert.equal(r2.status, 302);
    const reportReqs = upstreamSeen.filter((r) => r.url.endsWith('/api/v1/reports'));
    assert.equal(reportReqs[1].headers.cookie, `sid=${rotatedSid}`);
    assert.equal(r2.headers.location.includes(activeSid), false);
    assert.equal(r2.headers.location.includes(encodeURIComponent(activeSid)), false);
    assert.equal(r2.headers.location.includes(rotatedSid), false);
    assert.equal(r2.headers.location, 'https://evil.example/cb?old=[REDACTED]&cur=[REDACTED]');

    // 4. audit.jsonl hygiene: zero raw passwords, cookies, or login tokens
    const auditRaw = fs.readFileSync(fx.auditLogPath, 'utf8');
    for (const secret of [password, loginCsrf, activeSid, rotatedSid, rejectedCookieVal, 'topLevelLoginTok999']) {
      assert.equal(auditRaw.includes(secret), false, `Secret leaked into audit.jsonl: ${secret}`);
    }
    const auditRecords = auditRaw.trim().split('\n').map((l) => JSON.parse(l));
    const loginAudit = auditRecords.find((r) => r.pathname === '/__cookie/login');
    assert.ok(loginAudit, 'audit.jsonl must record declarative cookie login event');
    assert.deepEqual(loginAudit.cookie, { event: 'login', status: 200, cookieCount: 1 });
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// ============================================================================
// TC-09: Bounded 401 re-auth replay (no confirm re-prompt), POST /__unlock, & POST /__verify (doctor --vault)
// ============================================================================
test('TC-09 daemon.mjs & doctor.mjs: 401 single re-login & POST replay without re-prompting confirm, 60s rate limit, /__unlock, and non-mutating /__verify', async () => {
  const cfg = makeCookieConfig(
    { requiredCookies: ['__Host-sid'] },
    {
      allow: [
        { methods: ['GET'], paths: ['/api/v1/**'] },
        { methods: ['POST'], paths: ['/api/v1/items'], confirm: 'dialog', confirmTtlSeconds: 0 },
      ],
    },
  );
  const fx = makeTempFixture(cfg);
  const state = validateHostsConfig(cfg);
  const op = createMockOpExecutor({ 'Portal-Service-Account': makeVaultItem() });

  let clock = 5_000_000;
  let loginCalls = 0;
  let postAttempts = 0;
  let confirmCalls = 0;
  let forcePost401 = true;
  const seenPostBodies = [];
  const seenPostCookies = [];

  const fetchImpl = async (url, init) => {
    if (url.endsWith('/api/v1/session')) {
      loginCalls++;
      return makeResponseWithSetCookies('{}', {
        status: 200,
        setCookies: [`__Host-sid=cookieGen_${loginCalls}_999999; Path=/; Secure; HttpOnly`],
      });
    }
    if (url.endsWith('/api/v1/items')) {
      postAttempts++;
      seenPostBodies.push(Buffer.from(init.body || []).toString('utf8'));
      seenPostCookies.push(init.headers.cookie);
      if (forcePost401 && postAttempts === 1) {
        return new Response(JSON.stringify({ error: 'session_expired' }), { status: 401 });
      }
      if (forcePost401 && postAttempts >= 3) {
        return new Response(JSON.stringify({ error: 'still_unauthorized' }), { status: 401 });
      }
      return new Response(JSON.stringify({ created: true, attempt: postAttempts }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('{}', { status: 200 });
  };

  const vault = createVaultResolver({
    executors: { '1password': op.executor },
    fetchImpl,
    now: () => clock,
    state,
  });
  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl,
    auditLogPath: fx.auditLogPath,
    confirmImpl: async () => {
      confirmCalls++;
      return { outcome: 'approved' };
    },
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);

  try {
    // 1. POST /__verify (sap doctor --vault) BEFORE any login -> 0 login POSTs sent!
    const docRes = await runDoctorChecks({
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      providers: mockProvidersWithOp(),
      vault: true,
    });
    assert.equal(docRes.ok, true);
    const vaultLint = docRes.checks.find((c) => c.name === 'vault_lint');
    assert.equal(vaultLint.ok, true);
    assert.equal(vaultLint.detail['internal-portal'].ok, true);
    assert.equal(loginCalls, 0, 'sap doctor --vault must execute 0 upstream login POSTs');

    // 2. POST /api/v1/items with confirm: "dialog" -> 1st attempt gets 401 -> evicts, re-logs in once,
    //    replays exact buffered body with fresh cookie, WITHOUT re-prompting confirmation dialog!
    const payload = JSON.stringify({ name: 'widget-1' });
    const rPost = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/api/v1/items',
      headers: {
        'x-sap-origin': 'https://portal.internal.example.com',
        'content-type': 'application/json',
      },
      body: Buffer.from(payload, 'utf8'),
    });
    assert.equal(rPost.status, 200);
    assert.deepEqual(JSON.parse(rPost.body.toString('utf8')), { created: true, attempt: 2 });
    assert.equal(confirmCalls, 1, '401 replay must NOT re-prompt confirm: "dialog"');
    assert.equal(loginCalls, 2);
    assert.deepEqual(seenPostBodies, [payload, payload]);
    assert.equal(seenPostCookies[0], '__Host-sid=cookieGen_1_999999');
    assert.equal(seenPostCookies[1], '__Host-sid=cookieGen_2_999999');

    // 3. Another 401 within 60s window must NOT trigger a second 401 retry loop
    const rPost2 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/api/v1/items',
      headers: {
        'x-sap-origin': 'https://portal.internal.example.com',
        'content-type': 'application/json',
      },
      body: Buffer.from(payload, 'utf8'),
    });
    assert.equal(rPost2.status, 401);
    assert.equal(loginCalls, 2, 'Rate-limited 401 within 60s must not re-login');

    // 3b. After 60s window passes, if replay ALSO returns 401, daemon evicts jar again and returns 401 without looping
    clock += 61_000;
    const rPost3 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/api/v1/items',
      headers: {
        'x-sap-origin': 'https://portal.internal.example.com',
        'content-type': 'application/json',
      },
      body: Buffer.from(payload, 'utf8'),
    });
    assert.equal(rPost3.status, 401);
    // 1 initial login after eviction + 1 single 401 retry login (no infinite loop)
    assert.equal(loginCalls, 4);

    // 4. POST /__unlock forces a fresh declarative login and reports cookieCount
    const unlockRes = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__unlock',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['internal-portal'] }), 'utf8'),
    });
    assert.equal(unlockRes.status, 200);
    const unlockBody = JSON.parse(unlockRes.body.toString('utf8'));
    assert.equal(unlockBody.ok, true);
    assert.equal(unlockBody.results['internal-portal'].ok, true);
    assert.equal(unlockBody.results['internal-portal'].provider, '1password');
    assert.equal(unlockBody.results['internal-portal'].originSource, 'sap_allowed_origin');
    assert.equal(unlockBody.results['internal-portal'].cookieCount, 1);
    assert.equal(loginCalls, 5);
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// ============================================================================
// TC-10: Redirect policy — off/omitted vs same-origin (301/302/303/307/308), :443, #frag, relative, cookies, audit
// ============================================================================
test('TC-10 forward.mjs & daemon.mjs: default/off stops on 3xx; same-origin follows 301/302/303/307/308, :443, #frag, relative paths, per-hop cookies, & audit redirectCount', async () => {
  const origin = 'https://portal.internal.example.com';

  // 1. Default (redirects omitted) & mode: "off" do NOT follow 302
  for (const extraPolicy of [{}, { redirects: { mode: 'off' } }]) {
    const state = validateHostsConfig(makeCookieConfig({}, { extraPolicy }));
    const routed = routeRequest(
      { method: 'GET', url: '/api/v1/start', headers: { 'x-sap-origin': origin } },
      state,
    );
    assert.equal(routed.ok, true);
    let calls = 0;
    const res = await forwardUpstream({
      routed,
      cred: { headerName: 'authorization', headerValue: 'Bearer tok_12345678', secrets: ['tok_12345678'] },
      fetchImpl: async () => {
        calls++;
        return new Response(null, { status: 302, headers: { location: '/api/v1/end' } });
      },
    });
    assert.equal(calls, 1);
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/api/v1/end');
  }

  // 2. Non-redirect 3xx (300, 304, 305) and 302 without Location are returned immediately
  {
    const state = validateHostsConfig(
      makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'same-origin', maxHops: 3 } } }),
    );
    const routed = routeRequest(
      { method: 'GET', url: '/api/v1/start', headers: { 'x-sap-origin': origin } },
      state,
    );
    for (const [status, headers] of [
      [300, { location: '/api/v1/end' }],
      [304, { location: '/api/v1/end' }],
      [305, { location: '/api/v1/end' }],
      [302, {}],
    ]) {
      let calls = 0;
      const res = await forwardUpstream({
        routed,
        cred: { headerName: 'authorization', headerValue: 'Bearer tok_12345678', secrets: ['tok_12345678'] },
        fetchImpl: async () => {
          calls++;
          return new Response(null, { status, headers });
        },
      });
      assert.equal(calls, 1);
      assert.equal(res.status, status);
    }
  }

  // 3. Multi-hop same-origin chain with :443 uppercase, protocol-relative, #frag, relative path & ?query,
  //    per-hop cookie rotation, body cancellation, and audit.jsonl redirectCount
  const cfg = makeCookieConfig(
    { requiredCookies: ['sid'] },
    {
      extraPolicy: {
        allowQueryParams: ['page'],
        redirects: { mode: 'same-origin', maxHops: 5 },
      },
    },
  );
  const fx = makeTempFixture(cfg);
  const state = validateHostsConfig(cfg);
  const op = createMockOpExecutor({ 'Portal-Service-Account': makeVaultItem() });

  const hopUrls = [];
  const hopCookies = [];
  let hop1BodyCancelled = false;

  const fetchImpl = async (url, init) => {
    if (url.endsWith('/api/v1/session')) {
      return makeResponseWithSetCookies('{}', {
        status: 200,
        setCookies: ['sid=hop0SessionCookie99; Path=/; Secure; HttpOnly'],
      });
    }
    hopUrls.push(url);
    hopCookies.push(init.headers.cookie);
    if (url === `${origin}/api/v1/start`) {
      // Hop 1: uppercase host + :443 + #frag + rotated Set-Cookie + stream body that must be cancelled
      return new Response(
        new ReadableStream({
          start(c) {
            c.enqueue(new Uint8Array([1, 2, 3]));
          },
          cancel() {
            hop1BodyCancelled = true;
          },
        }),
        {
          status: 301,
          headers: new Headers([
            ['location', 'https://PORTAL.internal.example.com:443/api/v1/dir/step1#ignored'],
            ['set-cookie', 'sid=hop1RotatedCookie99; Path=/; Secure; HttpOnly'],
          ]),
        },
      );
    }
    if (url === `${origin}/api/v1/dir/step1`) {
      // Hop 2: relative path "step2" -> /api/v1/dir/step2
      return new Response(null, { status: 302, headers: { location: 'step2' } });
    }
    if (url === `${origin}/api/v1/dir/step2`) {
      // Hop 3: relative query "?page=2" -> /api/v1/dir/step2?page=2
      return new Response(null, { status: 307, headers: { location: '?page=2' } });
    }
    if (url === `${origin}/api/v1/dir/step2?page=2`) {
      // Hop 4: protocol-relative same-origin
      return new Response(null, {
        status: 308,
        headers: { location: '//portal.internal.example.com/api/v1/final?page=3' },
      });
    }
    return new Response(JSON.stringify({ ok: true, leaked: 'hop0SessionCookie99' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const vault = createVaultResolver({ executors: { '1password': op.executor }, fetchImpl, state });
  const proxy = createProxyServer({ state, vault, fetchImpl, auditLogPath: fx.auditLogPath, idleTimeoutMs: 0 });
  await proxy.listen(fx.socketPath);

  try {
    const res = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/api/v1/start',
      headers: { 'x-sap-origin': origin },
    });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body.toString('utf8')), { ok: true, leaked: '[REDACTED]' });
    assert.equal(hop1BodyCancelled, true, 'Followed 3xx response body must be cancelled/drained');
    assert.deepEqual(hopUrls, [
      `${origin}/api/v1/start`,
      `${origin}/api/v1/dir/step1`,
      `${origin}/api/v1/dir/step2`,
      `${origin}/api/v1/dir/step2?page=2`,
      `${origin}/api/v1/final?page=3`,
    ]);
    assert.equal(hopCookies[0], 'sid=hop0SessionCookie99');
    assert.equal(hopCookies[1], 'sid=hop1RotatedCookie99');
    assert.equal(hopCookies[4], 'sid=hop1RotatedCookie99');

    const auditLines = fs.readFileSync(fx.auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const finalAudit = auditLines.find((r) => r.pathname === '/api/v1/final');
    assert.ok(finalAudit, 'audit.jsonl must record final settled hop pathname');
    assert.deepEqual(finalAudit.queryKeys, ['page']);
    assert.equal(finalAudit.redirectCount, 4);
    assert.equal(fs.readFileSync(fx.auditLogPath, 'utf8').includes('page=3'), false, 'audit must not log query values');
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// ============================================================================
// TC-11: RFC 9110 §15.4 method/body/header transitions on redirects
// ============================================================================
test('TC-11 forward.mjs: RFC 9110 §15.4 transitions — POST->GET on 301/302/303, preserve on 307/308, no PUT/PATCH/DELETE replay on 301/302', async () => {
  const origin = 'https://portal.internal.example.com';
  const state = validateHostsConfig(
    makeCookieConfig(
      {},
      {
        allow: [{ methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], paths: ['/api/v1/**'] }],
        extraPolicy: { redirects: { mode: 'same-origin', maxHops: 3 } },
      },
    ),
  );
  const cred = { headerName: 'authorization', headerValue: 'Bearer tok_rfc9110_99', secrets: ['tok_rfc9110_99'] };

  // 1. POST -> GET on 301, 302, 303 (body, content-type, if-match stripped; accept preserved)
  for (const status of [301, 302, 303]) {
    const routed = routeRequest(
      {
        method: 'POST',
        url: '/api/v1/submit',
        headers: {
          'x-sap-origin': origin,
          'content-type': 'application/json',
          'if-match': '"etag-1"',
          accept: 'application/json',
        },
        hasBody: true,
      },
      state,
    );
    const seen = [];
    const res = await forwardUpstream({
      routed,
      cred,
      reqBody: Buffer.from('{"a":1}', 'utf8'),
      fetchImpl: async (url, init) => {
        seen.push({ url, method: init.method, headers: { ...init.headers }, body: init.body });
        if (seen.length === 1) return new Response(null, { status, headers: { location: '/api/v1/result' } });
        return new Response('{"done":true}', { status: 200 });
      },
    });
    assert.equal(res.status, 200);
    assert.equal(seen.length, 2);
    assert.equal(seen[1].method, 'GET');
    assert.equal(seen[1].body, undefined);
    assert.equal(seen[1].headers['content-type'], undefined);
    assert.equal(seen[1].headers['if-match'], undefined);
    assert.equal(seen[1].headers.accept, 'application/json');
  }

  // 2. POST + body + content-type preserved on 307 and 308
  for (const status of [307, 308]) {
    const routed = routeRequest(
      {
        method: 'POST',
        url: '/api/v1/submit',
        headers: { 'x-sap-origin': origin, 'content-type': 'application/json' },
        hasBody: true,
      },
      state,
    );
    const seen = [];
    const res = await forwardUpstream({
      routed,
      cred,
      reqBody: Buffer.from('{"keep":true}', 'utf8'),
      fetchImpl: async (url, init) => {
        seen.push({ url, method: init.method, headers: { ...init.headers }, body: init.body });
        if (seen.length === 1) return new Response(null, { status, headers: { location: '/api/v1/submit-v2' } });
        return new Response('{"ok":true}', { status: 200 });
      },
    });
    assert.equal(res.status, 200);
    assert.equal(seen.length, 2);
    assert.equal(seen[1].method, 'POST');
    assert.equal(seen[1].headers['content-type'], 'application/json');
    assert.equal(Buffer.from(seen[1].body).toString('utf8'), '{"keep":true}');
  }

  // 3. PUT, PATCH, DELETE on 301 & 302 must NOT replay or downgrade (returns 3xx immediately)
  for (const method of ['PUT', 'PATCH', 'DELETE']) {
    for (const status of [301, 302]) {
      const routed = routeRequest(
        { method, url: '/api/v1/resource/1', headers: { 'x-sap-origin': origin }, hasBody: method !== 'DELETE' },
        state,
      );
      let calls = 0;
      const res = await forwardUpstream({
        routed,
        cred,
        reqBody: method === 'DELETE' ? Buffer.alloc(0) : Buffer.from('{"x":1}'),
        fetchImpl: async () => {
          calls++;
          return new Response(null, { status, headers: { location: '/api/v1/resource/2' } });
        },
      });
      assert.equal(calls, 1, `${method} on ${status} must not follow redirect`);
      assert.equal(res.status, status);
      assert.equal(res.headers.location, '/api/v1/resource/2');
    }
  }
});

// ============================================================================
// TC-12: Cross-origin & HTTP-downgrade fail-closed (0 credentials/cookies sent)
// ============================================================================
test('TC-12 forward.mjs: cross-origin, protocol-relative external, HTTP downgrade, & port-change stop immediately with scrubbed Location', async () => {
  const origin = 'https://portal.internal.example.com';
  const state = validateHostsConfig(
    makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'same-origin', maxHops: 3 } } }),
  );
  const routed = routeRequest(
    { method: 'GET', url: '/api/v1/start', headers: { 'x-sap-origin': origin } },
    state,
  );
  const secret = 'tok_crossOriginSecret99';
  const cred = { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] };

  const crossOriginLocations = [
    `https://evil.example.org/steal?t=${secret}`,
    `//evil.example.org/steal?t=${secret}`,
    `http://portal.internal.example.com/api/v1/downgrade?t=${secret}`,
    `https://portal.internal.example.com:8443/api/v1/otherport?t=${secret}`,
  ];

  for (const loc of crossOriginLocations) {
    let calls = 0;
    const res = await forwardUpstream({
      routed,
      cred,
      fetchImpl: async () => {
        calls++;
        return makeResponseWithSetCookies(`echo=${secret}`, {
          status: 302,
          headers: { location: loc },
          setCookies: ['leaked=leakedCrossOrigin99; Path=/; Secure'],
        });
      },
    });
    assert.equal(calls, 1, `Cross-origin Location "${loc}" must not be followed`);
    assert.equal(res.status, 302);
    assert.equal(res.headers['set-cookie'], undefined);
    assert.equal(res.headers.location.includes(secret), false);
    assert.ok(res.headers.location.includes('[REDACTED]'));
    assert.equal(res.body.toString('utf8'), 'echo=[REDACTED]');
  }
});

// ============================================================================
// TC-13: Adversarial Location grammar, traversal, duplicate Location, loops, & maxHops
// ============================================================================
test('TC-13 forward.mjs: rejects malformed/traversal/duplicate Location (502 invalid_redirect_location), immediate self-loop (502 redirect_loop_detected), & >maxHops (502 too_many_redirects)', async () => {
  const origin = 'https://portal.internal.example.com';
  const state = validateHostsConfig(
    makeCookieConfig({}, { extraPolicy: { redirects: { mode: 'same-origin', maxHops: 2 } } }),
  );
  const routed = routeRequest(
    { method: 'GET', url: '/api/v1/dir/start', headers: { 'x-sap-origin': origin } },
    state,
  );
  const cred = { headerName: 'authorization', headerValue: 'Bearer tok_grammar_99', secrets: ['tok_grammar_99'] };

  // 1. Invalid / adversarial Location values -> 502 invalid_redirect_location (and response body cancelled)
  const badLocations = [
    'https:foo/bar', // relative-with-scheme without //
    '/api/v1/a, /api/v1/b', // duplicate Location joined by undici with ", "
    '#only-fragment',
    '/api/v1/has space',
    '/api/v1/nonascii-é',
    `/api/v1/${'a'.repeat(8200)}`,
    'https://portal.internal.example.com\\@evil.com/x',
    'https://user:pass@portal.internal.example.com/api/v1/x',
    'https://portal.internal.example.com./api/v1/x',
    '///evil.example/x',
    '/api/v1/../admin',
    '/api/v1/%2e%2e/admin',
    '/api/v1/%2E%2e/admin',
    '/api/v1//admin',
    '/api/v1/a;b',
    '../admin',
    '%2e%2e/admin',
    'a%2fb',
  ];

  for (const loc of badLocations) {
    let cancelled = false;
    await assert.rejects(
      () =>
        forwardUpstream({
          routed,
          cred,
          fetchImpl: async () =>
            new Response(
              new ReadableStream({
                start(c) { c.enqueue(new Uint8Array([1])); },
                cancel() { cancelled = true; },
              }),
              { status: 302, headers: { location: loc } },
            ),
        }),
      (err) => err.status === 502 && err.code === 'invalid_redirect_location',
      `Expected 502 invalid_redirect_location for Location=${loc}`,
    );
    assert.equal(cancelled, true, `Response body should be cancelled for bad Location=${loc}`);
  }

  // 2. Immediate hop-1 self-loop via pre-seeded visitedSet (GET /a -> 302 /a fails on hop 1 after 1 upstream call)
  {
    let calls = 0;
    await assert.rejects(
      () =>
        forwardUpstream({
          routed,
          cred,
          fetchImpl: async () => {
            calls++;
            return new Response(null, { status: 302, headers: { location: '/api/v1/dir/start' } });
          },
        }),
      (err) => err.status === 502 && err.code === 'redirect_loop_detected',
    );
    assert.equal(calls, 1, 'Pre-seeded visitedSet must catch self-loop after 1 upstream call');
  }

  // 3. Multi-hop cycle (start -> b -> start) -> 502 redirect_loop_detected
  {
    let calls = 0;
    await assert.rejects(
      () =>
        forwardUpstream({
          routed,
          cred,
          fetchImpl: async (url) => {
            calls++;
            if (url.endsWith('/start')) return new Response(null, { status: 302, headers: { location: '/api/v1/dir/b' } });
            return new Response(null, { status: 302, headers: { location: '/api/v1/dir/start' } });
          },
        }),
      (err) => err.status === 502 && err.code === 'redirect_loop_detected',
    );
    assert.equal(calls, 2);
  }

  // 4. > maxHops (maxHops = 2 -> hop 0 -> hop 1 -> hop 2 still 302 -> 502 too_many_redirects)
  {
    let calls = 0;
    await assert.rejects(
      () =>
        forwardUpstream({
          routed,
          cred,
          fetchImpl: async () => {
            calls++;
            return new Response(null, { status: 302, headers: { location: `/api/v1/dir/hop-${calls}` } });
          },
        }),
      (err) => err.status === 502 && err.code === 'too_many_redirects',
    );
    assert.equal(calls, 3, 'maxHops=2 executes initial request + 2 hops before failing on 3rd redirect');
  }
});

// ============================================================================
// TC-14: Per-hop policy, query param, GraphQL, & confirm: "dialog" (isCacheApproved) guards
// ============================================================================
test('TC-14 forward.mjs & confirm.mjs: per-hop policy deny, query guards, GraphQL block, and confirm: "dialog" escalation guard', async () => {
  const origin = 'https://portal.internal.example.com';
  const state = validateHostsConfig(
    makeCookieConfig(
      {},
      {
        allow: [
          { methods: ['GET'], paths: ['/api/v1/reports/**'] },
          { methods: ['POST'], paths: ['/api/v1/submit', '/graphql'] },
          { methods: ['POST'], paths: ['/api/v1/confirm-write'], confirm: 'dialog', confirmTtlSeconds: 120 },
          { methods: ['GET'], paths: ['/api/v1/notify-read'], confirm: 'notify' },
        ],
        deny: ['/api/v1/reports/secret/**'],
        extraPolicy: {
          allowQueryParams: ['page'],
          graphql: { paths: ['/graphql'], allowOperations: ['query'] },
          redirects: { mode: 'same-origin', maxHops: 3 },
        },
      },
    ),
  );
  const cred = { headerName: 'authorization', headerValue: 'Bearer tok_policy_999', secrets: ['tok_policy_999'] };

  // 1. Redirect into policy.deny or unlisted path -> 403 redirect_policy_denied
  const routedGet = routeRequest(
    { method: 'GET', url: '/api/v1/reports/1', headers: { 'x-sap-origin': origin } },
    state,
  );
  for (const deniedLoc of ['/api/v1/reports/secret/keys', '/api/v1/other', '/api/v1/submit']) {
    await assert.rejects(
      () =>
        forwardUpstream({
          routed: routedGet,
          cred,
          fetchImpl: async () => new Response(null, { status: 302, headers: { location: deniedLoc } }),
        }),
      (err) => err.status === 403 && err.code === 'redirect_policy_denied',
      `Expected 403 redirect_policy_denied for ${deniedLoc}`,
    );
  }

  // 2. Redirect adding blocked query key (?access_token=x) -> 400; disallowed query key (?evil=1) -> 403 redirect_query_param_denied
  await assert.rejects(
    () =>
      forwardUpstream({
        routed: routedGet,
        cred,
        fetchImpl: async () => new Response(null, { status: 302, headers: { location: '/api/v1/reports/2?access_token=abc' } }),
      }),
    (err) => err.status === 400 && err.code === 'forbidden_query_param',
  );
  await assert.rejects(
    () =>
      forwardUpstream({
        routed: routedGet,
        cred,
        fetchImpl: async () => new Response(null, { status: 302, headers: { location: '/api/v1/reports/2?evil=1' } }),
      }),
    (err) => err.status === 403 && err.code === 'redirect_query_param_denied',
  );

  // 3a. Redirect originating on GraphQL endpoint (routed.isGraphql === true) is NEVER followed
  const routedGql = routeRequest(
    {
      method: 'POST',
      url: '/graphql',
      headers: { 'x-sap-origin': origin, 'content-type': 'application/json' },
      hasBody: true,
    },
    state,
  );
  assert.equal(routedGql.ok, true);
  assert.equal(routedGql.isGraphql, true);
  let gqlCalls = 0;
  const gqlRedir = await forwardUpstream({
    routed: routedGql,
    cred,
    reqBody: Buffer.from('{"query":"{ viewer { id } }"}'),
    fetchImpl: async () => {
      gqlCalls++;
      return new Response(null, { status: 307, headers: { location: '/api/v1/submit' } });
    },
  });
  assert.equal(gqlCalls, 1);
  assert.equal(gqlRedir.status, 307);

  // 3b. Non-GraphQL redirect landing ONTO policy.graphql.paths -> 403 redirect_graphql_forbidden
  const routedPost = routeRequest(
    {
      method: 'POST',
      url: '/api/v1/submit',
      headers: { 'x-sap-origin': origin, 'content-type': 'application/json' },
      hasBody: true,
    },
    state,
  );
  await assert.rejects(
    () =>
      forwardUpstream({
        routed: routedPost,
        cred,
        reqBody: Buffer.from('{}'),
        fetchImpl: async () => new Response(null, { status: 307, headers: { location: '/graphql' } }),
      }),
    (err) => err.status === 403 && err.code === 'redirect_graphql_forbidden',
  );

  // 4. Confirmation escalation guard via exported mgr.isCacheApproved()
  let dialogPrompts = 0;
  const notifications = [];
  const mgr = createConfirmationManager({
    confirmImpl: async () => {
      dialogPrompts++;
      return { outcome: 'approved_cached' };
    },
    notifyImpl: async (n) => {
      notifications.push(n);
      return { ok: true };
    },
  });
  assert.equal(typeof mgr.isCacheApproved, 'function', 'createConfirmationManager() must export isCacheApproved()');

  // 4a. Unapproved confirm: "dialog" target on redirect -> 403 redirect_confirmation_required (0 dialog prompts!)
  await assert.rejects(
    () =>
      forwardUpstream({
        routed: routedPost,
        cred,
        reqBody: Buffer.from('{}'),
        confirmationManager: mgr,
        fetchImpl: async () => new Response(null, { status: 307, headers: { location: '/api/v1/confirm-write' } }),
      }),
    (err) => err.status === 403 && err.code === 'redirect_confirmation_required',
  );
  assert.equal(dialogPrompts, 0, 'Redirect must fail closed rather than prompting interactively mid-redirect');

  // 4b. Pre-approved TTL-cached target allows redirect to proceed
  const targetRouted = routeRequest(
    {
      method: 'POST',
      url: '/api/v1/confirm-write',
      headers: { 'x-sap-origin': origin, 'content-type': 'application/json' },
      hasBody: true,
    },
    state,
  );
  const confRes = await mgr.confirmRequest({
    bindingId: 'internal-portal',
    origin,
    method: 'POST',
    pathname: '/api/v1/confirm-write',
    queryKeys: [],
    bodyBytes: 2,
    contentType: 'application/json',
    confirm: targetRouted.confirm,
  });
  assert.equal(confRes.ok, true);
  assert.equal(mgr.isCacheApproved('internal-portal', 'POST', targetRouted.confirm.matchedPatterns), true);

  let writeCalls = 0;
  const okCachedRedir = await forwardUpstream({
    routed: routedPost,
    cred,
    reqBody: Buffer.from('{"ok":1}'),
    confirmationManager: mgr,
    fetchImpl: async () => {
      writeCalls++;
      if (writeCalls === 1) return new Response(null, { status: 307, headers: { location: '/api/v1/confirm-write' } });
      return new Response('{"written":true}', { status: 200 });
    },
  });
  assert.equal(okCachedRedir.status, 200);
  assert.equal(writeCalls, 2);

  // 4c. confirm: "notify" target dispatches best-effort notification and succeeds
  let notifyHopCalls = 0;
  const okNotifyRedir = await forwardUpstream({
    routed: routedGet,
    cred,
    confirmationManager: mgr,
    fetchImpl: async () => {
      notifyHopCalls++;
      if (notifyHopCalls === 1) return new Response(null, { status: 302, headers: { location: '/api/v1/notify-read' } });
      return new Response('{"notified":true}', { status: 200 });
    },
  });
  assert.equal(okNotifyRedir.status, 200);
  assert.equal(notifications.length, 1);
});

// ============================================================================
// TC-15: SAP_BIN E2E (bin/sap & dist/sap.mjs) + | jq -e zero-stdout contract
// ============================================================================
test('TC-15 SAP_BIN E2E: cookie login + same-origin redirect, cross-origin 3xx exit 3, 502 loop/maxHops exit 1, sap unlock, & | jq -e exit 4 contract', async () => {
  const origin = 'https://portal.internal.example.com';
  const cfg = makeCookieConfig(
    { requiredCookies: ['__Host-sid'] },
    {
      extraPolicy: { redirects: { mode: 'same-origin', maxHops: 2 } },
      extraBindings: {
        'no-redir': {
          origin: 'https://noredir.internal.example.com',
          secret: { vault: 'Engineering', itemId: 'Portal-Service-Account' },
          auth: { type: 'bearer', field: 'password' },
          policy: { allow: [{ methods: ['GET'], paths: ['/v1/**'] }] },
        },
      },
    },
  );
  const fx = makeTempFixture(cfg);
  const state = validateHostsConfig(cfg);
  const op = createMockOpExecutor({
    'Portal-Service-Account': makeVaultItem({
      origin: 'https://portal.internal.example.com, https://noredir.internal.example.com',
      password: 'E2eSecretPassword!99',
    }),
  });

  const fetchImpl = async (url) => {
    if (url.endsWith('/api/v1/session')) {
      return makeResponseWithSetCookies('{}', {
        status: 200,
        setCookies: ['__Host-sid=e2eSessionCookie_999; Path=/; Secure; HttpOnly'],
      });
    }
    if (url.endsWith('/api/v1/ok-chain')) {
      return makeResponseWithSetCookies(null, {
        status: 302,
        headers: { location: '/api/v1/ok-final' },
        setCookies: ['__Host-sid=e2eRotatedCookie_999; Path=/; Secure; HttpOnly'],
      });
    }
    if (url.endsWith('/api/v1/ok-final')) {
      return new Response(JSON.stringify({ ok: true, secretEcho: 'e2eRotatedCookie_999' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.endsWith('/api/v1/cross-origin')) {
      return new Response(null, {
        status: 302,
        headers: { location: 'https://evil.example/cb?c=e2eRotatedCookie_999' },
      });
    }
    if (url.endsWith('/api/v1/self-loop')) {
      return new Response(null, { status: 302, headers: { location: '/api/v1/self-loop' } });
    }
    if (url.includes('/api/v1/hop-')) {
      const n = Number(url.split('/api/v1/hop-')[1]);
      return new Response(null, { status: 302, headers: { location: `/api/v1/hop-${n + 1}` } });
    }
    if (url === 'https://noredir.internal.example.com/v1/go') {
      return new Response(null, { status: 302, headers: { location: '/v1/dest' } });
    }
    return new Response('{}', { status: 200 });
  };

  const vault = createVaultResolver({ executors: { '1password': op.executor }, fetchImpl, state });
  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl,
    auditLogPath: fx.auditLogPath,
    version: SAP_VERSION,
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);

  try {
    // 1. Successful cookie login + same-origin redirect -> exit 0, valid scrubbed JSON on stdout
    const okRes = await runCli(['--socket', fx.socketPath, 'get', `${origin}/api/v1/ok-chain`]);
    assert.equal(okRes.status, 0, `stderr: ${okRes.stderr}`);
    assert.equal(okRes.stderr, '');
    assert.deepEqual(JSON.parse(okRes.stdout), { ok: true, secretEcho: '[REDACTED]' });

    // 2. Cross-origin redirect -> exit 3, 0 stdout bytes, scrubbed upstream_redirect JSON on stderr
    const crossRes = await runCli(['--socket', fx.socketPath, 'get', `${origin}/api/v1/cross-origin`]);
    assert.equal(crossRes.status, 3);
    assert.equal(crossRes.stdout, '');
    const crossErr = JSON.parse(crossRes.stderr);
    assert.equal(crossErr.error, 'upstream_redirect');
    assert.equal(crossErr.status, 302);
    assert.equal(crossErr.location, 'https://evil.example/cb?c=[REDACTED]');

    // 3. Immediate self-loop -> exit 1, 0 stdout bytes, redirect_loop_detected JSON on stderr
    const loopRes = await runCli(['--socket', fx.socketPath, 'get', `${origin}/api/v1/self-loop`]);
    assert.equal(loopRes.status, 1);
    assert.equal(loopRes.stdout, '');
    assert.equal(JSON.parse(loopRes.stderr).error, 'redirect_loop_detected');

    // 4. Exceeding maxHops -> exit 1, 0 stdout bytes, too_many_redirects JSON on stderr
    const maxRes = await runCli(['--socket', fx.socketPath, 'get', `${origin}/api/v1/hop-0`]);
    assert.equal(maxRes.status, 1);
    assert.equal(maxRes.stdout, '');
    assert.equal(JSON.parse(maxRes.stderr).error, 'too_many_redirects');

    // 5. Default (redirects omitted) same-origin 302 -> NOT followed, exit 3, 0 stdout bytes
    const noRedirRes = await runCli(['--socket', fx.socketPath, 'get', 'https://noredir.internal.example.com/v1/go']);
    assert.equal(noRedirRes.status, 3);
    assert.equal(noRedirRes.stdout, '');
    assert.equal(JSON.parse(noRedirRes.stderr).error, 'upstream_redirect');

    // 6. sap unlock against cookie binding -> exit 0, JSON with cookieCount
    const unlockRes = await runCli(['--socket', fx.socketPath, 'unlock', 'internal-portal']);
    assert.equal(unlockRes.status, 0, `stderr: ${unlockRes.stderr}`);
    const unlockJson = JSON.parse(unlockRes.stdout);
    assert.equal(unlockJson.ok, true);
    assert.equal(unlockJson.results['internal-portal'].cookieCount, 1);

    // 7. Pipe | jq -e contract (if jq is installed)
    if (hasJq()) {
      const jqOk = spawnSync('jq', ['-e', '.ok == true'], { input: okRes.stdout, encoding: 'utf8' });
      assert.equal(jqOk.status, 0);
      const jqCross = spawnSync('jq', ['-e', '.ok == true'], { input: crossRes.stdout, encoding: 'utf8' });
      assert.equal(jqCross.status, 4, '0 stdout bytes on 3xx must cause jq -e to exit 4');
      const jqLoop = spawnSync('jq', ['-e', '.ok == true'], { input: loopRes.stdout, encoding: 'utf8' });
      assert.equal(jqLoop.status, 4, '0 stdout bytes on 502 must cause jq -e to exit 4');
    }
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});
