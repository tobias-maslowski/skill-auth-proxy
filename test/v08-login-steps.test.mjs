import test from 'node:test';
import assert from 'node:assert/strict';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import { createCookieJar } from '../src/proxy/cookies.mjs';
import { forwardUpstream } from '../src/proxy/forward.mjs';
import { createVaultResolver, VaultError } from '../src/proxy/vault.mjs';
import { parseTotpSeed, totpCode } from '../src/proxy/totp.mjs';

const ORIGIN = 'https://wiki.internal.example.com';
// RFC 6238 test seed "12345678901234567890" in base32.
const SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function makeConfig({ then, extraLogin = {} } = {}) {
  return {
    notifications: false,
    providers: { '1password': { account: 'acme.1password.com' } },
    bindings: {
      portal: {
        origin: ORIGIN,
        auth: {
          type: 'cookie',
          login: {
            url: `${ORIGIN}/rest/auth`,
            fields: { username: 'username', password: 'password' },
            requiredCookies: ['SID'],
            then: then ?? [
              { url: `${ORIGIN}/twofactor/pin`, method: 'GET', successStatuses: [200] },
              {
                url: `${ORIGIN}/twofactor/pin`,
                format: 'form',
                extraParams: { atl_token: '$atl_token', twofalogin: 'pinlogin' },
                totp: { '2fpin': 'otp-seed' },
                successStatuses: [302],
              },
            ],
            ...extraLogin,
          },
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/rest/**'] }] },
      },
    },
    secrets: { portal: { ref: { vault: 'Engineering', itemId: 'Portal-2FA' } } },
  };
}

function makeItem({ seed = SEED } = {}) {
  return {
    id: 'uuid-2fa',
    title: 'Portal-2FA',
    fields: [
      { id: 'o', label: 'sap_allowed_origin', value: ORIGIN },
      { id: 'u', label: 'username', value: 'service-user' },
      { id: 'p', label: 'password', type: 'CONCEALED', value: 'SuperSecretPassword!99' },
      { id: 's', label: 'otp-seed', type: 'CONCEALED', value: seed },
    ],
  };
}

const setCookie = (body, status, ...cookies) => {
  const h = new Headers();
  for (const c of cookies) h.append('set-cookie', c);
  return new Response(body, { status, headers: h });
};

test('totp: RFC 6238 SHA-1 vectors and otpauth URI seeds', () => {
  assert.equal(totpCode(SEED, 59_000), '287082');
  assert.equal(totpCode(SEED, 1_111_111_109_000), '081804');
  assert.equal(totpCode(`otpauth://totp/x?secret=${SEED}&issuer=y`, 59_000), '287082');
  assert.equal(totpCode(parseTotpSeed('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq'), 59_000), '287082');
  assert.throws(() => parseTotpSeed('not base32!'), /base32/);
  assert.throws(() => parseTotpSeed('GEZDGNBV'), /80 bits/);
  assert.throws(() => parseTotpSeed(`otpauth://hotp/x?secret=${SEED}`), /type must be totp/);
  assert.throws(() => parseTotpSeed(`otpauth://totp/x?secret=${SEED}&digits=8`), /6-digit/);
  assert.throws(() => parseTotpSeed(`otpauth://totp/x?secret=${SEED}&algorithm=SHA256`), /SHA1/);
  assert.throws(() => parseTotpSeed(`otpauth://totp/x?secret=${SEED}&period=60`), /30s/);
});

test('config: login.then and totp validation', () => {
  const ok = validateHostsConfig(makeConfig()).bindings.portal.auth.login;
  assert.equal(ok.then.length, 2);
  assert.deepEqual(ok.then[1].totp, { '2fpin': 'otp-seed' });
  assert.equal(ok.then[0].method, 'GET');

  const bad = (cfg, re) => assert.throws(() => validateHostsConfig(cfg), re);
  bad(makeConfig({ then: [] }), /1\.\.2 login steps/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a` }, { url: `${ORIGIN}/b` }, { url: `${ORIGIN}/c` }] }), /1\.\.2 login steps/);
  bad(makeConfig({ then: [{ url: 'https://evil.example.com/pin', totp: { pin: 'otp-seed' } }] }), /origin must match/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a`, method: 'GET', totp: { pin: 'otp-seed' } }] }), /must not carry/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a`, method: 'PUT' }] }), /"GET" or "POST"/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a`, fields: { pin: 'x' }, totp: { pin: 'otp-seed' } }] }), /collides/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a`, totp: { pin: 'sap_allowed_origin' } }] }), /valid vault field name/);
  bad(makeConfig({ then: [{ url: `${ORIGIN}/a`, cookie: 'x' }] }), /unknown/i);
});

test('vault: password login then PIN step runs on one session with cookies forwarded and the seed scrubbed', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  const calls = [];
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });
      if (calls.length === 1) return setCookie('{}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
      if (calls.length === 2) return setCookie('<html></html>', 200);
      return setCookie('', 302, 'SID=authedSessionCookie5678; Path=/; Secure; HttpOnly');
    },
  });

  const cred = await vault.resolveCredentials(binding);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].headers.cookie, undefined);
  assert.equal(calls[1].method, 'GET');
  assert.equal(calls[1].body, undefined);
  assert.equal(calls[1].headers.cookie, 'SID=preSessionCookie1234');
  assert.equal(calls[2].method, 'POST');
  assert.equal(calls[2].headers.cookie, 'SID=preSessionCookie1234');
  assert.equal(calls[2].headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(
    new URLSearchParams(calls[2].body).get('2fpin'),
    '287082',
  );
  assert.equal(new URLSearchParams(calls[2].body).get('atl_token'), '$atl_token');

  assert.equal(cred.cookieJar.getCookieHeader('portal', ORIGIN, '/rest/x'), 'SID=authedSessionCookie5678');
  assert.ok(cred.secrets.includes(SEED));
});

test('vault: a rejected PIN step surfaces a scrubbed error and keeps the seed scrubbed', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let n = 0;
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async () => {
      n++;
      if (n === 1) return setCookie('{}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
      if (n === 2) return setCookie('', 200);
      return setCookie('', 401);
    },
  });
  await assert.rejects(
    () => vault.resolveCredentials(binding),
    (err) => err instanceof VaultError && err.code === 'cookie_login_rejected',
  );
  assert.equal(n, 3);
  assert.ok(vault.getAllActiveSecrets().includes(SEED), 'seed stays scrubbed after a failed login');
});

test('vault: an invalid TOTP seed fails before any login request is sent', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let n = 0;
  const vault = createVaultResolver({
    executors: { '1password': async () => structuredClone(makeItem({ seed: 'not a base32 seed!' })) },
    fetchImpl: async () => {
      n++;
      return setCookie('{}', 200);
    },
  });
  await assert.rejects(
    () => vault.resolveCredentials(binding),
    (err) => err instanceof VaultError && err.code === 'totp_seed_invalid',
  );
  assert.equal(n, 0);
});

test('vault: the session is not usable by other callers until the PIN step completes', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let release;
  const gate = new Promise((r) => { release = r; });
  let n = 0;
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem({ seed: `otpauth://totp/x?secret=${SEED.toLowerCase()}` })) },
    fetchImpl: async () => {
      n++;
      if (n === 1) return setCookie('{}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
      if (n === 2) { await gate; return setCookie('', 200); }
      return setCookie('', 302, 'SID=authedSessionCookie5678; Path=/; Secure; HttpOnly');
    },
  });
  const first = vault.resolveCredentials(binding);
  while (n < 2) await new Promise((r) => setImmediate(r));
  const second = vault.resolveCredentials(binding);
  await new Promise((r) => setImmediate(r));
  assert.equal(n, 2, 'a concurrent caller must wait instead of using the half-built session');
  release();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(n, 3, 'only one login runs');
  assert.equal(a.cookieJar.getCookieHeader('portal', ORIGIN, '/rest/x'), 'SID=authedSessionCookie5678');
  assert.ok(b.secrets.includes(SEED), 'bare uppercase seed is scrubbed even when stored as a lowercase otpauth URI');
});

const withLocation = (loc) => makeConfig({
  then: [
    { url: `${ORIGIN}/twofactor/pin`, method: 'GET', successStatuses: [200] },
    {
      url: `${ORIGIN}/twofactor/pin`, format: 'form', totp: { '2fpin': 'otp-seed' },
      successStatuses: [302], successLocation: loc,
    },
  ],
});

test('config: successLocation must be a plain absolute path', () => {
  assert.equal(validateHostsConfig(withLocation('/app/')).bindings.portal.auth.login.then[1].successLocation, '/app/');
  for (const bad of ['app', '//evil.example.com/', '/a?x=1', '/a#f', 'https://x/a', '/a\\b']) {
    assert.throws(() => validateHostsConfig(withLocation(bad)), /successLocation/);
  }
  assert.throws(
    () => validateHostsConfig(makeConfig({ extraLogin: { successLocation: '/app/' } })),
    /unknown/i,
  );
});

test('vault: a PIN step redirected back to the challenge is rejected; the expected target is accepted', async () => {
  const binding = validateHostsConfig(withLocation('/app/')).bindings.portal;
  const run = async (location) => {
    let n = 0;
    const vault = createVaultResolver({
      now: () => 59_000,
      executors: { '1password': async () => structuredClone(makeItem()) },
      fetchImpl: async () => {
        n++;
        if (n === 1) return setCookie('{}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
        if (n === 2) return setCookie('', 200);
        const r = setCookie('', 302, 'SID=authedSessionCookie5678; Path=/; Secure; HttpOnly');
        r.headers.set('location', location);
        return r;
      },
    });
    return vault.resolveCredentials(binding);
  };
  await assert.rejects(
    () => run('/twofactor/pin'),
    (err) => err instanceof VaultError && err.code === 'cookie_login_rejected',
  );
  await assert.rejects(() => run('https://evil.example.com/app/'), (err) => err.code === 'cookie_login_rejected');
  const cred = await run(`${ORIGIN}/app/`);
  assert.equal(cred.cookieJar.getCookieHeader('portal', ORIGIN, '/rest/x'), 'SID=authedSessionCookie5678');
});

test('vault: tokens from an earlier login response stay scrubbed after a later step fails', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let n = 0;
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async () => {
      n++;
      if (n === 1) return setCookie('{"token":"earlyBearerToken-123456"}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
      if (n === 2) return setCookie('', 200);
      return setCookie('', 401);
    },
  });
  await assert.rejects(() => vault.resolveCredentials(binding), (err) => err.code === 'cookie_login_rejected');
  assert.ok(vault.getAllActiveSecrets().includes('earlyBearerToken-123456'));
});

test('vault: callers queued behind a failed login do not resubmit credentials', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let n = 0;
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async () => { n++; return setCookie('', 401); },
  });
  const results = await Promise.allSettled([
    vault.resolveCredentials(binding), vault.resolveCredentials(binding), vault.resolveCredentials(binding),
  ]);
  assert.ok(results.every((r) => r.status === 'rejected'));
  assert.equal(n, 1, 'only one login attempt reaches the upstream');
});

test('cookies: pending 2FA partition is hidden from reads, mutations, and eviction while still scrubbed', () => {
  const jar = createCookieJar();
  jar.initSession('portal', ORIGIN, { pending: true });
  // External callers cannot mutate a pending partition.
  const extIngest = jar.ingestSetCookies('portal', ORIGIN, ['SID=externalMutate1234; Path=/; Secure']);
  assert.equal(extIngest.accepted, 0);
  // Handshake-internal callers with includePending can populate and read it.
  const intIngest = jar.ingestSetCookies('portal', ORIGIN, ['SID=pre2faSession1234; Path=/; Secure'], {
    includePending: true,
  });
  assert.equal(intIngest.accepted, 1);

  assert.equal(jar.hasValidSession('portal', ORIGIN, ['SID']), false);
  assert.equal(jar.getCookieHeader('portal', ORIGIN, '/rest/x'), null);
  assert.equal(jar.getCookieValue('portal', ORIGIN, 'SID', '/rest/x'), null);
  assert.equal(jar.getPartitionMeta('portal', ORIGIN), null);
  assert.equal(jar.evictPartition('portal', ORIGIN), false, 'external eviction must not delete pending partition');
  // Secrets from a pending partition are still scrubbed.
  assert.ok(jar.getAllActiveSecrets().includes('pre2faSession1234'));
  // Internal read still sees the untouched pending cookie.
  assert.equal(jar.getCookieHeader('portal', ORIGIN, '/twofactor/pin', { includePending: true }), 'SID=pre2faSession1234');

  jar.setSessionPending('portal', ORIGIN, false);
  assert.equal(jar.hasValidSession('portal', ORIGIN, ['SID']), true);
  assert.equal(jar.getCookieHeader('portal', ORIGIN, '/rest/x'), 'SID=pre2faSession1234');
});

test('vault: concurrent request holding old cred cannot send, mutate, or evict a pending 2FA re-login', async () => {
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let releaseThen;
  const thenGate = new Promise((r) => { releaseThen = r; });
  let inThen;
  const reachedThen = new Promise((r) => { inThen = r; });
  let loginRound = 0;
  let stepCount = 0;

  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async () => {
      stepCount++;
      if (stepCount === 1) {
        loginRound = 1;
        return setCookie('{}', 200, 'SID=gen1PreCookie1234; Path=/; Secure; HttpOnly');
      }
      if (stepCount === 2) return setCookie('', 200);
      if (stepCount === 3) return setCookie('', 302, 'SID=gen1AuthedCookie1; Path=/; Secure; HttpOnly');
      if (stepCount === 4) {
        loginRound = 2;
        return setCookie('{}', 200, 'SID=gen2Pre2faCookie2; Path=/; Secure; HttpOnly');
      }
      if (stepCount === 5) {
        inThen();
        await thenGate;
        return setCookie('', 200);
      }
      return setCookie('', 302, 'SID=gen2AuthedCookie2; Path=/; Secure; HttpOnly');
    },
  });

  // 1. Complete generation 1 login and hold cred1.
  const cred1 = await vault.resolveCredentials(binding);
  assert.equal(loginRound, 1);
  assert.equal(cred1.generation, 1);

  // 2. Start forced re-login to generation 2; pause mid-2FA (pending = true).
  const reloginPromise = vault.resolveCredentials(binding, { force: true });
  await reachedThen;

  // 3. Concurrent request using cred1 must not send gen2's pre-2FA cookie, must not mutate gen2 via Set-Cookie,
  //    and its 401 eviction must not delete gen2's pending partition.
  let observedCookieHeader = null;
  const res = await forwardUpstream({
    routed: {
      method: 'GET',
      upstreamUrl: `${ORIGIN}/rest/items`,
      pathname: '/rest/items',
      queryKeys: [],
      forwardHeaders: {},
      binding,
    },
    cred: cred1,
    fetchImpl: async (_url, init) => {
      observedCookieHeader = init.headers.cookie ?? null;
      return setCookie('{"err":"unauth"}', 401, 'SID=hijackCookie9999; Path=/; Secure');
    },
  });
  assert.equal(observedCookieHeader, null, 'pre-2FA cookie must never be sent on concurrent request');
  assert.equal(res.cookieGeneration, 1, 'cookieGeneration falls back to cred1 generation, not pending gen2');
  assert.equal(
    vault.evictCookiePartition('portal', ORIGIN, { expectedGeneration: res.cookieGeneration }),
    false,
    'eviction with old generation must not delete pending gen2',
  );

  // 4. Release 2FA handshake; gen2 completes cleanly with its own cookies intact.
  releaseThen();
  const cred2 = await reloginPromise;
  assert.equal(cred2.cookieJar.getCookieHeader('portal', ORIGIN, '/rest/items'), 'SID=gen2AuthedCookie2');
});

test('vault: otpauth URI with lowercase/padded secret scrubs raw URI, raw bare param, and canonical base32', async () => {
  const bareSecret = `${SEED.toLowerCase()}====`;
  const rawUri = `otpauth://totp/x?secret=${bareSecret}&issuer=acme`;
  const binding = validateHostsConfig(makeConfig()).bindings.portal;
  let n = 0;
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem({ seed: rawUri })) },
    fetchImpl: async () => {
      n++;
      if (n === 1) return setCookie('{}', 200, 'SID=preSessionCookie1234; Path=/; Secure; HttpOnly');
      if (n === 2) return setCookie('', 200);
      return setCookie('', 302, 'SID=authedSessionCookie5678; Path=/; Secure; HttpOnly');
    },
  });
  const cred = await vault.resolveCredentials(binding);
  assert.ok(cred.secrets.includes(rawUri), 'full otpauth URI is scrubbed');
  assert.ok(cred.secrets.includes(bareSecret), 'raw lowercase/padded bare secret param is scrubbed');
  assert.ok(cred.secrets.includes(SEED), 'canonical uppercase unpadded base32 is scrubbed');
});

test('vault: login.then with format: "json" sends JSON body with extraParams, fields, and totp', async () => {
  const cfg = makeConfig({
    then: [
      {
        url: `${ORIGIN}/api/2fa/verify`,
        method: 'POST',
        format: 'json',
        extraParams: { remember: true, flow: 'totp' },
        fields: { user: 'username' },
        totp: { code: 'otp-seed' },
        successStatuses: [200],
      },
    ],
  });
  const binding = validateHostsConfig(cfg).bindings.portal;
  const calls = [];
  const vault = createVaultResolver({
    now: () => 59_000,
    executors: { '1password': async () => structuredClone(makeItem()) },
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });
      if (calls.length === 1) return setCookie('{}', 200, 'SID=preJsonSession1234; Path=/; Secure; HttpOnly');
      return setCookie('{"ok":true}', 200, 'SID=authedJsonSession56; Path=/; Secure; HttpOnly');
    },
  });
  const cred = await vault.resolveCredentials(binding);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers['content-type'], 'application/json; charset=utf-8');
  assert.equal(calls[1].headers.cookie, 'SID=preJsonSession1234');
  assert.deepEqual(JSON.parse(calls[1].body), {
    remember: true,
    flow: 'totp',
    user: 'service-user',
    code: '287082',
  });
  assert.equal(cred.cookieJar.getCookieHeader('portal', ORIGIN, '/rest/x'), 'SID=authedJsonSession56');
});
