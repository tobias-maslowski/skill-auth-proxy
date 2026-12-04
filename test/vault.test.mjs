import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import {
  createVaultResolver,
  verifyVaultItemOrigin,
} from '../src/proxy/vault.mjs';
import {
  defaultOpExecutor,
  normalizeOpItem,
  onePasswordProvider,
} from '../src/proxy/providers/1password.mjs';

const baseBinding = {
  id: 'gh',
  origin: 'https://api.github.com',
  secret: {
    provider: '1password',
    account: 'my.1password.com',
    vault: 'Private',
    itemId: 'GitHub-PAT',
  },
  secretTtlSeconds: 600,
  auth: { type: 'bearer', field: 'token' },
};

test('sap_allowed_origin fails closed when present and empty, missing .value, null, or malformed (no fallback to urls[])', () => {
  const emptyFieldItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: '   ' }],
    urls: [{ href: 'https://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(emptyFieldItem, 'https://api.github.com').ok, false);

  const missingValFieldItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin' }],
    urls: [{ href: 'https://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(missingValFieldItem, 'https://api.github.com').ok, false);

  const nullValFieldItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: null }],
    urls: [{ href: 'https://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(nullValFieldItem, 'https://api.github.com').ok, false);

  const malformedFieldItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com, http://insecure.example.com' }],
    urls: [{ href: 'https://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(malformedFieldItem, 'https://api.github.com').ok, false);

  const schemelessItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: 'api.github.com' }],
    urls: [{ href: 'https://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(schemelessItem, 'https://api.github.com').ok, false);

  const validMultiItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: 'https://uploads.github.com, https://api.github.com' }],
    urls: [{ href: 'https://github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(validMultiItem, 'https://api.github.com').ok, true);
});

test('falls back to urls[].href only when sap_allowed_origin is absent, requires https:, and rejects userinfo', () => {
  const httpsUrlItem = normalizeOpItem({
    fields: [],
    urls: [{ href: 'https://api.github.com/login' }],
  });
  assert.equal(verifyVaultItemOrigin(httpsUrlItem, 'https://api.github.com').ok, true);

  const httpUrlItem = normalizeOpItem({
    fields: [],
    urls: [{ href: 'http://api.github.com' }],
  });
  assert.equal(verifyVaultItemOrigin(httpUrlItem, 'https://api.github.com').ok, false);

  for (const href of [
    'https://user:pass@api.github.com/login',
    'https://user@api.github.com/login',
    'https://:pass@api.github.com/login',
  ]) {
    const userinfoUrlItem = normalizeOpItem({ fields: [], urls: [{ href }] });
    assert.equal(verifyVaultItemOrigin(userinfoUrlItem, 'https://api.github.com').ok, false, `Expected reject for ${href}`);
  }
});

test('rejects concealed, short (< 8 byte), or duplicate/ambiguous credential fields', async () => {
  const vaultConcealed = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.github.com' },
          { label: 'token', value: '[concealed]' },
        ],
      }),
    },
  });
  await assert.rejects(() => vaultConcealed.resolveCredentials(baseBinding), { code: 'secret_missing' });

  const vaultShort = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.github.com' },
          { label: 'token', value: '1234567' },
        ],
      }),
    },
  });
  await assert.rejects(() => vaultShort.resolveCredentials(baseBinding), { code: 'secret_too_short' });

  const vaultDup = createVaultResolver({
    executors: {
      '1password': async () => ({
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.github.com' },
          { label: 'token', value: 'ghp_firstSecret123456' },
          { label: 'token', value: 'ghp_secondSecret12345' },
        ],
      }),
    },
  });
  await assert.rejects(() => vaultDup.resolveCredentials(baseBinding), { code: 'ambiguous_field' });
});

test('singleflight deduplicates concurrent fetches, enforces 30s negative backoff, and caps 401 eviction', async () => {
  let clock = 1_000_000;
  let calls = 0;

  const vault = createVaultResolver({
    now: () => clock,
    executors: {
      '1password': async (args) => {
        calls++;
        assert.ok(args.includes('--reveal'));
        await new Promise((r) => setTimeout(r, 20));
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://api.github.com' },
            { label: 'token', value: 'ghp_supersecret123456' },
          ],
        };
      },
    },
  });

  const [c1, c2, c3] = await Promise.all([
    vault.resolveCredentials(baseBinding),
    vault.resolveCredentials(baseBinding),
    vault.resolveCredentials(baseBinding),
  ]);
  assert.equal(calls, 1);
  assert.equal(c1.headerValue, 'Bearer ghp_supersecret123456');
  assert.deepEqual(c1, c2);
  assert.deepEqual(c2, c3);

  // At-most-once 401 eviction per 60s window
  assert.equal(vault.evictOn401('gh'), true);
  assert.equal(vault.evictOn401('gh'), false);

  await vault.resolveCredentials(baseBinding);
  assert.equal(calls, 2);

  clock += 61_000;
  assert.equal(vault.evictOn401('gh'), true);

  // Negative cache backoff (30s)
  let failCalls = 0;
  const failingVault = createVaultResolver({
    now: () => clock,
    executors: {
      '1password': async () => {
        failCalls++;
        return { fields: [{ label: 'sap_allowed_origin', value: '' }] };
      },
    },
  });
  await assert.rejects(() => failingVault.resolveCredentials(baseBinding), { code: 'origin_mismatch' });
  await assert.rejects(() => failingVault.resolveCredentials(baseBinding), { code: 'origin_mismatch' });
  assert.equal(failCalls, 1);

  clock += 31_000;
  await assert.rejects(() => failingVault.resolveCredentials(baseBinding), { code: 'origin_mismatch' });
  assert.equal(failCalls, 2);
});

test('duplicate sap_allowed_origin fields or origin with path fail closed', () => {
  const dupItem = normalizeOpItem({
    fields: [
      { label: 'sap_allowed_origin', value: 'https://api.github.com' },
      { label: 'sap_allowed_origin', value: 'https://evil.example.com' },
    ],
  });
  assert.equal(verifyVaultItemOrigin(dupItem, 'https://api.github.com').ok, false);

  const pathItem = normalizeOpItem({
    fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com/v1' }],
  });
  assert.equal(verifyVaultItemOrigin(pathItem, 'https://api.github.com').ok, false);
});

test('concurrent shared-item bindings run provider once but independently verify each binding origin', async () => {
  let opCalls = 0;
  const vault = createVaultResolver({
    executors: {
      '1password': async () => {
        opCalls++;
        await new Promise((r) => setTimeout(r, 25));
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://api.github.com' },
            { label: 'token', value: 'ghp_sharedSecretToken123' },
          ],
        };
      },
    },
  });

  const goodBinding = { ...baseBinding, id: 'gh-good', origin: 'https://api.github.com' };
  const badBinding = { ...baseBinding, id: 'gh-evil', origin: 'https://evil.github.com' };

  const [rGood, rBad] = await Promise.allSettled([
    vault.resolveCredentials(goodBinding),
    vault.resolveCredentials(badBinding),
  ]);
  assert.equal(opCalls, 1, 'Raw provider fetch should be singleflight-deduplicated');
  assert.equal(rGood.status, 'fulfilled');
  assert.equal(rBad.status, 'rejected');
  assert.equal(rBad.reason.code, 'origin_mismatch');
});

test('force: true bypasses negativeCache so sap unlock retries immediately', async () => {
  let attempt = 0;
  const vault = createVaultResolver({
    executors: {
      '1password': async () => {
        attempt++;
        if (attempt === 1) throw new Error('1Password locked');
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://api.github.com' },
            { label: 'token', value: 'ghp_unlockedToken123456' },
          ],
        };
      },
    },
  });

  await assert.rejects(() => vault.resolveCredentials(baseBinding));
  await assert.rejects(() => vault.resolveCredentials(baseBinding));
  assert.equal(attempt, 1);

  const cred = await vault.resolveCredentials(baseBinding, { force: true });
  assert.equal(attempt, 2);
  assert.equal(cred.headerValue, 'Bearer ghp_unlockedToken123456');
});

test('cross-provider lock isolation, centralized timeout unwinding, and strictRoot forwarding', async () => {
  let callsA = 0;
  let callsB = 0;
  let seenStrictRoot = null;

  const makeMockProvider = (id, onCall) =>
    Object.freeze({
      id,
      mayPromptUser: false,
      getLockKeys: () => ({ authKey: 'shared-acct', itemKey: 'shared-item' }),
      fetchItem: async (_secretCfg, { strictRoot }) => {
        seenStrictRoot = strictRoot;
        onCall();
        await new Promise((r) => setTimeout(r, 20));
        return {
          explicitOriginValues: ['https://api.example.com'],
          fallbackUrls: [],
          fields: [{ label: 'token', value: `tok_${id}_secret_123456` }],
        };
      },
    });

  const providers = Object.assign(Object.create(null), {
    provA: makeMockProvider('provA', () => { callsA++; }),
    provB: makeMockProvider('provB', () => { callsB++; }),
  });

  const vault = createVaultResolver({ providers, strictRoot: true });
  const [resA, resB] = await Promise.all([
    vault.resolveCredentials({
      id: 'b-a',
      origin: 'https://api.example.com',
      secret: { provider: 'provA' },
      secretTtlSeconds: 600,
      auth: { type: 'bearer', field: 'token' },
    }),
    vault.resolveCredentials({
      id: 'b-b',
      origin: 'https://api.example.com',
      secret: { provider: 'provB' },
      secretTtlSeconds: 600,
      auth: { type: 'bearer', field: 'token' },
    }),
  ]);
  assert.equal(callsA, 1);
  assert.equal(callsB, 1);
  assert.equal(resA.headerValue, 'Bearer tok_provA_secret_123456');
  assert.equal(resB.headerValue, 'Bearer tok_provB_secret_123456');
  assert.equal(seenStrictRoot, true);
  assert.equal(vault.getPendingCount(), 0);

  // Hanging provider times out centrally, aborts signal, and unwinds pendingLocks to 0
  let aborted = false;
  const hangingProviders = Object.assign(Object.create(null), {
    hang: Object.freeze({
      id: 'hang',
      mayPromptUser: false,
      getLockKeys: () => ({ authKey: null, itemKey: 'k1' }),
      fetchItem: (_s, { signal }) =>
        new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => {
            aborted = true;
            reject(new Error('aborted'));
          });
        }),
    }),
  });
  const timeoutVault = createVaultResolver({ providers: hangingProviders, timeoutMs: 30 });
  await assert.rejects(
    () =>
      timeoutVault.resolveCredentials({
        id: 'b-hang',
        origin: 'https://api.example.com',
        secret: { provider: 'hang' },
        secretTtlSeconds: 600,
        auth: { type: 'bearer', field: 'token' },
      }),
    { code: 'vault_timeout' },
  );
  assert.equal(aborted, true);
  assert.equal(timeoutVault.getPendingCount(), 0);

  // Sanity check 1password doctorCheck never leaks account in returned detail
  try {
    const detail = onePasswordProvider.doctorCheck({ account: 'secret.1password.com' });
    assert.ok(detail.binary);
    assert.equal(JSON.stringify(detail).includes('secret.1password.com'), false);
  } catch (err) {
    // op may not be installed in minimal CI; error must still not leak account
    assert.equal(err.message.includes('secret.1password.com'), false);
  }
});

test('defaultOpExecutor sanitizes empty-stderr errors, timeouts, invalid JSON, missing binary, and real execFile failures', async () => {
  const opArgs = ['item', 'get', 'SecretItem', '--vault', 'SecretVault', '--account', 'secret.1password.com', '--format', 'json', '--reveal'];
  const assertNoArgLeak = (msg) => {
    assert.equal(msg.includes('SecretItem'), false, `Leaked itemId: ${msg}`);
    assert.equal(msg.includes('SecretVault'), false, `Leaked vault: ${msg}`);
    assert.equal(msg.includes('secret.1password.com'), false, `Leaked account: ${msg}`);
  };

  // 1. Non-zero exit with empty stderr and sensitive err.message
  await assert.rejects(
    () =>
      defaultOpExecutor(opArgs, {
        resolveBinaryImpl: () => '/usr/local/bin/op',
        execFileImpl: (_bin, _args, _opts, cb) => {
          const err = Object.assign(
            new Error('Command failed: /usr/local/bin/op item get SecretItem --vault SecretVault --account secret.1password.com'),
            { code: 1 },
          );
          cb(err, '', '');
        },
      }),
    (err) => {
      assert.equal(err.code, 'op_failed');
      assert.equal(err.message, '1Password CLI failed (code 1)');
      assertNoArgLeak(err.message);
      return true;
    },
  );

  // 2. ABORT_ERR and killed: true with empty stderr -> timed out without leaking args
  for (const errProps of [{ code: 'ABORT_ERR' }, { killed: true, code: null }]) {
    await assert.rejects(
      () =>
        defaultOpExecutor(opArgs, {
          resolveBinaryImpl: () => '/usr/local/bin/op',
          execFileImpl: (_bin, _args, _opts, cb) => {
            const err = Object.assign(
              new Error('Command failed: op item get SecretItem --vault SecretVault --account secret.1password.com'),
              errProps,
            );
            cb(err, '', '   ');
          },
        }),
      (err) => {
        assert.equal(err.code, 'op_failed');
        assert.equal(err.message, '1Password CLI timed out');
        assertNoArgLeak(err.message);
        return true;
      },
    );
  }

  // 3. Realistic op stderr messages are classified into static safe errors with zero coordinate leakage
  const stderrCases = [
    ['[ERROR] "SecretItem" isn\'t an item in the "SecretVault" vault for secret.1password.com\n', /item not found/i],
    ['[ERROR] "SecretVault" isn\'t a vault in secret.1password.com\n', /vault not found/i],
    ['[ERROR] "secret.1password.com" isn\'t an account shorthand\n', /account not found/i],
    ['[ERROR] You are not currently signed in to secret.1password.com.\n', /not signed in/i],
    ['[ERROR] authorization denied by 1Password Desktop App\n', /authorization failed/i],
    ['[ERROR] more than one item matches "SecretItem" in "SecretVault"\n', /multiple items/i],
    ['  ' + 'E'.repeat(250) + ' SecretItem SecretVault secret.1password.com\n', /1Password CLI failed \(code 1\)/],
  ];
  for (const [rawStderr, expectedRe] of stderrCases) {
    await assert.rejects(
      () =>
        defaultOpExecutor(opArgs, {
          resolveBinaryImpl: () => '/usr/local/bin/op',
          execFileImpl: (_bin, _args, _opts, cb) => cb(Object.assign(new Error('ignored'), { code: 1 }), '', rawStderr),
        }),
      (err) => {
        assert.equal(err.code, 'op_failed');
        assert.match(err.message, expectedRe);
        assertNoArgLeak(err.message);
        return true;
      },
    );
  }
  // Killed/timeout with partial stderr still classifies as timeout without leaking coordinates
  await assert.rejects(
    () =>
      defaultOpExecutor(opArgs, {
        resolveBinaryImpl: () => '/usr/local/bin/op',
        execFileImpl: (_bin, _args, _opts, cb) =>
          cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', '"SecretItem" in "SecretVault"'),
      }),
    (err) => {
      assert.equal(err.code, 'op_failed');
      assert.equal(err.message, '1Password CLI timed out');
      assertNoArgLeak(err.message);
      return true;
    },
  );

  // 4. Invalid stdout JSON -> op_invalid_json; missing binary -> op_not_found
  await assert.rejects(
    () =>
      defaultOpExecutor(opArgs, {
        resolveBinaryImpl: () => '/usr/local/bin/op',
        execFileImpl: (_bin, _args, _opts, cb) => cb(null, '{not-json', ''),
      }),
    { code: 'op_invalid_json' },
  );
  await assert.rejects(
    () =>
      defaultOpExecutor(opArgs, {
        resolveBinaryImpl: () => { throw new Error('Trusted system binary not found: op'); },
      }),
    { code: 'op_not_found' },
  );

  // 5. Real execFile + buildCleanEnv() non-zero exit with empty stderr
  await assert.rejects(
    () =>
      defaultOpExecutor(opArgs, {
        resolveBinaryImpl: () => process.execPath,
        execFileImpl: (bin, _args, opts, cb) => execFile(bin, ['-e', 'process.exit(3)'], opts, cb),
      }),
    (err) => {
      assert.equal(err.code, 'op_failed');
      assert.equal(err.message, '1Password CLI failed (code 3)');
      assertNoArgLeak(err.message);
      return true;
    },
  );
});

test('authKey: null allows concurrent fetches across distinct items, deduplicates same item, and getLockKeys errors do not leak pendingLocks', async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const callsByKey = new Map();

  const parallelProvider = Object.freeze({
    id: 'parallel',
    mayPromptUser: false,
    getLockKeys: (s) => ({ authKey: null, itemKey: s.key }),
    fetchItem: async (s) => {
      callsByKey.set(s.key, (callsByKey.get(s.key) || 0) + 1);
      inFlight++;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      await new Promise((r) => setTimeout(r, 40));
      inFlight--;
      return {
        explicitOriginValues: ['https://api.example.com'],
        fallbackUrls: [],
        fields: [{ label: 'token', value: `tok_${s.key}_secret_123456` }],
      };
    },
  });

  const brokenLockThrow = Object.freeze({
    id: 'bad-throw',
    mayPromptUser: false,
    getLockKeys: () => { throw new Error('lock key boom'); },
    fetchItem: async () => ({ explicitOriginValues: [], fallbackUrls: [], fields: [] }),
  });

  const brokenLockEmpty = Object.freeze({
    id: 'bad-empty',
    mayPromptUser: false,
    getLockKeys: () => ({ authKey: null, itemKey: '' }),
    fetchItem: async () => ({ explicitOriginValues: [], fallbackUrls: [], fields: [] }),
  });

  const noRemediationProvider = Object.freeze({
    id: 'bare',
    mayPromptUser: false,
    getLockKeys: () => ({ authKey: null, itemKey: 'only' }),
    fetchItem: async () => ({
      explicitOriginValues: ['https://other.example.com'],
      fallbackUrls: [],
      fields: [{ label: 'token', value: 'tok_bare_secret_123456' }],
    }),
  });

  const providers = Object.assign(Object.create(null), {
    parallel: parallelProvider,
    'bad-throw': brokenLockThrow,
    'bad-empty': brokenLockEmpty,
    bare: noRemediationProvider,
  });

  const vault = createVaultResolver({ providers });

  const makeB = (id, provider, key) => ({
    id,
    origin: 'https://api.example.com',
    secret: { provider, key },
    secretTtlSeconds: 600,
    auth: { type: 'bearer', field: 'token' },
  });

  // Two distinct itemKeys run concurrently (maxInFlight === 2); duplicate itemKey coalesces to 1 call
  const [r1, r1Dup, r2] = await Promise.all([
    vault.resolveCredentials(makeB('b1', 'parallel', 'k1')),
    vault.resolveCredentials(makeB('b1-dup', 'parallel', 'k1')),
    vault.resolveCredentials(makeB('b2', 'parallel', 'k2')),
  ]);
  assert.equal(maxInFlight, 2);
  assert.equal(callsByKey.get('k1'), 1);
  assert.equal(callsByKey.get('k2'), 1);
  assert.equal(r1.headerValue, 'Bearer tok_k1_secret_123456');
  assert.equal(r1Dup.headerValue, 'Bearer tok_k1_secret_123456');
  assert.equal(r2.headerValue, 'Bearer tok_k2_secret_123456');
  assert.equal(vault.getPendingCount(), 0);

  // getLockKeys throwing or returning invalid keys rejects cleanly without leaking pendingLocks
  await assert.rejects(() => vault.resolveCredentials(makeB('bt', 'bad-throw', 'x')), { code: 'vault_error' });
  assert.equal(vault.getPendingCount(), 0);
  await assert.rejects(() => vault.resolveCredentials(makeB('be', 'bad-empty', 'x')), { code: 'vault_error' });
  assert.equal(vault.getPendingCount(), 0);

  // Provider without optional originRemediation uses generic provider-aware remediation
  await assert.rejects(
    () => vault.resolveCredentials(makeB('bb', 'bare', 'x')),
    (err) => {
      assert.equal(err.code, 'origin_mismatch');
      assert.match(err.remediation, /bare vault item/);
      return true;
    },
  );
});

test('verifyVaultItemOrigin does not echo raw malformed sap_allowed_origin values', () => {
  for (const leaked of ['sk-live-secret-key-987654321', 'https://user:superSecretPass@api.example.com']) {
    const res = verifyVaultItemOrigin(
      { explicitOriginValues: [leaked], fallbackUrls: [] },
      'https://api.example.com',
    );
    assert.equal(res.ok, false);
    assert.equal(res.reason.includes(leaked), false, 'raw malformed token must not be echoed in reason');
    assert.equal(res.reason.includes('superSecretPass'), false, 'userinfo password must not be echoed in reason');
  }
});

test('isCurrentCredential does not fail on natural positiveCache TTL expiry, but fails on eviction or replacement', async () => {
  let clock = 1_000_000;
  let version = 0;
  const provider = Object.freeze({
    id: 'clock-test',
    mayPromptUser: false,
    getLockKeys: () => ({ authKey: null, itemKey: 'item-1' }),
    fetchItem: async () => {
      version++;
      return {
        explicitOriginValues: ['https://api.example.com'],
        fallbackUrls: [],
        fields: [{ label: 'token', value: `tok-version-${version}-secret-1234` }],
      };
    },
  });
  const providers = Object.assign(Object.create(null), { 'clock-test': provider });
  const vault = createVaultResolver({ providers, now: () => clock });
  const binding = {
    id: 'b-ttl',
    origin: 'https://api.example.com',
    secret: { provider: 'clock-test', key: 'k' },
    secretTtlSeconds: 30,
    auth: { type: 'bearer', field: 'token' },
  };

  const cred1 = await vault.resolveCredentials(binding);
  assert.equal(vault.isCurrentCredential(binding, cred1), true);

  // Natural TTL expiry alone must NOT make isCurrentCredential return false.
  clock += 31_000;
  assert.equal(vault.isCurrentCredential(binding, cred1), true);

  // Sweeping expired cache entries (getAllActiveSecrets / evictExpired) also preserves natural TTL validity.
  vault.getAllActiveSecrets();
  vault.evictExpired();
  assert.equal(vault.isCurrentCredential(binding, cred1), true);

  // Explicit 401 eviction invalidates cred1 even after TTL sweep.
  vault.evictOn401(binding.id, { expectedCredential: cred1 });
  assert.equal(vault.isCurrentCredential(binding, cred1), false);

  // Resolving a replacement credential makes only the new credential current.
  const cred2 = await vault.resolveCredentials(binding);
  assert.equal(vault.isCurrentCredential(binding, cred1), false);
  assert.equal(vault.isCurrentCredential(binding, cred2), true);

  // Explicit evictPositiveCache invalidates cred2 immediately.
  vault.evictPositiveCache(binding.id);
  assert.equal(vault.isCurrentCredential(binding, cred2), false);
});
