import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createVaultResolver,
  verifyVaultItemOrigin,
} from '../src/proxy/vault.mjs';

const baseBinding = {
  id: 'gh',
  origin: 'https://api.github.com',
  account: 'my.1password.com',
  vault: 'Private',
  itemId: 'GitHub-PAT',
  secretTtlSeconds: 600,
  auth: { type: 'bearer', field: 'token' },
};

test('sap_allowed_origin fails closed when present and empty or malformed (no fallback to urls[])', () => {
  const emptyFieldItem = {
    fields: [{ label: 'sap_allowed_origin', value: '   ' }],
    urls: [{ href: 'https://api.github.com' }],
  };
  assert.equal(verifyVaultItemOrigin(emptyFieldItem, 'https://api.github.com').ok, false);

  const malformedFieldItem = {
    fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com, http://insecure.example.com' }],
    urls: [{ href: 'https://api.github.com' }],
  };
  assert.equal(verifyVaultItemOrigin(malformedFieldItem, 'https://api.github.com').ok, false);

  const schemelessItem = {
    fields: [{ label: 'sap_allowed_origin', value: 'api.github.com' }],
    urls: [{ href: 'https://api.github.com' }],
  };
  assert.equal(verifyVaultItemOrigin(schemelessItem, 'https://api.github.com').ok, false);

  const validMultiItem = {
    fields: [{ label: 'sap_allowed_origin', value: 'https://uploads.github.com, https://api.github.com' }],
    urls: [{ href: 'https://github.com' }],
  };
  assert.equal(verifyVaultItemOrigin(validMultiItem, 'https://api.github.com').ok, true);
});

test('falls back to urls[].href only when sap_allowed_origin is absent and requires https:', () => {
  const httpsUrlItem = {
    fields: [],
    urls: [{ href: 'https://api.github.com/login' }],
  };
  assert.equal(verifyVaultItemOrigin(httpsUrlItem, 'https://api.github.com').ok, true);

  const httpUrlItem = {
    fields: [],
    urls: [{ href: 'http://api.github.com' }],
  };
  assert.equal(verifyVaultItemOrigin(httpUrlItem, 'https://api.github.com').ok, false);
});

test('rejects concealed or short (< 8 byte) secrets', async () => {
  const vaultConcealed = createVaultResolver({
    opExecutor: async () => ({
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.github.com' },
        { label: 'token', value: '[concealed]' },
      ],
    }),
  });
  await assert.rejects(() => vaultConcealed.resolveCredentials(baseBinding), { code: 'secret_missing' });

  const vaultShort = createVaultResolver({
    opExecutor: async () => ({
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.github.com' },
        { label: 'token', value: '1234567' },
      ],
    }),
  });
  await assert.rejects(() => vaultShort.resolveCredentials(baseBinding), { code: 'secret_too_short' });
});

test('singleflight deduplicates concurrent fetches, enforces 30s negative backoff, and caps 401 eviction', async () => {
  let clock = 1_000_000;
  let calls = 0;

  const vault = createVaultResolver({
    now: () => clock,
    opExecutor: async (args) => {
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
    opExecutor: async () => {
      failCalls++;
      return { fields: [{ label: 'sap_allowed_origin', value: '' }] };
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
  const dupItem = {
    fields: [
      { label: 'sap_allowed_origin', value: 'https://api.github.com' },
      { label: 'sap_allowed_origin', value: 'https://evil.example.com' },
    ],
  };
  assert.equal(verifyVaultItemOrigin(dupItem, 'https://api.github.com').ok, false);

  const pathItem = {
    fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com/v1' }],
  };
  assert.equal(verifyVaultItemOrigin(pathItem, 'https://api.github.com').ok, false);
});

test('concurrent shared-item bindings run op once but independently verify each binding origin', async () => {
  let opCalls = 0;
  const vault = createVaultResolver({
    opExecutor: async () => {
      opCalls++;
      await new Promise((r) => setTimeout(r, 25));
      return {
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.github.com' },
          { label: 'token', value: 'ghp_sharedSecretToken123' },
        ],
      };
    },
  });

  const goodBinding = { ...baseBinding, id: 'gh-good', origin: 'https://api.github.com' };
  const badBinding = { ...baseBinding, id: 'gh-evil', origin: 'https://evil.github.com' };

  const [rGood, rBad] = await Promise.allSettled([
    vault.resolveCredentials(goodBinding),
    vault.resolveCredentials(badBinding),
  ]);
  assert.equal(opCalls, 1, 'Raw op item get should be singleflight-deduplicated');
  assert.equal(rGood.status, 'fulfilled');
  assert.equal(rBad.status, 'rejected');
  assert.equal(rBad.reason.code, 'origin_mismatch');
});

test('force: true bypasses negativeCache so sap unlock retries immediately', async () => {
  let attempt = 0;
  const vault = createVaultResolver({
    opExecutor: async () => {
      attempt++;
      if (attempt === 1) throw new Error('1Password locked');
      return {
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.github.com' },
          { label: 'token', value: 'ghp_unlockedToken123456' },
        ],
      };
    },
  });

  await assert.rejects(() => vault.resolveCredentials(baseBinding));
  // Without force, negativeCache blocks retry
  await assert.rejects(() => vault.resolveCredentials(baseBinding));
  assert.equal(attempt, 1);

  // With force (used by POST /__unlock), retries immediately and succeeds
  const cred = await vault.resolveCredentials(baseBinding, { force: true });
  assert.equal(attempt, 2);
  assert.equal(cred.headerValue, 'Bearer ghp_unlockedToken123456');
});

