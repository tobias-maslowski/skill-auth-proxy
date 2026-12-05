import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import {
  defaultOpExecutor,
  normalizeOpItem,
  onePasswordProvider,
} from '../src/proxy/providers/1password.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import {
  createOAuthManager,
  fetchOAuthJsonEndpoint,
  formUrlEncodeComponent,
  getRequiredOriginsForBinding,
  parseAndValidateTokenResponse,
} from '../src/proxy/oauth.mjs';
import { createVaultResolver, VaultError } from '../src/proxy/vault.mjs';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import * as loginMod from '../src/cli/login.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { buildCleanEnv, udsRequest } from '../src/shared/runtime.mjs';
import { SAP_VERSION } from '../src/shared/version.mjs';
import { oauthConfigFingerprint } from '../src/proxy/vault-items.mjs';
import { ROOT, SAP_BIN, hasJq, makeTempFixture as sharedMakeTempFixture, mockProvidersWithOp as sharedMockProvidersWithOp, runCli } from './helpers/common.mjs';

const withCfg = (state, bindingId, bundle) => JSON.stringify({ ...bundle, cfg: oauthConfigFingerprint(state.bindings[bindingId]) });

const { runLogin, defaultOpenBrowser } = loginMod;

const makeTempFixture = (configObj) => sharedMakeTempFixture(configObj, 'sap-v04-', { loginToken: true });

function createMockOpStore(initialItems = {}) {
  const items = new Map();
  for (const [key, item] of Object.entries(initialItems)) {
    items.set(key, structuredClone(item));
  }
  const calls = [];
  let writeFailure = null;
  let editCalls = 0;

  function findItem(key) {
    if (items.has(key)) return items.get(key);
    for (const item of items.values()) {
      if (item.id === key || item.title === key) return item;
    }
    return null;
  }

  const executor = async (args, opts = {}) => {
    for (const a of args) {
      assert.equal(a.includes('access_token'), false, `Secret leak in op argv: ${a}`);
      assert.equal(a.includes('refresh_token'), false, `Secret leak in op argv: ${a}`);
      assert.equal(a.includes('tok_'), false, `Secret leak in op argv: ${a}`);
      assert.equal(a.includes('rt_'), false, `Secret leak in op argv: ${a}`);
    }
    calls.push({ args: args.slice(), hasStdin: Boolean(opts?.stdin) });

    if (args[0] === 'item' && args[1] === 'get') {
      assert.ok(args.includes('--format') && args.includes('json'));
      assert.ok(args.includes('--reveal'));
      const item = findItem(args[2]);
      if (!item) {
        throw new VaultError('op_failed', '1Password item not found in configured vault', 502);
      }
      return structuredClone({
        id: item.id,
        title: item.title,
        urls: item.urls,
        fields: item.fields,
        ...(item.files ? { files: item.files } : {}),
      });
    }

    if (args[0] === 'item' && args[1] === 'edit') {
      editCalls++;
      assert.ok(opts?.stdin !== undefined && opts?.stdin !== null);
      assert.ok(Buffer.isBuffer(opts.stdin) || typeof opts.stdin === 'string');
      const rawText = Buffer.isBuffer(opts.stdin) ? opts.stdin.toString('utf8') : opts.stdin;
      assert.ok(rawText.length > 0);
      const item = findItem(args[2]);
      if (!item) {
        throw new VaultError('op_failed', '1Password item not found in configured vault', 502);
      }
      assert.equal(args[2], item.id, 'op item edit must pin immutable item UUID');
      if (writeFailure) {
        const err = typeof writeFailure === 'function' ? writeFailure() : writeFailure;
        throw err;
      }
      const nextItem = JSON.parse(rawText);
      items.set(item.id, structuredClone(nextItem));
      for (const [k, v] of items.entries()) {
        if (v === item) items.set(k, structuredClone(nextItem));
      }
      return structuredClone(nextItem);
    }

    throw new Error(`Unexpected op command: ${args.join(' ')}`);
  };

  return {
    executor,
    calls,
    items,
    getEditCalls: () => editCalls,
    setWriteFailure(errOrFn) {
      writeFailure = errOrFn;
    },
    setItem(key, item) {
      items.set(key, structuredClone(item));
    },
  };
}

function sendRawTcpHttp(port, rawRequest) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(rawRequest);
    });
    const chunks = [];
    sock.on('data', (c) => chunks.push(c));
    sock.on('end', () => {
      const full = Buffer.concat(chunks).toString('utf8');
      const idx = full.indexOf('\r\n\r\n');
      const head = idx === -1 ? full : full.slice(0, idx);
      const body = idx === -1 ? '' : full.slice(idx + 4);
      const lines = head.split('\r\n');
      const statusMatch = lines[0].match(/^HTTP\/\d\.\d\s+(\d+)/);
      const headers = {};
      for (const line of lines.slice(1)) {
        const colon = line.indexOf(':');
        if (colon > 0) {
          headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
        }
      }
      resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, head, headers, body });
    });
    sock.on('error', reject);
  });
}

function makeOAuthConfig(authOverrides = {}, { bindingId = 'linear-oauth', origin = 'https://api.linear.app', allow = [{ methods: ['GET', 'POST'], paths: ['/**'] }], extraPolicy = {}, notifications = false } = {}) {
  return {
    notifications,
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      [bindingId]: {
        origin,
        auth: {
          type: 'oauth',
          clientId: 'cid-linear',
          authorizationUrl: 'https://linear.app/oauth/authorize',
          tokenUrl: 'https://api.linear.app/oauth/token',
          ...authOverrides,
        },
        policy: { allow, ...extraPolicy },
      },
    },
    secrets: {
      [bindingId]: { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-linear-1' } },
    },
  };
}

const mockProvidersWithOp = (doctorFn = () => ({ binary: '/opt/homebrew/bin/op', version: '2.30.0' })) => sharedMockProvidersWithOp(doctorFn);

// TC-01
test('TC-01 router.mjs: valid auth.type="oauth" configurations and normalization defaults', () => {
  // 1. Minimal PKCE-only public client
  const pkceOnly = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      pkce: {
        origin: 'https://api.example.com',
        auth: {
          type: 'oauth',
          authorizationUrl: 'https://idp.example.com/authorize',
          tokenUrl: 'https://idp.example.com/token',
          clientId: 'cid-1',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/me'] }] },
      },
    },
    secrets: {
      pkce: { ref: { vault: 'Work', itemId: 'Item-1' } },
    },
  });
  assert.deepEqual(pkceOnly.bindings.pkce.auth, {
    type: 'oauth',
    clientId: 'cid-1',
    authorizationUrl: 'https://idp.example.com/authorize',
    tokenUrl: 'https://idp.example.com/token',
    deviceAuthorizationUrl: null,
    issuer: null,
    scopes: [],
    callbackPort: 0,
    callbackPath: '/oauth/callback',
    clientSecretField: null,
    tokenEndpointAuthMethod: 'none',
    tokenField: 'oauth_token',
  });

  // 2. Device-Grant-only public client
  const deviceOnly = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      dev: {
        origin: 'https://api.example.com',
        auth: {
          type: 'oauth',
          deviceAuthorizationUrl: 'https://idp.example.com/device',
          tokenUrl: 'https://idp.example.com/token',
          clientId: 'cid-2',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/me'] }] },
      },
    },
    secrets: {
      dev: { ref: { vault: 'Work', itemId: 'Item-2' } },
    },
  });
  assert.equal(deviceOnly.bindings.dev.auth.authorizationUrl, null);
  assert.equal(deviceOnly.bindings.dev.auth.deviceAuthorizationUrl, 'https://idp.example.com/device');

  // 3. Confidential hybrid client (default basic, explicit post, custom fields, deduplicated scopes)
  const hybridBasic = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      hybrid: {
        origin: 'https://api.example.com',
        auth: {
          type: 'oauth',
          authorizationUrl: 'https://idp.example.com/authorize',
          tokenUrl: 'https://idp.example.com/token',
          clientId: 'cid-3',
          clientSecretField: 'my_client_secret',
          tokenField: 'custom_oauth_blob',
          callbackPort: 8787,
          callbackPath: '/cb/oauth',
          scopes: ['read', 'write', 'read'],
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/me'] }] },
      },
    },
    secrets: {
      hybrid: { ref: { vault: 'Work', itemId: 'Item-3' } },
    },
  });
  assert.equal(hybridBasic.bindings.hybrid.auth.tokenEndpointAuthMethod, 'client_secret_basic');
  assert.equal(hybridBasic.bindings.hybrid.auth.tokenField, 'custom_oauth_blob');
  assert.equal(hybridBasic.bindings.hybrid.auth.callbackPort, 8787);
  assert.equal(hybridBasic.bindings.hybrid.auth.callbackPath, '/cb/oauth');
  assert.deepEqual(hybridBasic.bindings.hybrid.auth.scopes, ['read', 'write']);

  const hybridPost = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      hybrid: {
        origin: 'https://api.example.com',
        auth: {
          type: 'oauth',
          authorizationUrl: 'https://idp.example.com/authorize',
          tokenUrl: 'https://idp.example.com/token',
          clientId: 'cid-3',
          clientSecretField: 'my_client_secret',
          tokenEndpointAuthMethod: 'client_secret_post',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/me'] }] },
      },
    },
    secrets: {
      hybrid: { ref: { vault: 'Work', itemId: 'Item-3' } },
    },
  });
  assert.equal(hybridPost.bindings.hybrid.auth.tokenEndpointAuthMethod, 'client_secret_post');

  // 4. Pathful issuer preserved verbatim
  for (const issuer of [
    'https://login.microsoftonline.com/common/v2.0',
    'https://dev.okta.com/oauth2/default/',
  ]) {
    const cfg = validateHostsConfig(makeOAuthConfig({ issuer }));
    assert.equal(cfg.bindings['linear-oauth'].auth.issuer, issuer);
  }
});

// TC-02
test('TC-02 router.mjs: adversarial schema rejections & read-only provider guard', () => {
  // 1. Read-Only Provider Guard
  const readOnlyProviders = Object.assign(Object.create(null), {
    readonlyprov: Object.freeze({
      id: 'readonlyprov',
      mayPromptUser: false,
      validateProviderConfig: (c) => c,
      validateSecretConfig: (s) => ({ ...s, provider: 'readonlyprov' }),
      doctorCheck: () => ({ ok: true }),
      getLockKeys: () => ({ authKey: null, itemKey: 'k' }),
      fetchItem: async () => ({ explicitOriginValues: [], fallbackUrls: [], fields: [] }),
    }),
  });
  assert.throws(
    () =>
      validateHostsConfig(
        {
          providers: { readonlyprov: {} },
          bindings: {
            x: {
              origin: 'https://api.example.com',
              auth: {
                type: 'oauth',
                clientId: 'cid',
                authorizationUrl: 'https://idp.example.com/authorize',
                tokenUrl: 'https://idp.example.com/token',
              },
              policy: { allow: [{ methods: ['GET'], paths: ['/me'] }] },
            },
          },
          secrets: {
            x: { provider: 'readonlyprov', ref: { id: '1' } },
          },
        },
        { providers: readOnlyProviders },
      ),
    /read-only.*writeItem/i,
  );

  // 2. Unknown keys
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ pkceMethod: 'plain' })), /Unknown key/);
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ redirectUri: 'http://127.0.0.1:8080/cb' })), /Unknown key/);

  // 3. Missing endpoints & invalid clientId
  const baseNoAuthz = {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      x: {
        origin: 'https://api.example.com',
        auth: { type: 'oauth', clientId: 'cid', tokenUrl: 'https://idp.example.com/token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/'] }] },
      },
    },
    secrets: {
      x: { ref: { vault: 'W', itemId: 'I' } },
    },
  };
  assert.throws(() => validateHostsConfig(baseNoAuthz));
  assert.throws(() =>
    validateHostsConfig({
      ...baseNoAuthz,
      bindings: {
        x: {
          ...baseNoAuthz.bindings.x,
          auth: { type: 'oauth', clientId: 'cid', authorizationUrl: 'https://idp.example.com/authorize' },
        },
      },
    }),
  );
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ clientId: '' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ clientId: 'cid\n' })));

  // 4. Malformed / non-canonical endpoint & issuer URLs
  const badUrls = [
    'http://idp.example.com/token',
    'https://IDP.EXAMPLE.COM/token',
    'https://idp.example.com:443/token',
    'https://user:pass@idp.example.com/token',
    'https://idp.example.com/token#frag',
    'https://idp.example.com/a/../token',
    'https://idp.example.com//token',
    'https://idp.example.com./token',
  ];
  for (const bad of badUrls) {
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenUrl: bad })), `Expected throw for tokenUrl=${bad}`);
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ authorizationUrl: bad })), `Expected throw for authorizationUrl=${bad}`);
  }
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ issuer: 'https://idp.example.com?foo=1' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ issuer: 'https://idp.example.com#frag' })));

  // 5. Reserved OAuth query-param collisions
  const okStatic = validateHostsConfig(makeOAuthConfig({ authorizationUrl: 'https://idp.example.com/authorize?prompt=consent' }));
  assert.equal(okStatic.bindings['linear-oauth'].auth.authorizationUrl, 'https://idp.example.com/authorize?prompt=consent');

  for (const qp of [
    'response_type=token',
    'client_id=x',
    'redirect_uri=x',
    'state=x',
    'code_challenge=x',
    'code_challenge_method=plain',
    'SCOPE=read',
  ]) {
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ authorizationUrl: `https://idp.example.com/authorize?${qp}` })));
  }

  for (const qp of [
    'grant_type=x',
    'client_secret=x',
    'code_verifier=x',
    'refresh_token=x',
    'device_code=x',
    'code=x',
    'redirect_uri=x',
    'client_id=x',
    'scope=x',
  ]) {
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenUrl: `https://idp.example.com/token?${qp}` })));
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ deviceAuthorizationUrl: `https://idp.example.com/device?${qp}` })));
  }

  // 6. Callback constraints
  for (const badPort of [80, 65536, -1, 1023, 1.5]) {
    assert.throws(() => validateHostsConfig(makeOAuthConfig({ callbackPort: badPort })));
  }
  assert.throws(() =>
    validateHostsConfig({
      providers: { '1password': { account: 'my.1password.com' } },
      bindings: {
        x: {
          origin: 'https://api.example.com',
          auth: {
            type: 'oauth',
            clientId: 'cid',
            deviceAuthorizationUrl: 'https://idp.example.com/device',
            tokenUrl: 'https://idp.example.com/token',
            callbackPort: 8080,
          },
          policy: { allow: [{ methods: ['GET'], paths: ['/'] }] },
        },
      },
      secrets: {
        x: { ref: { vault: 'W', itemId: 'I' } },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      providers: { '1password': { account: 'my.1password.com' } },
      bindings: {
        x: {
          origin: 'https://api.example.com',
          auth: {
            type: 'oauth',
            clientId: 'cid',
            deviceAuthorizationUrl: 'https://idp.example.com/device',
            tokenUrl: 'https://idp.example.com/token',
            callbackPath: '/cb',
          },
          policy: { allow: [{ methods: ['GET'], paths: ['/'] }] },
        },
      },
      secrets: {
        x: { ref: { vault: 'W', itemId: 'I' } },
      },
    }),
  );
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ callbackPath: '/oauth/*' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ callbackPath: '/__oauth/cb' })));

  // 7. Auth method & reserved field collisions
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenEndpointAuthMethod: 'none', clientSecretField: 'cs' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenEndpointAuthMethod: 'client_secret_basic' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenEndpointAuthMethod: 'client_secret_post' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ tokenField: 'sap_allowed_origin' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ clientSecretField: 'sap_allowed_origin' })));
  assert.throws(() => validateHostsConfig(makeOAuthConfig({ clientSecretField: 'same', tokenField: 'same' })));
});

// TC-03
test('TC-03 1password.mjs: writeItem stdin pipe, UUID pinning, clobber guards, & EPIPE immunity', async () => {
  const secretCfg = {
    provider: '1password',
    account: 'my.1password.com',
    vault: 'Work',
    itemId: 'Linear-OAuth-Title',
  };

  // 1. Zero-argv stdin round-trip & UUID pinning + in-place update
  const store = createMockOpStore({
    'Linear-OAuth-Title': {
      id: 'uuid-9999',
      title: 'Linear-OAuth-Title',
      fields: [
        { id: 'f1', label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        { id: 'cs', label: 'client_secret', type: 'CONCEALED', value: 'cs_supersecret123' },
      ],
    },
  });

  const tok1 = JSON.stringify({ v: 1, access_token: 'at_secret12345' });
  const edited1 = await onePasswordProvider.writeItem(
    secretCfg,
    { fields: { oauth_token: tok1 } },
    { executor: store.executor },
  );
  const editCall = store.calls.find((c) => c.args[0] === 'item' && c.args[1] === 'edit');
  assert.equal(editCall.args[2], 'uuid-9999');
  assert.equal(editCall.args.some((a) => a.includes('at_secret12345') || a.includes('cs_supersecret123')), false);
  assert.deepEqual(edited1.explicitOriginValues, ['https://api.linear.app']);
  const storedRaw1 = store.items.get('uuid-9999');
  assert.equal(storedRaw1.fields.filter((f) => f.label === 'oauth_token').length, 1);
  assert.deepEqual(
    storedRaw1.fields.find((f) => f.label === 'oauth_token'),
    { id: 'oauth_token', label: 'oauth_token', type: 'CONCEALED', value: tok1 },
  );
  assert.equal(storedRaw1.fields.find((f) => f.label === 'client_secret').value, 'cs_supersecret123');

  // Subsequent write updates in-place without duplicating field
  const tok2 = JSON.stringify({ v: 1, access_token: 'at_secret67890' });
  await onePasswordProvider.writeItem(
    secretCfg,
    { fields: { oauth_token: tok2 } },
    { executor: store.executor },
  );
  const storedRaw2 = store.items.get('uuid-9999');
  assert.equal(storedRaw2.fields.filter((f) => f.label === 'oauth_token').length, 1);
  assert.equal(storedRaw2.fields.find((f) => f.label === 'oauth_token').value, tok2);

  // 2. Pre-write verifyBeforeWrite failure -> 403 origin_mismatch, 0 edit calls
  const storeVerifyFail = createMockOpStore({
    'Linear-OAuth-Title': {
      id: 'uuid-9999',
      title: 'Linear-OAuth-Title',
      fields: [{ id: 'f1', label: 'sap_allowed_origin', value: 'https://other.example.com' }],
    },
  });
  await assert.rejects(
    () =>
      onePasswordProvider.writeItem(
        secretCfg,
        { fields: { oauth_token: tok1 } },
        {
          executor: storeVerifyFail.executor,
          verifyBeforeWrite: () => {
            throw new VaultError('origin_mismatch', 'mismatch', 403);
          },
        },
      ),
    (err) => err.status === 403 && err.code === 'origin_mismatch',
  );
  assert.equal(storeVerifyFail.getEditCalls(), 0);

  // 3. Unsafe item template & clobber guards
  const passkeyRaw = { id: 'uuid-pk', title: 'PK', fields: [{ type: 'PASSKEY', label: 'passkey', value: 'x' }] };
  assert.deepEqual(normalizeOpItem(passkeyRaw).writeSafety.ok, false);
  assert.equal(normalizeOpItem(passkeyRaw).writeSafety.code, 'op_unsafe_item_template');
  const storePk = createMockOpStore({ [secretCfg.itemId]: passkeyRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { oauth_token: tok1 } }, { executor: storePk.executor }),
    (err) => err.status === 502 && err.code === 'op_unsafe_item_template',
  );
  assert.equal(storePk.getEditCalls(), 0);

  const unknownRaw = { id: 'uuid-unk', title: 'UNK', fields: [{ type: 'UNKNOWN', label: 'web_field', value: 'x' }] };
  assert.equal(normalizeOpItem(unknownRaw).writeSafety.ok, false);
  assert.equal(normalizeOpItem(unknownRaw).writeSafety.code, 'op_unsafe_item_template');
  const storeUnk = createMockOpStore({ [secretCfg.itemId]: unknownRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { oauth_token: tok1 } }, { executor: storeUnk.executor }),
    (err) => err.status === 502 && err.code === 'op_unsafe_item_template',
  );

  const filesRaw = { id: 'uuid-file', title: 'F', fields: [], files: [{ id: 'file1', name: 'cert.pem' }] };
  assert.equal(normalizeOpItem(filesRaw).writeSafety.ok, false);
  assert.equal(normalizeOpItem(filesRaw).writeSafety.code, 'op_unsafe_item_template');
  const storeFiles = createMockOpStore({ [secretCfg.itemId]: filesRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { oauth_token: tok1 } }, { executor: storeFiles.executor }),
    (err) => err.status === 502 && err.code === 'op_unsafe_item_template',
  );

  const concealedRaw = { id: 'uuid-con', title: 'C', fields: [{ label: 'client_secret', value: '[concealed]' }] };
  assert.equal(normalizeOpItem(concealedRaw).writeSafety.ok, false);
  assert.equal(normalizeOpItem(concealedRaw).writeSafety.code, 'op_concealed_field');
  const storeCon = createMockOpStore({ [secretCfg.itemId]: concealedRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { oauth_token: tok1 } }, { executor: storeCon.executor }),
    (err) => err.status === 502 && err.code === 'op_concealed_field',
  );

  const dupRaw = {
    id: 'uuid-dup',
    title: 'D',
    fields: [
      { id: '1', label: 'oauth_token', value: 'a' },
      { id: '2', label: 'oauth_token', value: 'b' },
    ],
  };
  const storeDup = createMockOpStore({ [secretCfg.itemId]: dupRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { oauth_token: tok1 } }, { executor: storeDup.executor }),
    (err) => err.status === 502 && err.code === 'ambiguous_field',
  );

  const originIdRaw = {
    id: 'uuid-orig',
    title: 'O',
    fields: [{ id: 'sap_allowed_origin', label: 'alias_field', value: 'https://api.linear.app' }],
  };
  const storeOrig = createMockOpStore({ [secretCfg.itemId]: originIdRaw });
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { sap_allowed_origin: 'https://evil.com' } }, { executor: storeOrig.executor }),
    (err) => err.status === 502 && err.code === 'vault_forbidden_field',
  );
  await assert.rejects(
    () => onePasswordProvider.writeItem(secretCfg, { fields: { alias_field: 'https://evil.com' } }, { executor: storeOrig.executor }),
    (err) => err.status === 502 && err.code === 'vault_forbidden_field',
  );

  // 4. defaultOpExecutor early-exit EPIPE safety with 64 KiB stdin buffer
  const bigStdin = Buffer.alloc(64 * 1024, 0x41);
  await assert.rejects(
    () =>
      defaultOpExecutor(['item', 'edit', 'uuid-9999'], {
        stdin: bigStdin,
        resolveBinaryImpl: () => process.execPath,
        execFileImpl: (bin, _args, opts, cb) =>
          execFile(bin, ['-e', 'process.stdin.destroy(); process.exit(1);'], opts, cb),
      }),
    (err) => err instanceof VaultError && err.code === 'op_failed',
  );
});

// TC-04
test('TC-04 1password.mjs: multi-origin originRemediation & op >= 2.23.0 version check', () => {
  assert.equal(
    onePasswordProvider.originRemediation({ origin: 'https://api.github.com' }, ['https://api.github.com']),
    'Set custom field sap_allowed_origin="https://api.github.com" on the 1Password item.',
  );
  assert.equal(
    onePasswordProvider.originRemediation({ origin: 'https://api.github.com' }, ['https://api.github.com', 'https://github.com']),
    'Set custom field sap_allowed_origin="https://api.github.com, https://github.com" on the 1Password item.',
  );

  // requiresWrite: false does not invoke op --version
  const noWrite = onePasswordProvider.doctorCheck({}, {
    requiresWrite: false,
    resolveBinaryImpl: () => '/usr/local/bin/op',
    execFileSyncImpl: () => {
      throw new Error('op --version must not run when requiresWrite is false');
    },
  });
  assert.deepEqual(noWrite, { binary: '/usr/local/bin/op' });

  // requiresWrite: true rejects < 2.23.0 and accepts >= 2.23.0
  assert.throws(
    () =>
      onePasswordProvider.doctorCheck({}, {
        requiresWrite: true,
        resolveBinaryImpl: () => '/usr/local/bin/op',
        execFileSyncImpl: () => '2.22.9\n',
      }),
    /2\.23\.0/,
  );

  assert.deepEqual(
    onePasswordProvider.doctorCheck({}, {
      requiresWrite: true,
      resolveBinaryImpl: () => '/usr/local/bin/op',
      execFileSyncImpl: () => '2.23.0\n',
    }),
    { binary: '/usr/local/bin/op', version: '2.23.0' },
  );
  assert.deepEqual(
    onePasswordProvider.doctorCheck({}, {
      requiresWrite: true,
      resolveBinaryImpl: () => '/usr/local/bin/op',
      execFileSyncImpl: () => '2.30.1\n',
    }),
    { binary: '/usr/local/bin/op', version: '2.30.1' },
  );
});

// TC-05
test('TC-05 oauth.mjs: bounded fetchOAuthJsonEndpoint() hardening', async () => {
  // 1. 3xx redirect rejection + body cancellation
  let redirectCancelled = false;
  await assert.rejects(
    () =>
      fetchOAuthJsonEndpoint('https://idp.example.com/token', {
        fetchImpl: async () => ({
          status: 302,
          headers: new Headers({ location: 'https://evil.test/steal' }),
          body: new ReadableStream({
            start(c) {
              c.enqueue(new Uint8Array([1, 2, 3]));
            },
            cancel() {
              redirectCancelled = true;
            },
          }),
        }),
      }),
    (err) => err.status === 502 && err.code === 'oauth_redirect_denied',
  );
  assert.equal(redirectCancelled, true);

  // 2. Timeout (504)
  await assert.rejects(
    () =>
      fetchOAuthJsonEndpoint('https://idp.example.com/token', {
        timeoutMs: 30,
        fetchImpl: (_url, { signal }) =>
          new Promise((_resolve, reject) => {
            signal.addEventListener('abort', () => reject(new Error('aborted')));
          }),
      }),
    (err) => err.status === 504 && err.code === 'oauth_endpoint_timeout',
  );

  // 3. > 64 KiB response cap (502)
  let largeCancelled = false;
  let sentChunks = 0;
  await assert.rejects(
    () =>
      fetchOAuthJsonEndpoint('https://idp.example.com/token', {
        fetchImpl: async () => ({
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          body: new ReadableStream({
            pull(c) {
              if (sentChunks < 20) {
                sentChunks++;
                c.enqueue(new Uint8Array(10 * 1024).fill(0x20));
              } else {
                c.close();
              }
            },
            cancel() {
              largeCancelled = true;
            },
          }),
        }),
      }),
    (err) => err.status === 502 && err.code === 'oauth_response_too_large',
  );
  assert.equal(largeCancelled, true);

  // 4. Strict UTF-8 & plain-object JSON (502)
  const badPayloads = [
    { ct: 'text/html', buf: Buffer.from('{"ok":true}') },
    { ct: 'application/json', buf: Buffer.from([0x7b, 0xff, 0x7d]) },
    { ct: 'application/json', buf: Buffer.from('[1, 2]') },
    { ct: 'application/json', buf: Buffer.from('null') },
  ];
  for (const { ct, buf } of badPayloads) {
    await assert.rejects(
      () =>
        fetchOAuthJsonEndpoint('https://idp.example.com/token', {
          fetchImpl: async () => new Response(buf, { status: 200, headers: { 'content-type': ct } }),
        }),
      (err) => err.status === 502 && err.code === 'oauth_invalid_json',
    );
  }

  // 5. Secret scrubbing on network errors and upstream 400 error_description
  await assert.rejects(
    () =>
      fetchOAuthJsonEndpoint('https://idp.example.com/token', {
        secretsToScrub: ['secret_cs_12345678', 'cv_secret_987654321'],
        fetchImpl: async () => {
          throw Object.assign(new Error('connect failed for secret_cs_12345678'), {
            cause: { code: 'ECONNRESET' },
          });
        },
      }),
    (err) => {
      assert.match(err.message, /ECONNRESET/);
      assert.match(err.message, /\[REDACTED\]/);
      assert.equal(err.message.includes('secret_cs_12345678'), false);
      return true;
    },
  );

  const errRes = await fetchOAuthJsonEndpoint('https://idp.example.com/token', {
    secretsToScrub: ['secret_cs_12345678', 'cv_secret_987654321'],
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          error: 'invalid_client',
          error_description: 'Bad secret secret_cs_12345678 and verifier cv_secret_987654321',
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      ),
  });
  const scrubbedDesc = errRes.scrub(errRes.data.error_description);
  assert.equal(errRes.data.error, 'invalid_client');
  assert.equal(scrubbedDesc.includes('secret_cs_12345678'), false);
  assert.equal(scrubbedDesc.includes('cv_secret_987654321'), false);
  assert.match(scrubbedDesc, /\[REDACTED\]/);
});

// TC-06
test('TC-06 oauth.mjs / vault.mjs: token response & stored envelope validation', async () => {
  // 1. Case-insensitive token_type
  for (const tt of ['bearer', 'Bearer', 'BEARER']) {
    const b = parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', token_type: tt }, { nowMs: 1000 });
    assert.equal(b.token_type, 'Bearer');
    assert.equal(b.expires_at, null);
  }

  // 2. Unsupported or missing token_type
  for (const badTt of ['DPoP', 'mac', undefined, null]) {
    assert.throws(
      () => parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', ...(badTt !== undefined ? { token_type: badTt } : {}) }),
      (err) => err.status === 502 && err.code === 'oauth_unsupported_token_type',
    );
  }

  // 3. expires_in validation
  const withExp = parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', token_type: 'Bearer', expires_in: 3600 }, { nowMs: 10_000 });
  assert.equal(withExp.expires_at, 10_000 + 3_600_000);
  const withNullExp = parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', token_type: 'Bearer', expires_in: null }, { nowMs: 10_000 });
  assert.equal(withNullExp.expires_at, null);

  for (const badExp of [0, -5, Number.NaN, '3600', true]) {
    assert.throws(
      () => parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', token_type: 'Bearer', expires_in: badExp }),
      (err) => err.status === 502 && err.code === 'oauth_invalid_token_response',
    );
  }

  // 4. Short access_token / refresh_token
  assert.throws(
    () => parseAndValidateTokenResponse({ access_token: 'short', token_type: 'Bearer' }),
    (err) => err.status === 502 && err.code === 'oauth_invalid_token_response',
  );
  assert.throws(
    () => parseAndValidateTokenResponse({ access_token: 'at_valid_12345678', token_type: 'Bearer', refresh_token: 'short' }),
    (err) => err.status === 502 && err.code === 'oauth_invalid_token_response',
  );

  // 5. Corrupt stored envelope in vault fails closed
  for (const badJson of ['{not-json', JSON.stringify({ v: 99, access_token: 'at_12345678', token_type: 'Bearer' })]) {
    const store = createMockOpStore({
      'uuid-linear-1': {
        id: 'uuid-linear-1',
        title: 'Linear',
        fields: [
          { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
          { label: 'oauth_token', type: 'CONCEALED', value: badJson },
        ],
      },
    });
    const vault = createVaultResolver({ executors: { '1password': store.executor } });
    const state = validateHostsConfig(makeOAuthConfig());
    await assert.rejects(
      () => vault.resolveCredentials(state.bindings['linear-oauth']),
      (err) => err.status === 502 && err.code === 'oauth_corrupt_token_state' && err.remediation === 'Run: sap login linear-oauth',
    );
  }
});

// TC-07
test('TC-07 unauthenticated agent request: 401 auth_required, 0 stdout bytes, & | jq -e', async () => {
  const fx = makeTempFixture(makeOAuthConfig());
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.linear.app' }],
    },
  });
  let httpCalls = 0;
  const state = validateHostsConfig(makeOAuthConfig());
  const vault = createVaultResolver({ executors: { '1password': store.executor }, state });
  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath: fx.auditLogPath,
    fetchImpl: async () => {
      httpCalls++;
      return new Response('{}', { status: 200 });
    },
    idleTimeoutMs: 0,
  });

  await proxy.listen(fx.socketPath);
  try {
    // 1. CLI subprocess exits 1 with 0 stdout bytes
    const cli = await runCli(['--socket', fx.socketPath, 'get', 'https://api.linear.app/v1/me']);
    assert.equal(cli.status, 1);
    assert.equal(cli.stdout, '');
    const errJson = JSON.parse(cli.stderr);
    assert.equal(errJson.error, 'auth_required');
    assert.equal(errJson.status, 401);
    assert.equal(errJson.remediation, 'Run: sap login linear-oauth');

    // 2. Raw UDS verifies HTTP 401 & x-skill-proxy-error: 1
    const raw = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/v1/me',
      headers: { 'x-sap-origin': 'https://api.linear.app' },
    });
    assert.equal(raw.status, 401);
    assert.equal(raw.headers['x-skill-proxy-error'], '1');

    // 3. jq -e exits 4 on empty stdout
    if (hasJq()) {
      const pipe = await new Promise((resolve, reject) => {
        const child = spawn(
          '/bin/sh',
          ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${fx.socketPath}" get "https://api.linear.app/v1/me" | jq -e .`],
          { stdio: ['ignore', 'pipe', 'pipe'] },
        );
        child.on('error', reject);
        child.on('close', (status) => resolve({ status }));
      });
      assert.equal(pipe.status, 4);
    }

    // 4. Zero HTTP requests made
    assert.equal(httpCalls, 0);
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// TC-08
test('TC-08 bin/sap login: unconditional non-TTY guard & CLI flag validation', async () => {
  const fx = makeTempFixture(makeOAuthConfig());
  try {
    // 1. Non-TTY login modes all exit 2 immediately (< 1s)
    for (const args of [
      ['--socket', fx.socketPath, 'login', 'linear-oauth'],
      ['--socket', fx.socketPath, 'login', '--device', 'linear-oauth'],
      ['--socket', fx.socketPath, 'login', '--no-browser', 'linear-oauth'],
    ]) {
      const res = await runCli(args);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, '');
      assert.ok(res.elapsedMs < 1000, `Expected < 1s, took ${res.elapsedMs}ms`);
      assert.equal(JSON.parse(res.stderr).error, 'interactive_tty_required');
    }

    // 2. Zero env-var bypasses
    for (const env of [{ SAP_FORCE_TTY: '1' }, { FORCE_TTY: '1' }]) {
      const res = await runCli(['--socket', fx.socketPath, 'login', 'linear-oauth'], env);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, '');
      assert.equal(JSON.parse(res.stderr).error, 'interactive_tty_required');
    }

    // 3. CLI flag errors (all exit 2, 0 stdout bytes)
    const badFlagCases = [
      ['login'],
      ['login', 'a', 'b'],
      ['login', '../bad'],
      ['-b', 'a', 'login', 'a'],
      ['login', '-b', 'a', 'a'],
      ['login', '--device', '--device', 'a'],
      ['login', '--no-browser', '--no-browser', 'a'],
      ['login', '--device', '--no-browser', 'a'],
    ];
    for (const args of badFlagCases) {
      const res = await runCli(args);
      assert.equal(res.status, 2, `Expected exit 2 for ${args.join(' ')}`);
      assert.equal(res.stdout, '');
    }
  } finally {
    fx.cleanup();
  }
});

// TC-09
test('TC-09 per-daemon 0600 login.token UDS gate & lifecycle', async () => {
  const cfg = makeOAuthConfig({}, { allow: [{ methods: ['GET'], paths: ['/v1/me'] }] });
  const fx = makeTempFixture(cfg);
  const state = validateHostsConfig(cfg);
  const proxy = createProxyServer({ state, idleTimeoutMs: 0 });
  await proxy.listen(fx.socketPath);

  let validToken;
  try {
    // 1. login.token exists, regular file, 0600, >= 32 base64url chars
    const st = fs.lstatSync(fx.loginTokenPath);
    assert.equal(st.isSymbolicLink(), false);
    assert.equal(st.isFile(), true);
    assert.equal(st.mode & 0o777, 0o600);
    validToken = fs.readFileSync(fx.loginTokenPath, 'utf8').trim();
    assert.ok(validToken.length >= 32);
    assert.match(validToken, /^[A-Za-z0-9_-]+$/);

    // 2. All /__oauth/* endpoints reject missing/empty/wrong-length/same-length-wrong tokens
    const wrongSameLen = (validToken[0] === 'a' ? 'b' : 'a') + validToken.slice(1);
    for (const endpoint of [
      '/__oauth/init',
      '/__oauth/pkce/start',
      '/__oauth/pkce/complete',
      '/__oauth/device/poll',
      '/__oauth/cancel',
    ]) {
      for (const bodyObj of [
        { bindingId: 'linear-oauth' },
        { loginToken: '', bindingId: 'linear-oauth' },
        { loginToken: 'short', bindingId: 'linear-oauth' },
        { loginToken: wrongSameLen, bindingId: 'linear-oauth' },
      ]) {
        const res = await udsRequest({
          socketPath: fx.socketPath,
          method: 'POST',
          reqPath: endpoint,
          headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify(bodyObj)),
        });
        assert.equal(res.status, 403);
        assert.equal(res.headers['x-skill-proxy-error'], '1');
        assert.equal(JSON.parse(res.body.toString('utf8')).error, 'oauth_login_token_invalid');
      }
    }

    // 3. X-SAP-Origin routes through routeRequest(), not internal control
    const routedRes = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/init',
      headers: {
        'content-type': 'application/json',
        'x-sap-origin': 'https://api.linear.app',
      },
      body: Buffer.from(JSON.stringify({ loginToken: validToken, bindingId: 'linear-oauth' })),
    });
    assert.equal(routedRes.status, 403);
    assert.equal(JSON.parse(routedRes.body.toString('utf8')).error, 'policy_denied');
  } finally {
    await proxy.close();
  }
  assert.equal(fs.existsSync(fx.loginTokenPath), false);

  // 4. Replaced inode is NOT unlinked by close()
  const proxy2 = createProxyServer({ state, idleTimeoutMs: 0 });
  await proxy2.listen(fx.socketPath);
  try {
    const originalIno = fs.lstatSync(fx.loginTokenPath).ino;
    // Create the replacement before replacing login.token so ext4/tmpfs cannot recycle the freed inode.
    const tmpTokenPath = `${fx.loginTokenPath}.replacement`;
    fs.writeFileSync(tmpTokenPath, 'replacement-token-file\n', { mode: 0o600 });
    fs.renameSync(tmpTokenPath, fx.loginTokenPath);
    assert.notEqual(fs.lstatSync(fx.loginTokenPath).ino, originalIno);
    await proxy2.close();
    assert.equal(fs.existsSync(fx.loginTokenPath), true);
  } finally {
    fx.cleanup();
  }
});

// TC-10
test('TC-10 E2E PKCE login (runLogin), client_secret_basic encoding, negativeCache clear, & re-auth notification', async () => {
  const clientSecret = "sec ret!*'()~123";
  const clientId = 'cid-special';
  const fx = makeTempFixture(
    makeOAuthConfig({
      clientId,
      authorizationUrl: 'https://linear.app/oauth/authorize?prompt=consent',
      tokenUrl: 'https://api.linear.app/oauth/token',
      issuer: 'https://linear.app',
      scopes: ['read', 'write'],
      clientSecretField: 'client_secret',
      tokenEndpointAuthMethod: 'client_secret_basic',
    }),
  );
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app, https://linear.app' },
        { label: 'client_secret', type: 'CONCEALED', value: clientSecret },
      ],
    },
  });

  const cfg = makeOAuthConfig({
    clientId,
    authorizationUrl: 'https://linear.app/oauth/authorize?prompt=consent',
    tokenUrl: 'https://api.linear.app/oauth/token',
    issuer: 'https://linear.app',
    scopes: ['read', 'write'],
    clientSecretField: 'client_secret',
    tokenEndpointAuthMethod: 'client_secret_basic',
  }, { notifications: true });
  const state = validateHostsConfig(cfg);

  let clock = 1_000_000;
  let tokenExchangeDetails = null;
  let upstreamApiAuth = null;
  const notifications = [];
  const accessToken1 = 'at_pkce_first_secret_111111';
  const refreshToken1 = 'rt_pkce_first_secret_111111';
  const accessToken2 = 'at_pkce_second_secret_222222';
  const refreshToken2 = 'rt_pkce_second_secret_222222';
  let loginRound = 0;

  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
  });

  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath: fx.auditLogPath,
    notifyImpl: async (info) => {
      notifications.push(info);
      return { ok: true };
    },
    fetchImpl: async (url, init) => {
      if (url === 'https://api.linear.app/oauth/token') {
        loginRound++;
        const authHeader = init.headers?.authorization || init.headers?.Authorization;
        const form = new URLSearchParams(init.body);
        tokenExchangeDetails = { authHeader, form };
        return new Response(
          JSON.stringify({
            access_token: loginRound === 1 ? accessToken1 : accessToken2,
            refresh_token: loginRound === 1 ? refreshToken1 : refreshToken2,
            token_type: 'Bearer',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://api.linear.app/v1/me') {
        upstreamApiAuth = init.headers?.authorization;
        return new Response(JSON.stringify({ viewer: 'alice' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    },
    idleTimeoutMs: 0,
  });

  await proxy.listen(fx.socketPath);
  const ensureDaemon = async () => {
    const r = await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' });
    return JSON.parse(r.body.toString('utf8'));
  };

  try {
    // 1. Trigger 401 auth_required first so negativeCache is populated
    const unauth = await runCli(['--socket', fx.socketPath, 'get', 'https://api.linear.app/v1/me']);
    assert.equal(unauth.status, 1);
    assert.equal(JSON.parse(unauth.stderr).error, 'auth_required');

    // 2. Run PKCE login
    const stderrChunks = [];
    let capturedAuthUrl = null;
    const loginRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      auditLogPath: fx.auditLogPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: (s) => stderrChunks.push(s),
      openBrowserImpl: async (authUrl) => {
        capturedAuthUrl = authUrl;
        const u = new URL(authUrl);
        const redirectUri = new URL(u.searchParams.get('redirect_uri'));
        assert.equal(redirectUri.hostname, '127.0.0.1');
        assert.ok(Number(redirectUri.port) >= 1024);
        assert.equal(u.searchParams.get('prompt'), 'consent');
        assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
        const cbUrl = `${redirectUri.toString()}?code=auth_code_12345&state=${encodeURIComponent(u.searchParams.get('state'))}&iss=${encodeURIComponent('https://linear.app')}`;
        const cbRes = await fetch(cbUrl);
        assert.equal(cbRes.status, 200);
        return true;
      },
    });

    assert.equal(loginRes.ok, true);
    assert.equal(loginRes.bindingId, 'linear-oauth');
    assert.equal(loginRes.flow, 'pkce');
    assert.equal(loginRes.hasRefreshToken, true);

    const authU = new URL(capturedAuthUrl);
    const receivedCodeVerifier = tokenExchangeDetails.form.get('code_verifier');
    const expectedChallenge = crypto.createHash('sha256').update(receivedCodeVerifier, 'ascii').digest('base64url');
    assert.equal(expectedChallenge, authU.searchParams.get('code_challenge'));
    assert.equal(tokenExchangeDetails.form.get('redirect_uri'), authU.searchParams.get('redirect_uri'));

    // Verify RFC 6749 §2.3.1 formUrlEncodeComponent Basic encoding
    assert.ok(tokenExchangeDetails.authHeader.startsWith('Basic '));
    const decodedBasic = Buffer.from(tokenExchangeDetails.authHeader.slice(6), 'base64').toString('utf8');
    assert.equal(decodedBasic, `${formUrlEncodeComponent(clientId)}:${formUrlEncodeComponent(clientSecret)}`);

    const joinedStderr = stderrChunks.join('');
    const serializedLogin = JSON.stringify(loginRes);
    for (const secret of [accessToken1, refreshToken1, clientSecret, receivedCodeVerifier]) {
      assert.equal(joinedStderr.includes(secret), false);
      assert.equal(serializedLogin.includes(secret), false);
    }

    // 3. Immediate post-login request (t + 10ms) succeeds despite prior negativeCache
    clock += 10;
    const authed = await runCli(['--socket', fx.socketPath, 'get', 'https://api.linear.app/v1/me']);
    assert.equal(authed.status, 0);
    assert.equal(upstreamApiAuth, `Bearer ${accessToken1}`);

    // 4. Re-auth triggers notification & audit log without leaking secrets
    const reauthRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      auditLogPath: fx.auditLogPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: () => {},
      openBrowserImpl: async (authUrl) => {
        const u = new URL(authUrl);
        const cbUrl = `${u.searchParams.get('redirect_uri')}?code=auth_code_reauth&state=${encodeURIComponent(u.searchParams.get('state'))}&iss=${encodeURIComponent('https://linear.app')}`;
        const cbRes = await fetch(cbUrl);
        assert.equal(cbRes.status, 200);
        return true;
      },
    });
    assert.equal(reauthRes.ok, true);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(notifications.length, 1);
    assert.match(notifications[0].subtitle, /Re-authenticated.*linear-oauth/);

    const auditLines = fs.readFileSync(fx.auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const loginAudit = auditLines.find((e) => e.oauth?.event === 'login');
    assert.ok(loginAudit);
    assert.equal(loginAudit.oauth.flow, 'pkce');
    const loginToken = fs.readFileSync(fx.loginTokenPath, 'utf8').trim();
    const fullAudit = fs.readFileSync(fx.auditLogPath, 'utf8');
    for (const s of [accessToken1, refreshToken1, accessToken2, refreshToken2, clientSecret, 'auth_code_12345', loginToken]) {
      assert.equal(fullAudit.includes(s), false);
    }
  } finally {
    await proxy.close();
  }

  // Also test fixed callbackPort & client_secret_post
  const fxPost = makeTempFixture(
    makeOAuthConfig({
      clientId: 'cid-post',
      authorizationUrl: 'https://linear.app/oauth/authorize',
      tokenUrl: 'https://api.linear.app/oauth/token',
      callbackPort: 28787,
      callbackPath: '/cb/post',
      clientSecretField: 'client_secret',
      tokenEndpointAuthMethod: 'client_secret_post',
    }),
  );
  const storePost = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        { label: 'client_secret', type: 'CONCEALED', value: clientSecret },
      ],
    },
  });
  let postForm = null;
  const statePost = validateHostsConfig(JSON.parse(fs.readFileSync(fxPost.configPath, 'utf8')));
  const proxyPost = createProxyServer({
    state: statePost,
    vault: createVaultResolver({ executors: { '1password': storePost.executor }, state: statePost }),
    fetchImpl: async (_url, init) => {
      postForm = new URLSearchParams(init.body);
      return new Response(
        JSON.stringify({ access_token: 'at_post_secret_12345', token_type: 'Bearer', expires_in: 3600 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
    idleTimeoutMs: 0,
  });
  await proxyPost.listen(fxPost.socketPath);
  try {
    const resPost = await runLogin('linear-oauth', {
      socketPath: fxPost.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon: async () => JSON.parse((await udsRequest({ socketPath: fxPost.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8')),
      writeErr: () => {},
      openBrowserImpl: async (authUrl) => {
        const u = new URL(authUrl);
        assert.equal(u.searchParams.get('redirect_uri'), 'http://127.0.0.1:28787/cb/post');
        const cbRes = await fetch(`http://127.0.0.1:28787/cb/post?code=code_post_1&state=${encodeURIComponent(u.searchParams.get('state'))}`);
        assert.equal(cbRes.status, 200);
        return true;
      },
    });
    assert.equal(resPost.ok, true);
    assert.equal(postForm.get('client_secret'), clientSecret);
    assert.equal(postForm.get('client_id'), 'cid-post');
  } finally {
    await proxyPost.close();
    fxPost.cleanup();
    fx.cleanup();
  }
});

// TC-11
test('TC-11 loopback 127.0.0.1 listener: DNS-rebinding, framing, security headers, XSS non-reflection, & flood cap', async () => {
  const fx = makeTempFixture(makeOAuthConfig({ issuer: 'https://linear.app' }));
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.linear.app' }],
    },
  });
  const state = validateHostsConfig(makeOAuthConfig({ issuer: 'https://linear.app' }));
  const proxy = createProxyServer({
    state,
    vault: createVaultResolver({ executors: { '1password': store.executor }, state }),
    fetchImpl: async () =>
      new Response(JSON.stringify({ access_token: 'at_loopback_secret_123', token_type: 'Bearer', expires_in: 3600 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  const ensureDaemon = async () =>
    JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8'));

  try {
    let finalCbHeaders = null;
    let finalCbBody = null;
    let cbProbePromise = null;
    const loginRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: () => {},
      openBrowserImpl: async (authUrl) => {
        cbProbePromise = (async () => {
          const u = new URL(authUrl);
          const redirectUri = new URL(u.searchParams.get('redirect_uri'));
          const port = Number(redirectUri.port);
          const validState = u.searchParams.get('state');

          // 1. 6 DNS-rebinding / bad Host probes -> 403, must NOT trigger oauth_callback_flood
          const badHosts = [
            `Host: evil.rebind.test:${port}`,
            `Host: evil.rebind.test:${port}`,
            `Host: evil.rebind.test:${port}`,
            `Host: localhost:${port}`,
            'Host: 127.0.0.1',
            `Host: 127.0.0.1:${port}\r\nHost: evil.test:${port}`,
          ];
          for (const hostLine of badHosts) {
            const r = await sendRawTcpHttp(
              port,
              `GET /oauth/callback?code=x&state=${validState} HTTP/1.1\r\n${hostLine}\r\nConnection: close\r\n\r\n`,
            );
            assert.equal(r.status, 403);
          }

          // 2. Method, origin-form, URI length, and /favicon.ico (4 reqs, total 10)
          const postRes = await sendRawTcpHttp(
            port,
            `POST /oauth/callback HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(postRes.status, 405);

          const protoRel = await sendRawTcpHttp(
            port,
            `GET //evil.com/oauth/callback HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(protoRel.status, 400);

          const longUrl = await sendRawTcpHttp(
            port,
            `GET /oauth/callback?pad=${'a'.repeat(8200)} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(longUrl.status, 414);

          const fav = await sendRawTcpHttp(
            port,
            `GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(fav.status, 404);

          // 3. 4 invalid-state hits -> 400 locally in CLI without burning daemon session (total 14)
          for (const q of [
            'code=x&state=wrong',
            'code=x&state=wrong2',
            'code=x&state=wrong3',
            `code=x&state=${validState}&state=dup`,
          ]) {
            const badState = await sendRawTcpHttp(
              port,
              `GET /oauth/callback?${q} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
            );
            assert.equal(badState.status, 400);
          }

          // 4. Real callback still succeeds (total 15 <= MAX_LOOPBACK_REQUESTS 16)
          const xss = '<script>alert(1)</script>';
          const okRes = await sendRawTcpHttp(
            port,
            `GET /oauth/callback?code=real_code&state=${encodeURIComponent(validState)}&iss=${encodeURIComponent('https://linear.app')}&xss=${encodeURIComponent(xss)} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(okRes.status, 200);
          finalCbHeaders = okRes.headers;
          finalCbBody = okRes.body;
        })();
        await cbProbePromise;
        return true;
      },
    });
    await cbProbePromise;
    assert.equal(loginRes.ok, true);
    assert.equal(finalCbHeaders['cache-control'], 'no-store');
    assert.equal(finalCbHeaders['x-frame-options'], 'DENY');
    assert.equal(finalCbHeaders['x-content-type-options'], 'nosniff');
    assert.equal(finalCbHeaders['referrer-policy'], 'no-referrer');
    assert.match(finalCbHeaders['content-security-policy'], /default-src 'none'/);
    assert.match(finalCbHeaders['content-security-policy'], /frame-ancestors 'none'/);
    assert.equal(finalCbBody.includes('<script>alert(1)</script>'), false);

    // 5. Flood cap: 5 mismatched-state requests abort with oauth_callback_flood and close port
    let floodPort = 0;
    const floodRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: () => {},
      openBrowserImpl: async (authUrl) => {
        const u = new URL(authUrl);
        floodPort = Number(new URL(u.searchParams.get('redirect_uri')).port);
        for (let i = 0; i < 5; i++) {
          const r = await sendRawTcpHttp(
            floodPort,
            `GET /oauth/callback?code=x&state=bad_${i} HTTP/1.1\r\nHost: 127.0.0.1:${floodPort}\r\nConnection: close\r\n\r\n`,
          );
          assert.equal(r.status, 400);
        }
        return true;
      },
    });
    assert.equal(floodRes.ok, false);
    assert.equal(floodRes.error, 'oauth_callback_flood');
    await assert.rejects(
      () => sendRawTcpHttp(floodPort, `GET /oauth/callback HTTP/1.1\r\nHost: 127.0.0.1:${floodPort}\r\nConnection: close\r\n\r\n`),
      { code: 'ECONNREFUSED' },
    );
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// TC-12
test('TC-12 single-use state replay, duplicate params, RFC 9207 iss mix-up, timeout, & cancel', async () => {
  const fx = makeTempFixture(
    makeOAuthConfig({
      authorizationUrl: 'https://login.example.com/oauth2/default/authorize',
      tokenUrl: 'https://login.example.com/oauth2/default/token',
      issuer: 'https://login.example.com/oauth2/default',
    }),
  );
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.linear.app, https://login.example.com' }],
    },
  });
  let tokenUrlCalls = 0;
  const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));
  const proxy = createProxyServer({
    state,
    vault: createVaultResolver({ executors: { '1password': store.executor }, state }),
    fetchImpl: async () => {
      tokenUrlCalls++;
      await new Promise((r) => setTimeout(r, 20));
      return new Response(
        JSON.stringify({ access_token: 'at_tc12_secret_12345', token_type: 'Bearer', expires_in: 3600 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  const loginToken = fs.readFileSync(fx.loginTokenPath, 'utf8').trim();
  const ensureDaemon = async () =>
    JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8'));

  async function startSession() {
    const r = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/pkce/start',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken, bindingId: 'linear-oauth', port: 29999 })),
    });
    assert.equal(r.status, 200);
    return JSON.parse(r.body.toString('utf8'));
  }

  async function completeSession(sessionId, callbackQuery) {
    const r = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/pkce/complete',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken, sessionId, callbackQuery })),
    });
    return { status: r.status, body: JSON.parse(r.body.toString('utf8')) };
  }

  try {
    // 1. Atomic single-use sessionId
    const s1 = await startSession();
    const cb1 = `code=c1&state=${encodeURIComponent(s1.state)}&iss=${encodeURIComponent('https://login.example.com/oauth2/default')}`;
    const [r1, r2] = await Promise.all([completeSession(s1.sessionId, cb1), completeSession(s1.sessionId, cb1)]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [200, 404]);
    const failed = r1.status === 404 ? r1 : r2;
    assert.equal(failed.body.error, 'oauth_session_not_found');
    assert.equal(tokenUrlCalls, 1);

    // 2. Parameter pollution
    for (const badQ of [
      `code=a&code=b&state=s&iss=${encodeURIComponent('https://login.example.com/oauth2/default')}`,
      `code=a&state=s&state=s`,
      `code=a&state=s&iss=a&iss=b`,
      `error=a&error=b&state=s`,
    ]) {
      const s = await startSession();
      const q = badQ.replace('state=s', `state=${encodeURIComponent(s.state)}`);
      const res = await completeSession(s.sessionId, q);
      assert.equal(res.status, 400);
      assert.equal(res.body.error, 'oauth_duplicate_parameter');
    }

    // 3a. RFC 9207 iss with configured issuer
    const sMissingIss = await startSession();
    const rMissingIss = await completeSession(sMissingIss.sessionId, `code=c&state=${encodeURIComponent(sMissingIss.state)}`);
    assert.equal(rMissingIss.status, 400);
    assert.equal(rMissingIss.body.error, 'oauth_missing_issuer');

    for (const badIss of ['https://evil-idp.example.com', 'https://login.example.com/oauth2/default/']) {
      const sBadIss = await startSession();
      const rBadIss = await completeSession(
        sBadIss.sessionId,
        `code=c&state=${encodeURIComponent(sBadIss.state)}&iss=${encodeURIComponent(badIss)}`,
      );
      assert.equal(rBadIss.status, 400);
      assert.equal(rBadIss.body.error, 'oauth_issuer_mismatch');
    }

    const sExactIss = await startSession();
    const rExactIss = await completeSession(
      sExactIss.sessionId,
      `code=c&state=${encodeURIComponent(sExactIss.state)}&iss=${encodeURIComponent('https://login.example.com/oauth2/default')}`,
    );
    assert.equal(rExactIss.status, 200);

    // 4. Upstream consent denial
    const sDenied = await startSession();
    const rDenied = await completeSession(
      sDenied.sessionId,
      `error=access_denied&state=${encodeURIComponent(sDenied.state)}&iss=${encodeURIComponent('https://login.example.com/oauth2/default')}`,
    );
    assert.equal(rDenied.status, 403);
    assert.equal(rDenied.body.error, 'oauth_authorization_denied');

    // 5a. Timeout cancels listener and daemon session
    let timeoutPort = 0;
    const timeoutRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: () => {},
      timeoutMs: 80,
      openBrowserImpl: async (authUrl) => {
        timeoutPort = Number(new URL(new URL(authUrl).searchParams.get('redirect_uri')).port);
        return true;
      },
    });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.error, 'oauth_login_timeout');
    await assert.rejects(
      () => sendRawTcpHttp(timeoutPort, `GET /oauth/callback HTTP/1.1\r\nHost: 127.0.0.1:${timeoutPort}\r\nConnection: close\r\n\r\n`),
      { code: 'ECONNREFUSED' },
    );
    assert.equal((await ensureDaemon()).busy, false);

    // 5b. SIGINT cancellation closes listener and deletes daemon session via /__oauth/cancel
    let cancelPort = 0;
    const cancelRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon,
      writeErr: () => {},
      openBrowserImpl: async (authUrl) => {
        cancelPort = Number(new URL(new URL(authUrl).searchParams.get('redirect_uri')).port);
        setTimeout(() => {
          process.emit('SIGINT', 'SIGINT');
        }, 15);
        return true;
      },
    });
    assert.equal(cancelRes.ok, false);
    assert.equal(cancelRes.error, 'oauth_login_cancelled');
    await assert.rejects(
      () => sendRawTcpHttp(cancelPort, `GET /oauth/callback HTTP/1.1\r\nHost: 127.0.0.1:${cancelPort}\r\nConnection: close\r\n\r\n`),
      { code: 'ECONNREFUSED' },
    );
    assert.equal((await ensureDaemon()).busy, false);
  } finally {
    await proxy.close();
    fx.cleanup();
  }

  // 3b. RFC 9207 iss with issuer omitted (GitHub-style)
  const fxNoIss = makeTempFixture(
    makeOAuthConfig({
      authorizationUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
    }, { bindingId: 'gh-oauth', origin: 'https://api.github.com' }),
  );
  const storeNoIss = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'GH',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com, https://github.com' }],
    },
  });
  const stateNoIss = validateHostsConfig(JSON.parse(fs.readFileSync(fxNoIss.configPath, 'utf8')));
  const proxyNoIss = createProxyServer({
    state: stateNoIss,
    vault: createVaultResolver({ executors: { '1password': storeNoIss.executor }, state: stateNoIss }),
    fetchImpl: async () =>
      new Response(JSON.stringify({ access_token: 'at_gh_secret_12345', token_type: 'bearer', expires_in: 3600 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    idleTimeoutMs: 0,
  });
  await proxyNoIss.listen(fxNoIss.socketPath);
  const tokNoIss = fs.readFileSync(fxNoIss.loginTokenPath, 'utf8').trim();
  const startGh = async () => {
    const r = await udsRequest({
      socketPath: fxNoIss.socketPath,
      method: 'POST',
      reqPath: '/__oauth/pkce/start',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken: tokNoIss, bindingId: 'gh-oauth', port: 29998 })),
    });
    return JSON.parse(r.body.toString('utf8'));
  };
  const compGh = async (sessionId, callbackQuery) => {
    const r = await udsRequest({
      socketPath: fxNoIss.socketPath,
      method: 'POST',
      reqPath: '/__oauth/pkce/complete',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken: tokNoIss, sessionId, callbackQuery })),
    });
    return { status: r.status, body: JSON.parse(r.body.toString('utf8')) };
  };
  try {
    const sA = await startGh();
    assert.equal((await compGh(sA.sessionId, `code=c&state=${encodeURIComponent(sA.state)}`)).status, 200);

    const sB = await startGh();
    assert.equal((await compGh(sB.sessionId, `code=c&state=${encodeURIComponent(sB.state)}&iss=${encodeURIComponent('https://github.com')}`)).status, 200);

    const sC = await startGh();
    const rEvil = await compGh(sC.sessionId, `code=c&state=${encodeURIComponent(sC.state)}&iss=${encodeURIComponent('https://evil.example.com')}`);
    assert.equal(rEvil.status, 400);
    assert.equal(rEvil.body.error, 'oauth_unexpected_issuer');
  } finally {
    await proxyNoIss.close();
    fxNoIss.cleanup();
  }
});

// TC-13
test('TC-13 hardened browser launcher (/usr/bin/open -u & headless/fallback)', async () => {
  // 1 & 2. Direct browser launcher checks
  assert.equal(typeof loginMod.defaultOpenBrowser, 'function', 'login.mjs must export defaultOpenBrowser for unit verification');
  const execCalls = [];
  const fakeExecFile = (bin, args, opts, cb) => {
    execCalls.push({ bin, args, opts });
    cb(null, '', '');
  };
  const okLaunch = await loginMod.defaultOpenBrowser('https://linear.app/oauth/authorize?state=abc', {
    platform: 'darwin',
    resolveBinaryImpl: (name, opts) => {
      assert.equal(name, 'open');
      assert.deepEqual(opts, { dirs: ['/usr/bin'] });
      return '/usr/bin/open';
    },
    execFileImpl: fakeExecFile,
  });
  assert.equal(okLaunch, true);
  assert.equal(execCalls.length, 1);
  assert.equal(execCalls[0].bin, '/usr/bin/open');
  assert.deepEqual(execCalls[0].args, ['-u', 'https://linear.app/oauth/authorize?state=abc']);
  assert.deepEqual(execCalls[0].opts.env, buildCleanEnv());

  for (const badUrl of ['file:///System/Applications/Calculator.app', 'javascript:alert(1)', 'http://example.com']) {
    let called = false;
    await assert.rejects(
      () =>
        loginMod.defaultOpenBrowser(badUrl, {
          platform: 'darwin',
          execFileImpl: () => {
            called = true;
          },
        }),
    );
    assert.equal(called, false);
  }

  // 3. When openBrowserImpl fails, runLogin still prints authorizationUrl to stderr and completes PKCE
  const fx = makeTempFixture(makeOAuthConfig());
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.linear.app' }],
    },
  });
  const state = validateHostsConfig(makeOAuthConfig());
  const proxy = createProxyServer({
    state,
    vault: createVaultResolver({ executors: { '1password': store.executor }, state }),
    fetchImpl: async () =>
      new Response(JSON.stringify({ access_token: 'at_fallback_secret_123', token_type: 'Bearer', expires_in: 3600 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  try {
    const stderrOut = [];
    const res = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      headless: false,
      env: {},
      ensureDaemon: async () => JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8')),
      writeErr: (s) => stderrOut.push(s),
      openBrowserImpl: async (authUrl) => {
        const u = new URL(authUrl);
        setTimeout(() => {
          void fetch(`${u.searchParams.get('redirect_uri')}?code=c_fb&state=${encodeURIComponent(u.searchParams.get('state'))}`);
        }, 10);
        return false;
      },
    });
    assert.equal(res.ok, true);
    assert.match(stderrOut.join(''), /https:\/\/linear\.app\/oauth\/authorize\?/);
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// TC-14
test('TC-14 RFC 8628 Device Authorization Grant, slow_down, & terminal escape sanitization', async () => {
  const fx = makeTempFixture(
    makeOAuthConfig({
      authorizationUrl: 'https://linear.app/oauth/authorize',
      deviceAuthorizationUrl: 'https://linear.app/oauth/device',
      tokenUrl: 'https://api.linear.app/oauth/token',
    }),
  );
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.linear.app, https://linear.app' }],
    },
  });
  const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));

  let clock = 5_000_000;
  let tokenPolls = 0;
  let devicePollResponses = [];
  const rawUserCode = 'ABCD-\x1b[31m1234\x1b]52;c;evil\x07';

  const mockFetch = async (url) => {
    if (url === 'https://linear.app/oauth/device') {
      return new Response(
        JSON.stringify({
          device_code: 'dc_secret_987654321',
          user_code: rawUserCode,
          verification_uri: 'https://idp.example.com/activate',
          verification_uri_complete: 'https://phishing.evil.test/activate?code=ABCD',
          expires_in: 300,
          interval: 5,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url === 'https://api.linear.app/oauth/token') {
      tokenPolls++;
      const next = devicePollResponses.shift();
      return new Response(JSON.stringify(next.body), {
        status: next.status,
        headers: { 'content-type': 'application/json' },
      });
    }
    throw new Error(`Unexpected URL ${url}`);
  };

  // 1 & 2. Explicit --device and auto SSH_CONNECTION detection via runLogin + createProxyServer
  const proxy = createProxyServer({
    state,
    vault: createVaultResolver({ executors: { '1password': store.executor }, now: () => clock, state }),
    fetchImpl: mockFetch,
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  const loginToken = fs.readFileSync(fx.loginTokenPath, 'utf8').trim();
  const ensureDaemon = async () =>
    JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8'));

  try {
    // Direct /__oauth/init check for device sanitization + SSH auto-detection
    const initSsh = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/init',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken, bindingId: 'linear-oauth', mode: 'auto', headless: true })),
    });
    assert.equal(initSsh.status, 200);
    const sshData = JSON.parse(initSsh.body.toString('utf8'));
    assert.equal(sshData.flow, 'device');
    assert.equal(sshData.device_code, undefined);
    assert.equal(sshData.deviceCode, undefined);
    assert.equal(sshData.userCode.includes('\x1b'), false);
    assert.equal(sshData.userCode.includes('\x07'), false);
    assert.equal(sshData.userCode, 'ABCD-1234');
    assert.equal(sshData.verificationUriComplete, null);

    // runLogin under SSH_CONNECTION selects device flow without opening browser
    let browserOpened = false;
    const sshErr = [];
    const sshRun = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      env: { SSH_CONNECTION: '1.2.3.4 5555 5.6.7.8 22' },
      ensureDaemon,
      writeErr: (s) => sshErr.push(s),
      openBrowserImpl: async () => {
        browserOpened = true;
        return true;
      },
      udsRequestImpl: async (opts) => {
        if (opts.reqPath === '/__oauth/device/poll') {
          return {
            status: 200,
            headers: {},
            body: Buffer.from(JSON.stringify({ ok: true, status: 'authenticated', bindingId: 'linear-oauth', flow: 'device', hasRefreshToken: true })),
          };
        }
        return udsRequest(opts);
      },
    });
    assert.equal(browserOpened, false);
    assert.equal(sshRun.ok, true);
    assert.equal(sshRun.flow, 'device');
    assert.equal(sshErr.join('').includes('\x1b'), false);
  } finally {
    await proxy.close();
    fx.cleanup();
  }

  // 3 & 4. Poll sequence with injectable clock: early pending, authorization_pending, slow_down, 200, access_denied, expired_token
  const vault = createVaultResolver({ executors: { '1password': store.executor }, now: () => clock, state });
  const mgr = createOAuthManager({
    state,
    vaultResolver: vault,
    now: () => clock,
    fetchImpl: async (url) => {
      if (url === 'https://linear.app/oauth/device') {
        return new Response(
          JSON.stringify({
            device_code: 'dc_secret_987654321',
            user_code: 'WXYZ-5678',
            verification_uri: 'https://idp.example.com/activate',
            verification_uri_complete: 'https://idp.example.com/activate?code=WXYZ-5678',
            expires_in: 300,
            interval: 5,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return mockFetch(url);
    },
  });

  const initRes = await mgr.initFlow({ bindingId: 'linear-oauth', mode: 'device', headless: false });
  assert.equal(initRes.verificationUriComplete, 'https://idp.example.com/activate?code=WXYZ-5678');

  // Poll before nextPollAt -> 0 upstream calls
  tokenPolls = 0;
  const early = await mgr.pollDevice({ sessionId: initRes.sessionId });
  assert.deepEqual(early, { ok: true, status: 'pending', interval: 5, retryAfterMs: 5000 });
  assert.equal(tokenPolls, 0);

  // +5s -> authorization_pending -> interval stays 5
  clock += 5_000;
  devicePollResponses = [
    { status: 400, body: { error: 'authorization_pending' } },
    { status: 400, body: { error: 'slow_down' } },
    { status: 200, body: { access_token: 'at_device_secret_1234', refresh_token: 'rt_device_secret_1234', token_type: 'Bearer', expires_in: 3600 } },
  ];
  const p1 = await mgr.pollDevice({ sessionId: initRes.sessionId });
  assert.equal(p1.status, 'pending');
  assert.equal(p1.interval, 5);
  assert.equal(tokenPolls, 1);

  // +5s -> slow_down -> interval permanently 10
  clock += 5_000;
  const p2 = await mgr.pollDevice({ sessionId: initRes.sessionId });
  assert.equal(p2.status, 'pending');
  assert.equal(p2.interval, 10);
  assert.equal(tokenPolls, 2);

  // +6s -> still pending locally (0 upstream calls)
  clock += 6_000;
  const pEarlyAfterSlowDown = await mgr.pollDevice({ sessionId: initRes.sessionId });
  assert.equal(pEarlyAfterSlowDown.status, 'pending');
  assert.equal(tokenPolls, 2);

  // +4s (total +10s) -> 200 authenticated
  clock += 4_000;
  const p3 = await mgr.pollDevice({ sessionId: initRes.sessionId });
  assert.equal(p3.status, 'authenticated');
  assert.equal(p3.ok, true);
  assert.equal(tokenPolls, 3);
  assert.equal(JSON.stringify(p3).includes('at_device_secret_1234'), false);
  assert.equal(JSON.stringify(p3).includes('rt_device_secret_1234'), false);

  // Terminal access_denied (403) & expired_token (408)
  const sDenied = await mgr.initFlow({ bindingId: 'linear-oauth', mode: 'device', headless: false });
  clock += 5_000;
  devicePollResponses = [{ status: 400, body: { error: 'access_denied' } }];
  await assert.rejects(
    () => mgr.pollDevice({ sessionId: sDenied.sessionId }),
    (err) => err.status === 403 && err.code === 'oauth_authorization_denied',
  );

  const sExp = await mgr.initFlow({ bindingId: 'linear-oauth', mode: 'device', headless: false });
  clock += 5_000;
  devicePollResponses = [{ status: 400, body: { error: 'expired_token' } }];
  await assert.rejects(
    () => mgr.pollDevice({ sessionId: sExp.sessionId }),
    (err) => err.status === 408 && err.code === 'oauth_device_code_expired',
  );
});

// TC-15
test('TC-15 unconditional multi-origin verification & pre-flight negativeCache bypass', async () => {
  // 1 & 3. origin + tokenUrl multi-origin check and immediate remediation bypass
  const ghCfg = makeOAuthConfig(
    {
      authorizationUrl: 'https://github.com/login/oauth/authorize',
      tokenUrl: 'https://github.com/login/oauth/access_token',
    },
    { bindingId: 'gh-oauth', origin: 'https://api.github.com' },
  );
  const fx = makeTempFixture(ghCfg);
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'GH',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com' }],
    },
  });
  let tokenUrlCalls = 0;
  const state = validateHostsConfig(ghCfg);
  const vault = createVaultResolver({ executors: { '1password': store.executor }, state });
  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl: async () => {
      tokenUrlCalls++;
      return new Response('{}', { status: 200 });
    },
    idleTimeoutMs: 0,
  });
  await proxy.listen(fx.socketPath);
  const loginToken = fs.readFileSync(fx.loginTokenPath, 'utf8').trim();
  try {
    const cli = await runCli(['--socket', fx.socketPath, 'get', 'https://api.github.com/user']);
    assert.equal(cli.status, 1);
    const cliErr = JSON.parse(cli.stderr);
    assert.equal(cliErr.error, 'origin_mismatch');
    assert.equal(cliErr.remediation, 'Set custom field sap_allowed_origin="https://api.github.com, https://github.com" on the 1Password item.');

    const initFail = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/init',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken, bindingId: 'gh-oauth', mode: 'pkce', headless: false })),
    });
    assert.equal(initFail.status, 403);
    const initErr = JSON.parse(initFail.body.toString('utf8'));
    assert.equal(initErr.error, 'origin_mismatch');
    assert.equal(initErr.remediation, 'Set custom field sap_allowed_origin="https://api.github.com, https://github.com" on the 1Password item.');
    assert.equal(tokenUrlCalls, 0);

    // Update item in-place -> /__oauth/init succeeds immediately without waiting 30s negativeCache
    store.setItem('uuid-linear-1', {
      id: 'uuid-linear-1',
      title: 'GH',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.github.com, https://github.com' }],
    });
    const initOk = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__oauth/init',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ loginToken, bindingId: 'gh-oauth', mode: 'pkce', headless: false })),
    });
    assert.equal(initOk.status, 200);
    assert.equal(JSON.parse(initOk.body.toString('utf8')).ok, true);
  } finally {
    await proxy.close();
    fx.cleanup();
  }

  // 2. Public Device Grant binding with mismatched deviceAuthorizationUrl fails closed even without clientSecretField
  const devCfg = {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      'pub-dev': {
        origin: 'https://api.example.com',
        auth: {
          type: 'oauth',
          clientId: 'cid-pub',
          tokenUrl: 'https://api.example.com/oauth/token',
          deviceAuthorizationUrl: 'https://evil-device.example.com/device',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/'] }] },
      },
    },
    secrets: {
      'pub-dev': { ref: { vault: 'Work', itemId: 'uuid-pub' } },
    },
  };
  const devState = validateHostsConfig(devCfg);
  const devStore = createMockOpStore({
    'uuid-pub': {
      id: 'uuid-pub',
      title: 'Pub',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.example.com' }],
    },
  });
  const devVault = createVaultResolver({ executors: { '1password': devStore.executor }, state: devState });
  await assert.rejects(
    () => devVault.preflightOAuthBinding(devState.bindings['pub-dev']),
    (err) => err.status === 403 && err.code === 'origin_mismatch',
  );
});

// TC-16
test('TC-16 deadlock-free 2-tier singleflight rotation, 10-way concurrency, & shared-item bindings', async () => {
  let clock = 1_000_000;
  const cfg = {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      'oauth-a': {
        origin: 'https://api.svc.test',
        auth: {
          type: 'oauth',
          clientId: 'cid-a',
          authorizationUrl: 'https://api.svc.test/authorize',
          tokenUrl: 'https://api.svc.test/token',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
      'pat-other': {
        origin: 'https://api.pat.test',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    },
    secrets: {
      'oauth-a': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-oauth-a' } },
      'pat-other': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-pat' } },
    },
  };
  const state = validateHostsConfig(cfg);
  const store = createMockOpStore({
    'uuid-oauth-a': {
      id: 'uuid-oauth-a',
      title: 'OAuthA',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'oauth-a', {
            v: 1,
            access_token: 'at_initial_11111',
            refresh_token: 'rt_initial_11111',
            token_type: 'Bearer',
            issued_at: clock,
            expires_at: clock + 300_000,
          }),
        },
      ],
    },
    'uuid-pat': {
      id: 'uuid-pat',
      title: 'PAT',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.pat.test' },
        { label: 'token', type: 'CONCEALED', value: 'pat_secret_123456' },
      ],
    },
  });

  let tokenUrlCalls = 0;
  let tokenFetchInFlight = false;
  let patCompletedDuringTokenFetch = false;
  let refreshRound = 0;

  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async (url) => {
      assert.equal(url, 'https://api.svc.test/token');
      tokenUrlCalls++;
      refreshRound++;
      tokenFetchInFlight = true;
      await new Promise((r) => setTimeout(r, 50));
      tokenFetchInFlight = false;
      if (refreshRound === 1) {
        return new Response(
          JSON.stringify({
            access_token: 'at_rotated_22222',
            refresh_token: 'rt_rotated_22222',
            token_type: 'Bearer',
            expires_in: 300,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          access_token: 'at_rotated_33333',
          token_type: 'Bearer',
          expires_in: 300,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });

  // 1. Advance into leeway window (t + 250_000ms), fire 10 concurrent oauth-a + cold pat-other
  clock += 250_000;
  const oauthPromises = Array.from({ length: 10 }, () => vault.resolveCredentials(state.bindings['oauth-a']));
  const patPromise = (async () => {
    await new Promise((r) => setTimeout(r, 15));
    const res = await vault.resolveCredentials(state.bindings['pat-other']);
    if (tokenFetchInFlight) patCompletedDuringTokenFetch = true;
    return res;
  })();

  const results = await Promise.all([...oauthPromises, patPromise]);
  for (let i = 0; i < 10; i++) {
    assert.equal(results[i].accessToken, 'at_rotated_22222');
  }
  assert.equal(results[10].headerValue, 'Bearer pat_secret_123456');
  assert.equal(patCompletedDuringTokenFetch, true, 'authLocks must not be held across POST tokenUrl');
  assert.equal(tokenUrlCalls, 1);
  assert.equal(store.getEditCalls(), 1);

  // 2. Refresh 2 omits refresh_token -> preserves rt_rotated_22222
  clock += 250_000;
  const r2 = await vault.resolveCredentials(state.bindings['oauth-a']);
  assert.equal(r2.accessToken, 'at_rotated_33333');
  const persisted2 = JSON.parse(store.items.get('uuid-oauth-a').fields.find((f) => f.label === 'oauth_token').value);
  assert.equal(persisted2.refresh_token, 'rt_rotated_22222');

  // 3a. Shared vault item with same tokenField across svc-rest and svc-upload
  let sharedTokenCalls = 0;
  const sharedCfg = {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      'svc-rest': {
        origin: 'https://api.svc.test',
        auth: {
          type: 'oauth',
          clientId: 'cid-s',
          authorizationUrl: 'https://api.svc.test/authorize',
          tokenUrl: 'https://api.svc.test/token',
          tokenField: 'oauth_token',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
      'svc-upload': {
        origin: 'https://upload.svc.test',
        auth: {
          type: 'oauth',
          clientId: 'cid-s',
          authorizationUrl: 'https://api.svc.test/authorize',
          tokenUrl: 'https://api.svc.test/token',
          tokenField: 'oauth_token',
        },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    },
    secrets: {
      'svc-rest': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-shared' } },
      'svc-upload': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-shared' } },
    },
  };
  let sharedClock = 2_000_000;
  const sharedState = validateHostsConfig(sharedCfg);
  const sharedStore = createMockOpStore({
    'uuid-shared': {
      id: 'uuid-shared',
      title: 'Shared',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test, https://upload.svc.test' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(sharedState, 'svc-rest', {
            v: 1,
            access_token: 'at_shared_old_111',
            refresh_token: 'rt_shared_old_111',
            token_type: 'Bearer',
            issued_at: sharedClock,
            expires_at: sharedClock + 300_000,
          }),
        },
      ],
    },
  });
  const sharedVault = createVaultResolver({
    executors: { '1password': sharedStore.executor },
    now: () => sharedClock,
    state: sharedState,
    fetchImpl: async () => {
      sharedTokenCalls++;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(
        JSON.stringify({
          access_token: `at_shared_new_${sharedTokenCalls}_1234`,
          refresh_token: `rt_shared_new_${sharedTokenCalls}_1234`,
          token_type: 'Bearer',
          expires_in: 300,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  // Warm both caches, then expire -> concurrent refresh executes 1 POST tokenUrl and invalidates svc-upload
  await sharedVault.resolveCredentials(sharedState.bindings['svc-rest']);
  await sharedVault.resolveCredentials(sharedState.bindings['svc-upload']);
  sharedClock += 250_000;
  const [sr1, sr2] = await Promise.all([
    sharedVault.resolveCredentials(sharedState.bindings['svc-rest']),
    sharedVault.resolveCredentials(sharedState.bindings['svc-upload']),
  ]);
  assert.equal(sharedTokenCalls, 1);
  assert.equal(sr1.accessToken, 'at_shared_new_1_1234');
  assert.equal(sr2.accessToken, 'at_shared_new_1_1234');

  // 3b. Shared vault item with distinct tokenFields -> serialized so both fields survive
  const distinctCfg = {
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      'slot-a': {
        origin: 'https://api.svc.test',
        auth: { type: 'oauth', clientId: 'cid-a', authorizationUrl: 'https://api.svc.test/a', tokenUrl: 'https://api.svc.test/token', tokenField: 'oauth_token_a' },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
      'slot-b': {
        origin: 'https://api.svc.test',
        auth: { type: 'oauth', clientId: 'cid-b', authorizationUrl: 'https://api.svc.test/b', tokenUrl: 'https://api.svc.test/token', tokenField: 'oauth_token_b' },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    },
    secrets: {
      'slot-a': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-distinct' } },
      'slot-b': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-distinct' } },
    },
  };
  const distinctState = validateHostsConfig(distinctCfg);
  const distinctStore = createMockOpStore({
    'uuid-distinct': {
      id: 'uuid-distinct',
      title: 'Distinct',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test' },
        { label: 'oauth_token_a', type: 'CONCEALED', value: withCfg(distinctState, 'slot-a', { v: 1, access_token: 'at_a_old_111', refresh_token: 'rt_a_old_111', token_type: 'Bearer', issued_at: 1000, expires_at: 2000 }) },
        { label: 'oauth_token_b', type: 'CONCEALED', value: withCfg(distinctState, 'slot-b', { v: 1, access_token: 'at_b_old_111', refresh_token: 'rt_b_old_111', token_type: 'Bearer', issued_at: 1000, expires_at: 2000 }) },
      ],
    },
  });
  let distinctCount = 0;
  const distinctVault = createVaultResolver({
    executors: { '1password': distinctStore.executor },
    now: () => 5000,
    state: distinctState,
    fetchImpl: async () => {
      distinctCount++;
      const n = distinctCount;
      await new Promise((r) => setTimeout(r, 15));
      return new Response(
        JSON.stringify({ access_token: `at_slot_${n}_123456`, refresh_token: `rt_slot_${n}_123456`, token_type: 'Bearer', expires_in: 300 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  await Promise.all([
    distinctVault.resolveCredentials(distinctState.bindings['slot-a']),
    distinctVault.resolveCredentials(distinctState.bindings['slot-b']),
  ]);
  const finalDistinctFields = distinctStore.items.get('uuid-distinct').fields;
  assert.match(finalDistinctFields.find((f) => f.label === 'oauth_token_a').value, /at_slot_/);
  assert.match(finalDistinctFields.find((f) => f.label === 'oauth_token_b').value, /at_slot_/);
});

// TC-17
test('TC-17 unpersistedRotatedTokens recovery, scrubbing, /__health, shutdown warning, & sap login override', async () => {
  let clock = 1_000_000;
  const fx = makeTempFixture(makeOAuthConfig());
  const state = validateHostsConfig(makeOAuthConfig());
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'linear-oauth', {
            v: 1,
            access_token: 'at_v1_initial_12345',
            refresh_token: 'rt_v1_initial_12345',
            token_type: 'Bearer',
            issued_at: clock,
            expires_at: clock + 300_000,
          }),
        },
      ],
    },
  });

  let tokenCalls = 0;
  let seenUpstreamAuth = null;
  let nextRotation = { access_token: 'at_v2_unpersisted', refresh_token: 'rt_v2_unpersisted' };
  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async () => {
      tokenCalls++;
      return new Response(
        JSON.stringify({ ...nextRotation, token_type: 'Bearer', expires_in: 300 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath: fx.auditLogPath,
    fetchImpl: async (url, init) => {
      if (url === 'https://api.linear.app/v1/me') {
        seenUpstreamAuth = init.headers?.authorization;
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      throw new Error(`Unexpected URL ${url}`);
    },
    idleTimeoutMs: 0,
  });

  await proxy.listen(fx.socketPath);
  try {
    // 1. Trigger refresh while 1Password write fails
    clock += 250_000;
    store.setWriteFailure(new VaultError('op_failed', '1Password CLI is not signed in', 502));
    const failRes = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/v1/me',
      headers: { 'x-sap-origin': 'https://api.linear.app' },
    });
    assert.equal(failRes.status, 502);
    assert.equal(failRes.headers['x-skill-proxy-error'], '1');
    const failJson = JSON.parse(failRes.body.toString('utf8'));
    assert.equal(failJson.error, 'vault_write_failed');
    assert.match(failJson.remediation, /sap unlock/);

    // 2. /__health reports unpersistedOAuthCount: 1
    const h1 = JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8'));
    assert.equal(h1.unpersistedOAuthCount, 1);

    // 3. getAllActiveSecrets includes both unpersisted tokens
    const active = vault.getAllActiveSecrets();
    assert.ok(active.includes('at_v2_unpersisted'));
    assert.ok(active.includes('rt_v2_unpersisted'));

    // 4. Re-enable writes and call POST /__unlock -> flushes with 0 additional POST tokenUrl calls
    store.setWriteFailure(null);
    const tokenCallsBeforeUnlock = tokenCalls;
    const unlockRes = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/__unlock',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ['linear-oauth'] })),
    });
    assert.equal(unlockRes.status, 200);
    assert.equal(tokenCalls, tokenCallsBeforeUnlock);

    const h2 = JSON.parse((await udsRequest({ socketPath: fx.socketPath, method: 'GET', reqPath: '/__health' })).body.toString('utf8'));
    assert.equal(h2.unpersistedOAuthCount, 0);

    const getRes = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/v1/me',
      headers: { 'x-sap-origin': 'https://api.linear.app' },
    });
    assert.equal(getRes.status, 200);
    assert.equal(seenUpstreamAuth, 'Bearer at_v2_unpersisted');

    // 5. Stage unpersisted again, then storeOAuthTokens (sap login) clears it & retires old unpersisted tokens
    clock += 250_000;
    nextRotation = { access_token: 'at_v2b_unpersisted', refresh_token: 'rt_v2b_unpersisted' };
    store.setWriteFailure(new VaultError('op_failed', 'locked', 502));
    await assert.rejects(() => vault.resolveCredentials(state.bindings['linear-oauth']), { code: 'vault_write_failed' });
    assert.equal(vault.getUnpersistedCount(), 1);

    store.setWriteFailure(null);
    await vault.storeOAuthTokens(state.bindings['linear-oauth'], {
      v: 1,
      access_token: 'at_v3_login_12345',
      refresh_token: 'rt_v3_login_12345',
      token_type: 'Bearer',
      issued_at: clock,
      expires_at: clock + 300_000,
      scope: null,
    });
    assert.equal(vault.getUnpersistedCount(), 0);
    const persistedV3 = JSON.parse(store.items.get('uuid-linear-1').fields.find((f) => f.label === 'oauth_token').value);
    assert.equal(persistedV3.access_token, 'at_v3_login_12345');
    assert.ok(vault.getAllActiveSecrets().includes('at_v2b_unpersisted'));
    assert.ok(vault.getAllActiveSecrets().includes('rt_v2b_unpersisted'));
  } finally {
    await proxy.close();
    fx.cleanup();
  }

  // 6. Stage unpersisted on fresh server and close -> emits oauth_unpersisted_tokens_on_shutdown in audit.jsonl
  const fx2 = makeTempFixture(makeOAuthConfig());
  const store2 = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'linear-oauth', {
            v: 1,
            access_token: 'at_shut_old_12345',
            refresh_token: 'rt_shut_old_12345',
            token_type: 'Bearer',
            issued_at: 1000,
            expires_at: 2000,
          }),
        },
      ],
    },
  });
  store2.setWriteFailure(new VaultError('op_failed', 'locked', 502));
  const vault2 = createVaultResolver({
    executors: { '1password': store2.executor },
    now: () => 5000,
    state,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({ access_token: 'at_shut_unpersisted_999', refresh_token: 'rt_shut_unpersisted_999', token_type: 'Bearer', expires_in: 300 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  const proxy2 = createProxyServer({ state, vault: vault2, auditLogPath: fx2.auditLogPath, idleTimeoutMs: 0 });
  await proxy2.listen(fx2.socketPath);
  try {
    await assert.rejects(() => vault2.resolveCredentials(state.bindings['linear-oauth']), { code: 'vault_write_failed' });
  } finally {
    await proxy2.close();
  }
  const auditText = fs.readFileSync(fx2.auditLogPath, 'utf8');
  const shutEntry = auditText.trim().split('\n').map((l) => JSON.parse(l)).find((e) => e.errorCode === 'oauth_unpersisted_tokens_on_shutdown');
  assert.ok(shutEntry);
  assert.deepEqual(shutEntry.oauth.bindings, ['linear-oauth']);
  assert.equal(auditText.includes('at_shut_unpersisted_999'), false);
  assert.equal(auditText.includes('rt_shut_unpersisted_999'), false);
  fx2.cleanup();
});

// TC-18
test('TC-18 upstream 401 single auto-retry, confirm: "dialog" non-reprompt, & VaultError propagation', async () => {
  let clock = 1_000_000;
  const fx = makeTempFixture(
    makeOAuthConfig({}, {
      allow: [{ methods: ['POST'], paths: ['/graphql'], confirm: 'dialog', confirmTtlSeconds: 0 }],
    }),
  );
  const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'linear-oauth', {
            v: 1,
            access_token: 'at_stale_but_unexpired',
            refresh_token: 'rt_valid_123456',
            token_type: 'Bearer',
            issued_at: clock,
            expires_at: clock + 600_000,
          }),
        },
      ],
    },
  });

  let confirmCalls = 0;
  let tokenUrlCalls = 0;
  let tokenMode = 'succeed';
  let force401Always = false;
  const seenPayloads = [];

  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async (url) => {
      assert.equal(url, 'https://api.linear.app/oauth/token');
      tokenUrlCalls++;
      if (tokenMode === 'invalid_grant') {
        return new Response(JSON.stringify({ error: 'invalid_grant' }), {
          status: 400,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          access_token: 'at_fresh_after_401',
          refresh_token: 'rt_fresh_after_401',
          token_type: 'Bearer',
          expires_in: 600,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });

  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath: fx.auditLogPath,
    confirmImpl: async () => {
      confirmCalls++;
      return { outcome: 'allow', ttlInput: '0' };
    },
    fetchImpl: async (url, init) => {
      assert.equal(url, 'https://api.linear.app/graphql');
      const auth = init.headers?.authorization;
      const bodyStr = init.body ? Buffer.from(init.body).toString('utf8') : '';
      seenPayloads.push({ auth, bodyStr });
      if (force401Always || auth === 'Bearer at_stale_but_unexpired') {
        return new Response(JSON.stringify({ error: 'unauthorized' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ data: { ok: true } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
    idleTimeoutMs: 0,
  });

  await proxy.listen(fx.socketPath);
  try {
    // 1. Warm positiveCache with at_stale_but_unexpired
    const warmed = await vault.resolveCredentials(state.bindings['linear-oauth']);
    assert.equal(warmed.accessToken, 'at_stale_but_unexpired');

    // 2. POST /graphql -> confirm called once, refreshed once, body replayed, returns 200
    const reqBody = Buffer.from(JSON.stringify({ query: '{ viewer { id } }' }), 'utf8');
    const r1 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/graphql',
      headers: { 'x-sap-origin': 'https://api.linear.app', 'content-type': 'application/json' },
      body: reqBody,
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.body.toString('utf8'), JSON.stringify({ data: { ok: true } }));
    assert.equal(confirmCalls, 1);
    assert.equal(tokenUrlCalls, 1);
    assert.deepEqual(seenPayloads, [
      { auth: 'Bearer at_stale_but_unexpired', bodyStr: reqBody.toString('utf8') },
      { auth: 'Bearer at_fresh_after_401', bodyStr: reqBody.toString('utf8') },
    ]);

    // 3. Within 60s window (t + 5s), upstream returns 401 -> no second refresh, positiveCache evicted, caller gets 401
    clock += 5_000;
    force401Always = true;
    const r2 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/graphql',
      headers: { 'x-sap-origin': 'https://api.linear.app', 'content-type': 'application/json' },
      body: reqBody,
    });
    assert.equal(r2.status, 401);
    assert.equal(tokenUrlCalls, 1);

    // 4. Advance +61s -> upstream 401 triggers refresh -> invalid_grant -> 401 auth_required with x-skill-proxy-error: 1
    clock += 61_000;
    tokenMode = 'invalid_grant';
    const r3 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'POST',
      reqPath: '/graphql',
      headers: { 'x-sap-origin': 'https://api.linear.app', 'content-type': 'application/json' },
      body: reqBody,
    });
    assert.equal(r3.status, 401);
    assert.equal(r3.headers['x-skill-proxy-error'], '1');
    const err3 = JSON.parse(r3.body.toString('utf8'));
    assert.equal(err3.error, 'auth_required');
    assert.equal(err3.remediation, 'Run: sap login linear-oauth');
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// TC-19
test('TC-19 multi-encoding, formUrlEncodeComponent, quantum-shifted client_secret_basic, & retired-token scrubbing', async () => {
  const clientId = 'cid4'; // "cid4:" is 5 bytes -> 5 % 3 === 2 quantum shift
  const clientSecret = "cs val!*'()~999";
  const atOld = 'at_old_11111111';
  const rtOld = 'rt_old_11111111';
  const atNew = 'at_new_22222222';
  const rtNew = 'rt_new_22222222';

  let clock = 1_000_000;
  const fx = makeTempFixture(
    makeOAuthConfig({
      clientId,
      clientSecretField: 'client_secret',
      tokenEndpointAuthMethod: 'client_secret_basic',
    }),
  );
  const state = validateHostsConfig(JSON.parse(fs.readFileSync(fx.configPath, 'utf8')));
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app' },
        { label: 'client_secret', type: 'CONCEALED', value: clientSecret },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'linear-oauth', {
            v: 1,
            access_token: atOld,
            refresh_token: rtOld,
            token_type: 'Bearer',
            issued_at: clock,
            expires_at: clock + 300_000,
          }),
        },
      ],
    },
  });

  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          access_token: atNew,
          refresh_token: rtNew,
          token_type: 'Bearer',
          expires_in: 600,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });

  const basicForm = Buffer.from(`${formUrlEncodeComponent(clientId)}:${formUrlEncodeComponent(clientSecret)}`, 'utf8').toString('base64');
  const basicRaw = Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64');
  const formEncStarLower = formUrlEncodeComponent(clientSecret)
    .replaceAll('*', '%2A')
    .replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());

  const reflections = [
    atNew,
    Buffer.from(atNew, 'utf8').toString('base64'),
    Buffer.from(atNew, 'utf8').toString('base64url'),
    JSON.stringify(atNew).slice(1, -1),
    rtNew,
    formUrlEncodeComponent(rtNew),
    clientSecret,
    encodeURIComponent(clientSecret),
    formUrlEncodeComponent(clientSecret),
    formEncStarLower,
    basicForm,
    basicRaw,
    atOld,
    rtOld,
  ];
  const reflectedPayload = JSON.stringify({ leaks: reflections });
  const reflectedLoc = `https://evil.test/cb?leak=${reflections.join('|')}`;

  let mode = '200';
  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl: async () => {
      if (mode === '302') {
        return new Response(null, { status: 302, headers: { location: reflectedLoc } });
      }
      return new Response(reflectedPayload, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
    idleTimeoutMs: 0,
  });

  await proxy.listen(fx.socketPath);
  try {
    clock += 250_000;
    const r200 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/v1/me',
      headers: { 'x-sap-origin': 'https://api.linear.app' },
    });
    assert.equal(r200.status, 200);
    assert.equal(Number(r200.headers['content-length']), r200.body.length);
    const body200 = JSON.parse(r200.body.toString('utf8'));
    assert.equal(body200.leaks.length, reflections.length);
    for (const item of body200.leaks) {
      assert.equal(item, '[REDACTED]');
    }

    mode = '302';
    const r302 = await udsRequest({
      socketPath: fx.socketPath,
      method: 'GET',
      reqPath: '/v1/me',
      headers: { 'x-sap-origin': 'https://api.linear.app' },
    });
    assert.equal(r302.status, 302);
    for (const r of reflections) {
      assert.equal(r302.headers.location.includes(r), false, `Location leaked ${r}`);
    }
    assert.match(r302.headers.location, /\[REDACTED\]/);
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

// TC-20
test('TC-20 sap doctor (path_hygiene, --vault, --probe), <0.4.0 daemon guard, & bundle parity', async () => {
  const cfg = makeOAuthConfig({
    tokenUrl: 'https://auth.svc.test/token',
    deviceAuthorizationUrl: 'https://device.svc.test/code',
  }, { bindingId: 'svc-oauth', origin: 'https://api.svc.test' });
  const fx = makeTempFixture(cfg);
  // A real daemon always reports the hash of the file it loaded; doctor --vault refuses one that does not.
  const state = { ...validateHostsConfig(cfg), configHash: crypto.createHash('sha256').update(fs.readFileSync(fx.configPath)).digest('hex') };
  const mockProviders = mockProvidersWithOp();

  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'SVC',
      fields: [{ label: 'sap_allowed_origin', value: 'https://api.svc.test, https://auth.svc.test, https://device.svc.test' }],
    },
  });
  let tokenUrlCalls = 0;
  let clock = 1_000_000;
  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async () => {
      tokenUrlCalls++;
      return new Response('{}', { status: 200 });
    },
  });
  const proxy = createProxyServer({ state, vault, idleTimeoutMs: 0 });
  await proxy.listen(fx.socketPath);

  try {
    // 1. path_hygiene on login.token: bad mode (keeping inode intact for clean unlink on proxy.close())
    fs.chmodSync(fx.loginTokenPath, 0o644);
    const badModeDoc = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders });
    const badModeHyg = badModeDoc.checks.find((c) => c.name === 'path_hygiene');
    assert.equal(badModeHyg.ok, false);
    assert.match(badModeHyg.error, /mode 0600/);
    fs.chmodSync(fx.loginTokenPath, 0o600);

    // 2a. --vault unauthenticated OAuth binding -> auth_required, 0 writes
    const vUnauth = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders, vault: true });
    assert.equal(vUnauth.ok, false);
    const vl1 = vUnauth.checks.find((c) => c.name === 'vault_lint');
    assert.equal(vl1.ok, false);
    assert.equal(vl1.detail['svc-oauth'].error, 'auth_required');
    assert.equal(vl1.detail['svc-oauth'].remediation, 'Run: sap login svc-oauth');
    assert.equal(vl1.detail['svc-oauth'].originSource, 'sap_allowed_origin');
    assert.equal(store.getEditCalls(), 0);

    // 2b. --vault authenticated unexpired
    store.setItem('uuid-linear-1', {
      id: 'uuid-linear-1',
      title: 'SVC',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test, https://auth.svc.test, https://device.svc.test' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'svc-oauth', {
            v: 1,
            access_token: 'at_doc_valid_12345',
            refresh_token: 'rt_doc_valid_12345',
            token_type: 'Bearer',
            issued_at: clock,
            expires_at: clock + 300_000,
          }),
        },
      ],
    });
    const vAuth = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders, vault: true });
    assert.equal(vAuth.ok, true);
    assert.equal(vAuth.checks.find((c) => c.name === 'vault_lint').detail['svc-oauth'].oauthStatus, 'authenticated');

    // 2c. --vault expired with valid refresh_token -> refreshable without calling tokenUrl or mutating vault
    clock += 290_000;
    const vRef = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders, vault: true });
    assert.equal(vRef.ok, true);
    assert.equal(vRef.checks.find((c) => c.name === 'vault_lint').detail['svc-oauth'].oauthStatus, 'refreshable');
    assert.equal(tokenUrlCalls, 0);
    assert.equal(store.getEditCalls(), 0);

    // 2d. --vault PASSKEY item -> op_unsafe_item_template
    store.setItem('uuid-linear-1', {
      id: 'uuid-linear-1',
      title: 'SVC',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test, https://auth.svc.test, https://device.svc.test' },
        { type: 'PASSKEY', label: 'passkey', value: 'pk' },
      ],
    });
    const vPk = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders, vault: true });
    assert.equal(vPk.ok, false);
    assert.equal(vPk.checks.find((c) => c.name === 'vault_lint').detail['svc-oauth'].error, 'op_unsafe_item_template');

    // 3. --probe checks all 3 unique origins with HEAD and undefined headers
    const probed = [];
    const probeDoc = await runDoctorChecks({
      socketPath: fx.socketPath,
      configPath: fx.configPath,
      providers: mockProviders,
      probe: true,
      fetchImpl: async (url, init) => {
        probed.push({ url, method: init.method, headers: init.headers });
        return new Response(null, { status: 200 });
      },
    });
    assert.equal(probeDoc.ok, true);
    assert.deepEqual(probed, [
      { url: 'https://api.svc.test/', method: 'HEAD', headers: undefined },
      { url: 'https://auth.svc.test/', method: 'HEAD', headers: undefined },
      { url: 'https://device.svc.test/', method: 'HEAD', headers: undefined },
    ]);
  } finally {
    await proxy.close();
  }

  // 1b. After proxy.close(), path_hygiene reports loginToken: 'not_created_yet'; symlinked login.token fails
  const stoppedDoc = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders });
  const stoppedHyg = stoppedDoc.checks.find((c) => c.name === 'path_hygiene');
  assert.equal(stoppedHyg.ok, true);
  assert.equal(stoppedHyg.detail.loginToken, 'not_created_yet');

  fs.symlinkSync(fx.configPath, fx.loginTokenPath);
  const symDoc = await runDoctorChecks({ socketPath: fx.socketPath, configPath: fx.configPath, providers: mockProviders });
  assert.equal(symDoc.checks.find((c) => c.name === 'path_hygiene').ok, false);
  fs.unlinkSync(fx.loginTokenPath);

  // 4. Un-upgradable < 0.4.0 daemon guard
  const oldProxy = createProxyServer({ state, version: '0.3.0', idleTimeoutMs: 0 });
  await oldProxy.listen(fx.socketPath);
  try {
    const oldRes = await runLogin('svc-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      env: {},
      ensureDaemon: async () => ({ ok: true, version: '0.3.0', protocolVersion: 1 }),
      writeErr: () => {},
    });
    assert.equal(oldRes.ok, false);
    assert.equal(oldRes.error, 'daemon_upgrade_required');
    assert.match(oldRes.reason, /requires >= 0\.4\.0/);
  } finally {
    await oldProxy.close();
    fx.cleanup();
  }

  // 5. Version & bundle parity checks
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(SAP_VERSION, pkg.version);
  const bundlePath = path.join(ROOT, 'dist', 'sap.mjs');
  const shaPath = path.join(ROOT, 'dist', 'sap.mjs.sha256');
  if (fs.existsSync(bundlePath)) {
    const bundleSrc = fs.readFileSync(bundlePath, 'utf8');
    assert.equal(bundleSrc.includes('createRequire'), false);
    assert.equal(/\bimport\s*\(/.test(bundleSrc), false);
    assert.ok(fs.existsSync(shaPath));
  }
});

// TC-21
test('TC-21 review hardening: upstream error_description sanitization, device poll error/cancel, headless PKCE, and URL traversal', async () => {
  // 1. defaultOpenBrowser uses router.mjs canonical validator (rejects .. and \)
  await assert.rejects(
    () => defaultOpenBrowser('https://linear.app/oauth/../authorize'),
    /must not contain/,
  );
  await assert.rejects(
    () => defaultOpenBrowser('https://linear.app/oauth\\authorize'),
    /must not contain/,
  );

  // 2. Upstream error_description with ANSI escapes & >256 chars is scrubbed and sanitized/truncated
  const cfg = makeOAuthConfig({
    authorizationUrl: 'https://linear.app/oauth/authorize',
    tokenUrl: 'https://api.linear.app/oauth/token',
    deviceAuthorizationUrl: 'https://linear.app/oauth/device',
    clientSecretField: 'client_secret',
    tokenEndpointAuthMethod: 'client_secret_post',
  });
  const state = validateHostsConfig(cfg);
  const store = createMockOpStore({
    'uuid-linear-1': {
      id: 'uuid-linear-1',
      title: 'Linear',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.linear.app, https://linear.app' },
        { label: 'client_secret', type: 'CONCEALED', value: 'super_secret_client_value' },
      ],
    },
  });
  const vault = createVaultResolver({ executors: { '1password': store.executor }, state });
  const noisyDesc = `\x1b[31mBOOM super_secret_client_value\x1b[0m ${'A'.repeat(400)}`;
  let clock = 10_000;
  const mgr = createOAuthManager({
    state,
    vaultResolver: vault,
    now: () => clock,
    fetchImpl: async () =>
      new Response(JSON.stringify({ error: 'server_error', error_description: noisyDesc }), {
        status: 500,
        headers: { 'content-type': 'application/json' },
      }),
  });

  await assert.rejects(
    () => mgr.initFlow({ bindingId: 'linear-oauth', mode: 'device' }),
    (err) => {
      assert.equal(err.code, 'oauth_device_authorization_failed');
      assert.equal(err.message.includes('\x1b'), false);
      assert.equal(err.message.includes('super_secret_client_value'), false);
      assert.ok(err.message.includes('[REDACTED]'));
      assert.ok(err.message.length <= 320);
      return true;
    },
  );

  // 3. evictExpired clears expired sessions from pendingSessions
  await mgr.startPkce({ bindingId: 'linear-oauth', port: 43210 });
  assert.equal(mgr.getPendingCount(), 1);
  clock += 121_000;
  mgr.evictExpired();
  assert.equal(mgr.getPendingCount(), 0);

  // 4. runLogin catches UDS transport errors on /__oauth/init cleanly
  const fx = makeTempFixture(cfg);
  const proxy = createProxyServer({ state, vault, idleTimeoutMs: 0 });
  await proxy.listen(fx.socketPath);
  try {
    const initErrRes = await runLogin('linear-oauth', {
      socketPath: fx.socketPath,
      isInteractive: true,
      env: {},
      ensureDaemon: async () => ({ ok: true, version: '0.4.0', protocolVersion: 1 }),
      udsRequestImpl: async () => {
        throw new Error('ECONNRESET simulated');
      },
      writeErr: () => {},
    });
    assert.equal(initErrRes.ok, false);
    assert.equal(initErrRes.error, 'oauth_request_failed');
    assert.match(initErrRes.reason, /ECONNRESET simulated/);

    // 5. runLogin respects explicit headless: true in PKCE-only flow (never calls openBrowserImpl)
    let browserOpened = false;
    const pkceOnlyCfg = makeOAuthConfig({
      authorizationUrl: 'https://linear.app/oauth/authorize',
      tokenUrl: 'https://api.linear.app/oauth/token',
      deviceAuthorizationUrl: undefined,
    });
    delete pkceOnlyCfg.bindings['linear-oauth'].auth.deviceAuthorizationUrl;
    const pkceState = validateHostsConfig(pkceOnlyCfg);
    const pkceProxy = createProxyServer({ state: pkceState, vault, idleTimeoutMs: 0 });
    const fx2 = makeTempFixture(pkceOnlyCfg);
    await pkceProxy.listen(fx2.socketPath);
    try {
      const headlessRes = await runLogin('linear-oauth', {
        socketPath: fx2.socketPath,
        isInteractive: true,
        headless: true,
        env: {},
        timeoutMs: 120,
        ensureDaemon: async () => ({ ok: true, version: '0.4.0', protocolVersion: 1 }),
        openBrowserImpl: async () => {
          browserOpened = true;
          return true;
        },
        writeErr: () => {},
        registerSignalHandlers: false,
      });
      assert.equal(headlessRes.ok, false);
      assert.equal(headlessRes.error, 'oauth_login_timeout');
      assert.equal(browserOpened, false);
    } finally {
      await pkceProxy.close();
      fx2.cleanup();
    }
  } finally {
    await proxy.close();
    fx.cleanup();
  }
});

test('ADR-0009: stored OAuth bundles are bound to their issuing auth config', async () => {
  const clock = 1_000_000;
  const bundle = { v: 1, access_token: 'at_bound_123456', refresh_token: 'rt_bound_123456', token_type: 'Bearer', issued_at: clock, expires_at: clock + 300_000 };
  const oldState = validateHostsConfig(makeOAuthConfig());
  const newState = validateHostsConfig(makeOAuthConfig({ scopes: ['read', 'write'] }));
  const sharedOriginState = validateHostsConfig(makeOAuthConfig({}, { origin: 'https://other.linear.app' }));
  const resolve = async (state, raw) => {
    const store = createMockOpStore({
      'uuid-linear-1': {
        id: 'uuid-linear-1',
        title: 'Linear',
        fields: [
          { label: 'sap_allowed_origin', value: getRequiredOriginsForBinding(state.bindings['linear-oauth']).join(' ') },
          { label: 'oauth_token', type: 'CONCEALED', value: raw },
        ],
      },
    });
    let tokenCalls = 0;
    const vault = createVaultResolver({
      executors: { '1password': store.executor },
      now: () => clock,
      state,
      fetchImpl: async () => { tokenCalls++; throw new Error('token endpoint must not be called'); },
    });
    try {
      return await vault.resolveCredentials(state.bindings['linear-oauth']);
    } finally {
      assert.equal(tokenCalls, 0);
    }
  };

  const ok = await resolve(oldState, withCfg(oldState, 'linear-oauth', bundle));
  assert.equal(ok.accessToken, 'at_bound_123456');
  // A different origin sharing the same issuing config keeps working (shared token slots).
  const shared = await resolve(sharedOriginState, withCfg(oldState, 'linear-oauth', bundle));
  assert.equal(shared.accessToken, 'at_bound_123456');

  for (const raw of [JSON.stringify(bundle), withCfg(oldState, 'linear-oauth', bundle)]) {
    await assert.rejects(() => resolve(newState, raw), (err) => {
      assert.equal(err.code, 'auth_required');
      assert.equal(err.remediation, 'Run: sap login linear-oauth');
      assert.ok(!String(err.message).includes('at_bound'));
      return true;
    });
  }
});

test('ADR-0009: a pending rotated bundle keeps its issuing cfg when another binding on the same slot flushes it', async () => {
  const clock = 1_000_000;
  const auth = (clientId) => ({
    type: 'oauth',
    clientId,
    authorizationUrl: 'https://api.svc.test/authorize',
    tokenUrl: 'https://api.svc.test/token',
  });
  const state = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      'svc-a': { origin: 'https://api.svc.test', auth: auth('cid-a'), policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] } },
      'svc-b': { origin: 'https://api.svc.test', auth: auth('cid-b'), policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] } },
    },
    secrets: {
      'svc-a': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-shared' } },
      'svc-b': { ttlSeconds: 600, ref: { vault: 'Work', itemId: 'uuid-shared' } },
    },
  });
  const store = createMockOpStore({
    'uuid-shared': {
      id: 'uuid-shared',
      title: 'Shared',
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.svc.test' },
        {
          label: 'oauth_token',
          type: 'CONCEALED',
          value: withCfg(state, 'svc-a', {
            v: 1, access_token: 'at_old_a_1234567', refresh_token: 'rt_old_a_1234567', token_type: 'Bearer', issued_at: clock - 3_600_000, expires_at: clock + 1_000,
          }),
        },
      ],
    },
  });
  const vault = createVaultResolver({
    executors: { '1password': store.executor },
    now: () => clock,
    state,
    fetchImpl: async () => new Response(
      JSON.stringify({ access_token: 'at_new_a_7654321', refresh_token: 'rt_new_a_7654321', token_type: 'Bearer', expires_in: 3600 }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    ),
  });

  store.setWriteFailure(new Error('vault locked'));
  await assert.rejects(() => vault.resolveCredentials(state.bindings['svc-a']), { code: 'vault_write_failed' });
  store.setWriteFailure(null);

  // svc-b flushes svc-a's pending rotation: the stamp must stay svc-a's, so svc-b cannot adopt those tokens.
  await assert.rejects(() => vault.resolveCredentials(state.bindings['svc-b']), (err) => {
    assert.equal(err.code, 'auth_required');
    assert.equal(err.remediation, 'Run: sap login svc-b');
    return true;
  });
  const stored = JSON.parse(store.items.get('uuid-shared').fields.find((f) => f.label === 'oauth_token').value);
  assert.equal(stored.access_token, 'at_new_a_7654321');
  assert.equal(stored.cfg, oauthConfigFingerprint(state.bindings['svc-a']));
});
