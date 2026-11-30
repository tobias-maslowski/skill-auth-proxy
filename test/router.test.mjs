import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodePcharSegment,
  routeRequest,
  validateHostsConfig,
} from '../src/proxy/router.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';

const GH_HDR = { 'x-sap-origin': 'https://api.github.com' };

function makeState(extraBindings = {}, extraSecrets = {}) {
  return validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: {
          allow: [
            { methods: ['GET'], paths: ['/user', '/users/**', '/repos/*/**', '/items/*'] },
            { methods: ['POST'], paths: ['/repos/*/*/issues/*/comments', '/items/*'] },
          ],
          deny: ['/gists/**', '/repos/*/*/secret', '/repos/*/*/pulls/*/merge'],
          allowHeaders: ['X-GitHub-Api-Version'],
          allowQueryParams: ['per_page', 'page', 'state'],
        },
      },
      api: {
        origin: 'https://api.example.com',
        auth: { type: 'header', headerName: 'X-API-Key', field: 'credential' },
        policy: {
          allow: [{ methods: ['GET'], paths: ['/v1/**'] }],
        },
      },
      ...extraBindings,
    },
    secrets: {
      gh: { ref: { vault: 'Private', itemId: 'GitHub-PAT' } },
      api: { ref: { vault: 'Private', itemId: 'Example-Key' } },
      ...extraSecrets,
    },
  });
}

test('rejects URL traversal, parser-differential, and control-char attacks', () => {
  const state = makeState();
  const badTargets = [
    '/.%09./gists',
    '/%2e%2E/gists',
    '/repos/a/..\\..\\gists',
    '/repos/..;/gists',
    '/repos/a/%2f/b',
    '/repos/a/%5c/b',
    '/repos/a/%252e%252e/b',
    '/repos/a/%00b/c',
    '/repos/a/%7f/c',
    '/repos/a/%C2%85/c',
    '/repos/a/%E2%80%A8/c',
    '/repos/a/b/pulls/1/merge%E2%80%8B',
    '/repos/a/b/%E2%80%AEegrem',
    '/repos/a/%EF%BB%BFb',
    '/repos/a//b',
    '/user//',
    '//evil.com/user',
    'http://evil.com/user',
    'https://api.github.com/user',
    '/user#frag',
    '/user#',
  ];

  for (const url of badTargets) {
    const res = routeRequest({ method: 'GET', url, headers: GH_HDR }, state);
    assert.equal(res.ok, false, `Expected rejection for ${url}`);
    assert.equal(res.status, 400, `Expected 400 for ${url}, got ${res.status}`);
  }
});

test('enforces X-SAP-Origin, X-SAP-Binding, unknown host, and 409 ambiguous_binding', () => {
  const state = makeState(
    {
      'gh-work': {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
    { 'gh-work': { ref: { vault: 'Work', itemId: 'GitHub-Work-PAT' } } },
  );

  // Missing X-SAP-Origin -> 400
  const missing = routeRequest({ method: 'GET', url: '/user', headers: {} }, state);
  assert.equal(missing.status, 400);
  assert.equal(missing.error, 'missing_origin');

  // Invalid X-SAP-Origin -> 400
  const badOrigin = routeRequest({ method: 'GET', url: '/user', headers: { 'x-sap-origin': 'http://api.github.com' } }, state);
  assert.equal(badOrigin.status, 400);
  assert.equal(badOrigin.error, 'invalid_origin');

  // Unconfigured origin -> 404
  const unknown = routeRequest({ method: 'GET', url: '/user', headers: { 'x-sap-origin': 'https://unknown.example' } }, state);
  assert.equal(unknown.status, 404);
  assert.equal(unknown.error, 'host_not_configured');

  // Multiple bindings sharing origin without X-SAP-Binding -> 409 ambiguous_binding
  const ambig = routeRequest({ method: 'GET', url: '/user', headers: GH_HDR }, state);
  assert.equal(ambig.status, 409);
  assert.equal(ambig.error, 'ambiguous_binding');
  assert.deepEqual(ambig.candidates, ['gh', 'gh-work']);

  // Empty X-SAP-Binding -> 400 invalid_binding (must NOT fall back)
  const emptyB = routeRequest({ method: 'GET', url: '/user', headers: { ...GH_HDR, 'x-sap-binding': '' } }, state);
  assert.equal(emptyB.status, 400);
  assert.equal(emptyB.error, 'invalid_binding');

  // Prototype property binding name ("toString") -> 404 unknown_binding
  const protoB = routeRequest({ method: 'GET', url: '/user', headers: { ...GH_HDR, 'x-sap-binding': 'toString' } }, state);
  assert.equal(protoB.status, 404);
  assert.equal(protoB.error, 'unknown_binding');

  // Binding origin mismatch -> 400 origin_mismatch
  const mismatch = routeRequest({ method: 'GET', url: '/v1/ping', headers: { ...GH_HDR, 'x-sap-binding': 'api' } }, state);
  assert.equal(mismatch.status, 400);
  assert.equal(mismatch.error, 'origin_mismatch');

  // Explicit X-SAP-Binding resolves cleanly
  const ok = routeRequest({ method: 'GET', url: '/user', headers: { ...GH_HDR, 'x-sap-binding': 'gh-work' } }, state);
  assert.equal(ok.ok, true);
  assert.equal(ok.binding.id, 'gh-work');
  assert.equal(ok.upstreamUrl, 'https://api.github.com/user');
});

test('enforces deny rules independent of trailing slash and full-path matching', () => {
  const state = makeState();
  for (const url of ['/gists', '/gists/', '/gists/123', '/gists/123/']) {
    const res = routeRequest({ method: 'GET', url, headers: GH_HDR }, state);
    assert.equal(res.ok, false, `Expected deny for ${url}`);
    assert.equal(res.status, 403);
  }
  for (const url of ['/repos/org/repo/secret', '/repos/org/repo/secret/', '/repos/org/repo/SECRET', '/repos/a/b/pulls/1/MERGE']) {
    const res = routeRequest({ method: 'GET', url, headers: GH_HDR }, state);
    assert.equal(res.ok, false, `Expected deny for ${url}`);
    assert.equal(res.status, 403);
  }
  // Policy allow remains exact-case
  const upperAllow = routeRequest({ method: 'GET', url: '/USER', headers: GH_HDR }, state);
  assert.equal(upperAllow.ok, false);
  assert.equal(upperAllow.status, 403);

  // Query keys reject \p{Cf} (zero-width/bidi), while query values allow ZWNJ/ZWJ
  const badQKey = routeRequest({ method: 'GET', url: '/user?per%E2%80%8B_page=1', headers: GH_HDR }, state);
  assert.equal(badQKey.ok, false);
  assert.equal(badQKey.status, 400);
  const okZwjVal = routeRequest({ method: 'GET', url: '/user?state=ok%E2%80%8D%E2%80%8C', headers: GH_HDR }, state);
  assert.equal(okZwjVal.ok, true);
  const okV1 = routeRequest({ method: 'GET', url: '/v1/ping', headers: { 'x-sap-origin': 'https://api.example.com' } }, state);
  assert.equal(okV1.ok, true);
  assert.equal(okV1.upstreamUrl, 'https://api.example.com/v1/ping');

  const denyV2 = routeRequest({ method: 'GET', url: '/v2/ping', headers: { 'x-sap-origin': 'https://api.example.com' } }, state);
  assert.equal(denyV2.ok, false);
  assert.equal(denyV2.status, 403);
});

test('preserves RFC 3986 :customVerb and @ segments while encoding unsafe bytes', () => {
  const state = makeState();
  const res = routeRequest({ method: 'POST', url: '/items/doc123:archive', headers: GH_HDR }, state);
  assert.equal(res.ok, true);
  assert.equal(res.upstreamUrl, 'https://api.github.com/items/doc123:archive');

  const resAt = routeRequest({ method: 'GET', url: '/users/@octocat', headers: GH_HDR }, state);
  assert.equal(resAt.ok, true);
  assert.equal(resAt.upstreamUrl, 'https://api.github.com/users/@octocat');

  assert.equal(encodePcharSegment('a:b@c d'), 'a:b@c%20d');
});

test('enforces closed methods and rejects GET/HEAD with body', () => {
  const state = makeState();
  for (const method of ['OPTIONS', 'TRACE', 'CONNECT', 'PROPFIND']) {
    const res = routeRequest({ method, url: '/user', headers: GH_HDR }, state);
    assert.equal(res.ok, false);
    assert.equal(res.status, 405);
  }
  for (const method of ['GET', 'HEAD']) {
    const res = routeRequest({ method, url: '/user', headers: GH_HDR, hasBody: true }, state);
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }
});

test('strips smuggling and x-sap-* headers and rejects smuggling query params (%5fmethod)', () => {
  const state = makeState();
  const res = routeRequest(
    {
      method: 'GET',
      url: '/user?per_page=10',
      headers: {
        ...GH_HDR,
        'x-sap-binding': 'gh',
        'x-sap-extra': 'must-not-forward',
        accept: 'application/json',
        'x-github-api-version': '2022-11-28',
        authorization: 'Bearer evil',
        cookie: 'session=bad',
        'x-original-url': '/admin',
        'x-rewrite-url': '/admin',
        'x-http-method-override': 'DELETE',
        'x-forwarded-for': '127.0.0.1',
        'proxy-authorization': 'Basic abc',
        forwarded: 'for=1.2.3.4',
        'x-random-header': 'drop-me',
      },
    },
    state,
  );
  assert.equal(res.ok, true);
  assert.equal(Object.getPrototypeOf(res.forwardHeaders), null);
  assert.deepEqual({ ...res.forwardHeaders }, {
    accept: 'application/json',
    'x-github-api-version': '2022-11-28',
  });

  const qSmuggle = routeRequest({ method: 'GET', url: '/user?%5fmethod=DELETE', headers: GH_HDR }, state);
  assert.equal(qSmuggle.ok, false);
  assert.equal(qSmuggle.status, 400);
  assert.equal(qSmuggle.error, 'forbidden_query_param');

  const qDenied = routeRequest({ method: 'GET', url: '/user?foo=bar', headers: GH_HDR }, state);
  assert.equal(qDenied.ok, false);
  assert.equal(qDenied.status, 403);
});

test('rejects legacy v0.1 & v0.1.1 keys, bad binding IDs, and malformed policy paths', () => {
  const providers = { '1password': { account: 'my.1password.com' } };
  const baseBinding = {
    origin: 'https://api.github.com',
    auth: { type: 'bearer', field: 'token' },
    policy: { allow: [] },
  };
  const secrets = { gh: { ref: { vault: 'Private', itemId: 'item' } } };

  // v0.1 -> v0.1.1 guards
  assert.throws(
    () => validateHostsConfig({ providers, routeSources: [], bindings: {} }),
    /routeSources was removed/,
  );
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, basePath: '/v1' } } }),
    /basePath was removed/,
  );
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, ceiling: { allow: [] } } } }),
    /renamed to bindings\.gh\.policy/,
  );
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, default: true } } }),
    /default is not supported/,
  );

  // v0.1.1 -> v0.1.2 migration guards (with and without top-level op)
  assert.throws(
    () => validateHostsConfig({ op: { account: 'my.1password.com' }, bindings: {} }),
    /replaced by "providers\.1password" in v0\.1\.2/,
  );
  assert.throws(
    () =>
      validateHostsConfig({
        bindings: {
          gh: {
            origin: 'https://api.github.com',
            account: 'my.1password.com',
            vault: 'Private',
            itemId: 'item',
            auth: { type: 'bearer', field: 'token' },
            policy: { allow: [] },
          },
        },
      }),
    /requires non-empty providers object/,
  );

  // v0.1.2 -> v0.6 (ADR-0009) guards: secret material moved out of bindings into top-level secrets.<id>
  for (const legacyKey of ['vault', 'itemId', 'account']) {
    assert.throws(
      () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, [legacyKey]: 'x' } }, secrets }),
      new RegExp(`bindings\\.gh\\.${legacyKey} moved to secrets\\.gh\\.ref\\.${legacyKey} in v0\\.6`),
    );
  }
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, provider: '1password' } }, secrets }),
    /bindings\.gh\.provider moved to secrets\.gh\.provider in v0\.6/,
  );
  assert.throws(
    () =>
      validateHostsConfig({
        providers,
        bindings: { gh: { ...baseBinding, secret: { vault: 'Private', itemId: 'item' } } },
      }),
    /bindings\.gh\.secret moved to top-level secrets\.gh in v0\.6/,
  );
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: { ...baseBinding, secretTtlSeconds: 600 } }, secrets }),
    /bindings\.gh\.secretTtlSeconds moved to secrets\.gh\.ttlSeconds in v0\.6/,
  );
  assert.throws(
    () => validateHostsConfig({ providers, bindings: { gh: baseBinding } }),
    (err) => err.code === 'secret_mapping_missing' && /bindings\.gh has no secret mapping/.test(err.message),
  );
  assert.throws(
    () =>
      validateHostsConfig({
        providers,
        bindings: { gh: baseBinding },
        secrets: { gh: { ref: { provider: '1password', vault: 'Private', itemId: 'item' } } },
      }),
    /secrets\.gh\.ref contains unknown key "provider"/,
  );
  assert.throws(() => validateHostsConfig({ providers: {}, bindings: {} }), /at least one provider/);

  assert.throws(
    () => validateHostsConfig({ providers, bindings: { '-bad': baseBinding } }),
    /Invalid binding id/,
  );

  // Malformed deny/allow path patterns must fail closed
  for (const badPath of [
    'https://api.github.com/gists/**', '/gists?all=1', '/gists#frag', '/a//b', '/a/../b',
    'no-leading-slash', '/a\\b', '/a%2fb', '/a;b', '/a\x00b',
  ]) {
    assert.throws(
      () =>
        validateHostsConfig({
          providers,
          bindings: { gh: { ...baseBinding, policy: { allow: [], deny: [badPath] } } },
          secrets,
        }),
      /invalid path pattern/,
      `Expected rejection for deny path: ${badPath}`,
    );
    assert.throws(
      () =>
        validateHostsConfig({
          providers,
          bindings: { gh: { ...baseBinding, policy: { allow: [{ methods: ['GET'], paths: [badPath] }] } } },
          secrets,
        }),
      /invalid path pattern/,
      `Expected rejection for allow path: ${badPath}`,
    );
  }

  // Non-string basic/header auth fields must fail closed at config load
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: { gh: { ...baseBinding, auth: { type: 'basic', usernameField: 123, passwordField: 'pw' } } },
      secrets,
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: { gh: { ...baseBinding, auth: { type: 'header', headerName: 'X-Key', field: 'tok', prefix: {} } } },
      secrets,
    }),
  );
});

test('enforces single-provider defaulting, multi-provider ambiguity, null/empty guards, and prototype/unknown-key rejection', () => {
  // Single provider defaults unambiguously + empty providers.1password: {} works with per-binding secret.account
  const singleState = validateHostsConfig({
    providers: { '1password': {} },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
    secrets: {
      gh: { ref: { account: 'my.1password.com', vault: 'Private', itemId: 'GitHub-PAT' } },
    },
  });
  assert.equal(singleState.bindings.gh.secret.provider, '1password');
  assert.equal(singleState.bindings.gh.secret.account, 'my.1password.com');

  // secret.provider: "" or null must NOT silently fall back to sole provider
  for (const badProvider of ['', null, 123]) {
    assert.throws(
      () =>
        validateHostsConfig({
          providers: { '1password': { account: 'my.1password.com' } },
          bindings: {
            gh: {
              origin: 'https://api.github.com',
              auth: { type: 'bearer', field: 'token' },
              policy: { allow: [] },
            },
          },
          secrets: {
            gh: { provider: badProvider, ref: { vault: 'Private', itemId: 'GitHub-PAT' } },
          },
        }),
      /secrets\.gh\.provider must be a non-empty string/,
    );
  }

  // secret.account: null must NOT fall back via ?? to providers.1password.account
  assert.throws(
    () =>
      validateHostsConfig({
        providers: { '1password': { account: 'my.1password.com' } },
        bindings: {
          gh: {
            origin: 'https://api.github.com',
            auth: { type: 'bearer', field: 'token' },
            policy: { allow: [] },
          },
        },
        secrets: {
          gh: { ref: { account: null, vault: 'Private', itemId: 'GitHub-PAT' } },
        },
      }),
    /Invalid secrets\.gh\.ref\.account/,
  );

  // Unknown keys / typos in providers.1password and bindings.<id>.secret fail closed
  assert.throws(
    () => validateHostsConfig({ providers: { '1password': { accountt: 'typo' } }, bindings: {} }),
    /unknown key "accountt"/,
  );
  assert.throws(
    () =>
      validateHostsConfig({
        providers: { '1password': { account: 'my.1password.com' } },
        bindings: {
          gh: {
            origin: 'https://api.github.com',
            auth: { type: 'bearer', field: 'token' },
            policy: { allow: [] },
          },
        },
        secrets: {
          gh: { ref: { vault: 'Private', item_id: 'GitHub-PAT', itemId: 'GitHub-PAT' } },
        },
      }),
    /unknown key "item_id"/,
  );

  // Prototype keys via JSON.parse fail closed
  for (const badJson of [
    '{"providers":{"__proto__":{}},"bindings":{}}',
    '{"providers":{"constructor":{}},"bindings":{}}',
    '{"providers":{"toString":{}},"bindings":{}}',
    '{"providers":{"1password":{"__proto__":"x"}},"bindings":{}}',
    '{"providers":{"1password":{"account":"a"}},"bindings":{"gh":{"origin":"https://api.github.com","auth":{"type":"bearer","field":"token"},"policy":{"allow":[]}}},"secrets":{"gh":{"provider":"toString","ref":{"vault":"v","itemId":"i"}}}}',
    '{"providers":{"1password":{"account":"a"}},"bindings":{"gh":{"origin":"https://api.github.com","auth":{"type":"bearer","field":"token"},"policy":{"allow":[]}}},"secrets":{"gh":{"ref":{"__proto__":"x","vault":"v","itemId":"i"}}}}',
    '{"providers":{"1password":{"account":"a"}},"bindings":{"gh":{"origin":"https://api.github.com","auth":{"type":"bearer","field":"token"},"policy":{"allow":[]}}},"secrets":{"gh":{"__proto__":"x","ref":{"vault":"v","itemId":"i"}}}}',
  ]) {
    assert.throws(() => validateHostsConfig(JSON.parse(badJson)), `Expected rejection for ${badJson}`);
  }

  // Multi-provider: omitting secret.provider fails closed; explicit secret.provider succeeds & receives auth context
  let receivedAuthContext = null;
  const mockRegistry = Object.assign(Object.create(null), PROVIDERS, {
    mockvault: Object.freeze({
      id: 'mockvault',
      mayPromptUser: false,
      validateProviderConfig(rawCfg) {
        if (!rawCfg || typeof rawCfg !== 'object' || Array.isArray(rawCfg)) throw new Error('invalid');
        return Object.freeze({});
      },
      validateSecretConfig(rawSecret, _providerCfg, _label, context) {
        receivedAuthContext = context?.auth ?? null;
        return Object.freeze({ provider: 'mockvault', key: rawSecret.key });
      },
      doctorCheck: () => ({ ok: true }),
      getLockKeys: (s) => ({ authKey: null, itemKey: s.key }),
      fetchItem: async () => ({ explicitOriginValues: [], fallbackUrls: [], fields: [] }),
    }),
  });

  assert.throws(
    () =>
      validateHostsConfig(
        {
          providers: { '1password': { account: 'my.1password.com' }, mockvault: {} },
          bindings: {
            gh: {
              origin: 'https://api.github.com',
              auth: { type: 'bearer', field: 'token' },
              policy: { allow: [] },
            },
          },
          secrets: {
            gh: { ref: { vault: 'Private', itemId: 'GitHub-PAT' } },
          },
        },
        { providers: mockRegistry },
      ),
    /Multiple providers configured.*specify secrets\.gh\.provider/,
  );

  const multiOk = validateHostsConfig(
    {
      providers: { '1password': { account: 'my.1password.com' }, mockvault: {} },
      bindings: {
        gh: {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [] },
        },
      },
      secrets: {
        gh: { provider: 'mockvault', ref: { key: 'k1' } },
      },
    },
    { providers: mockRegistry },
  );
  assert.equal(multiOk.bindings.gh.secret.provider, 'mockvault');
  assert.deepEqual(receivedAuthContext, { type: 'bearer', field: 'token' });

  // Valid built-in provider referenced by binding but omitted from hosts.json providers block -> fails closed
  assert.throws(
    () =>
      validateHostsConfig(
        {
          providers: { mockvault: {} },
          bindings: {
            gh: {
              origin: 'https://api.github.com',
              auth: { type: 'bearer', field: 'token' },
              policy: { allow: [] },
            },
          },
          secrets: {
            gh: { provider: '1password', ref: { vault: 'Private', itemId: 'GitHub-PAT' } },
          },
        },
        { providers: mockRegistry },
      ),
    /is not configured under providers/,
  );

  // Non-object providers.<id> and providers.1password.account: null fail closed
  for (const badProvCfg of [null, [], 'str', { account: null }]) {
    assert.throws(() => validateHostsConfig({ providers: { '1password': badProvCfg }, bindings: {} }));
  }
});

test('rejects CLI option injection, non-canonical origins, and x-sap-* auth/allowHeaders', () => {
  assert.throws(() => validateHostsConfig({ providers: { '1password': { account: '--evil' } }, bindings: {} }));
  const providers = { '1password': { account: 'my.1password.com' } };
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: {
        bad: {
          origin: 'http://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [] },
        },
      },
      secrets: {
        bad: { ref: { vault: 'Private', itemId: 'item' } },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [] },
        },
      },
      secrets: {
        bad: { ref: { vault: '-Private', itemId: 'item' } },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          auth: { type: 'header', headerName: 'X-SAP-Origin', field: 'token' },
          policy: { allow: [] },
        },
      },
      secrets: {
        bad: { ref: { vault: 'Private', itemId: 'item' } },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      providers,
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          auth: { type: 'bearer', field: 'token' },
          policy: { allow: [], allowHeaders: ['X-SAP-Custom'] },
        },
      },
      secrets: {
        bad: { ref: { vault: 'Private', itemId: 'item' } },
      },
    }),
  );
});
