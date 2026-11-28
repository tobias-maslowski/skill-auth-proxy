import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  compileRoutes,
  discoverRoutes,
  encodePcharSegment,
  routeRequest,
  validateHostsConfig,
} from '../src/proxy/router.mjs';

function makeState(overrides = {}) {
  const hosts = validateHostsConfig({
    op: { account: 'my.1password.com' },
    routeSources: [],
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        basePath: '/',
        vault: 'Private',
        itemId: 'GitHub-PAT',
        auth: { type: 'bearer', field: 'token' },
        ceiling: {
          allow: [
            { methods: ['GET'], paths: ['/user', '/users/**', '/repos/*/**', '/items/*'] },
            { methods: ['POST'], paths: ['/repos/*/*/issues/*/comments', '/items/*'] },
          ],
          deny: ['/gists/**', '/repos/*/*/secret'],
          allowHeaders: ['X-GitHub-Api-Version'],
          allowQueryParams: ['per_page', 'page', 'state'],
        },
      },
      api: {
        origin: 'https://api.example.com',
        basePath: '/v1',
        vault: 'Private',
        itemId: 'Example-Key',
        auth: { type: 'header', headerName: 'X-API-Key', field: 'credential' },
        ceiling: {
          allow: [{ methods: ['GET'], paths: ['/**'] }],
        },
      },
    },
  });

  const compiled = compileRoutes(
    overrides.routes ?? [
      {
        prefix: '/github/',
        binding: 'gh',
        source: 'github/route.json',
        narrow: {
          allow: [
            { methods: ['GET'], paths: ['/user', '/users/**', '/repos/*/**', '/items/*'] },
            { methods: ['POST'], paths: ['/items/*'] },
          ],
          deny: ['/repos/*/*/pulls/*/merge', '/user/admin'],
        },
      },
      {
        prefix: '/api/',
        binding: 'api',
        source: 'api/route.json',
        narrow: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    ],
  );

  return { ...hosts, ...compiled };
}

test('rejects URL traversal, parser-differential, and control-char attacks', () => {
  const state = makeState();
  const badTargets = [
    '/github/.%09./gists',
    '/github/%2e%2E/gists',
    '/github/repos/a/..\\..\\gists',
    '/github/repos/..;/gists',
    '/github/repos/a/%2f/b',
    '/github/repos/a/%5c/b',
    '/github/repos/a/%252e%252e/b',
    '/github/repos/a/%00b/c',
    '/github/repos/a/%7f/c',
    '/github/repos/a/%C2%85/c',
    '/github/repos/a/%E2%80%A8/c',
    '/github/repos/a//b',
    '/github/user//',
    '//evil.com/github/user',
    'http://evil.com/github/user',
    'https://api.github.com/github/user',
  ];

  for (const url of badTargets) {
    const res = routeRequest({ method: 'GET', url }, state);
    assert.equal(res.ok, false, `Expected rejection for ${url}`);
    assert.equal(res.status, 400, `Expected 400 for ${url}, got ${res.status}`);
  }
});

test('prevents /api-admin prefix collision against /api/', () => {
  const state = makeState();
  const res = routeRequest({ method: 'GET', url: '/api-admin/users' }, state);
  assert.equal(res.ok, false);
  assert.equal(res.status, 404);
});

test('enforces deny rules independent of trailing slash', () => {
  const state = makeState();
  for (const url of ['/github/gists', '/github/gists/', '/github/gists/123', '/github/gists/123/']) {
    const res = routeRequest({ method: 'GET', url }, state);
    assert.equal(res.ok, false, `Expected deny for ${url}`);
    assert.equal(res.status, 403);
  }
  for (const url of ['/github/repos/org/repo/secret', '/github/repos/org/repo/secret/']) {
    const res = routeRequest({ method: 'GET', url }, state);
    assert.equal(res.ok, false);
    assert.equal(res.status, 403);
  }
});

test('preserves RFC 3986 :customVerb and @ segments while encoding unsafe bytes', () => {
  const state = makeState();
  const res = routeRequest({ method: 'POST', url: '/github/items/doc123:archive' }, state);
  assert.equal(res.ok, true);
  assert.equal(res.upstreamUrl, 'https://api.github.com/items/doc123:archive');

  const resAt = routeRequest({ method: 'GET', url: '/github/users/@octocat' }, state);
  assert.equal(resAt.ok, true);
  assert.equal(resAt.upstreamUrl, 'https://api.github.com/users/@octocat');

  assert.equal(encodePcharSegment('a:b@c d'), 'a:b@c%20d');
});

test('enforces closed methods and rejects GET/HEAD with body', () => {
  const state = makeState();
  for (const method of ['OPTIONS', 'TRACE', 'CONNECT', 'PROPFIND']) {
    const res = routeRequest({ method, url: '/github/user' }, state);
    assert.equal(res.ok, false);
    assert.equal(res.status, 405);
  }
  for (const method of ['GET', 'HEAD']) {
    const res = routeRequest({ method, url: '/github/user', hasBody: true }, state);
    assert.equal(res.ok, false);
    assert.equal(res.status, 400);
  }
});

test('strips smuggling headers and rejects smuggling query params (%5fmethod)', () => {
  const state = makeState();
  const res = routeRequest(
    {
      method: 'GET',
      url: '/github/user?per_page=10',
      headers: {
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
  assert.deepEqual(res.forwardHeaders, {
    accept: 'application/json',
    'x-github-api-version': '2022-11-28',
  });

  const qSmuggle = routeRequest({ method: 'GET', url: '/github/user?%5fmethod=DELETE' }, state);
  assert.equal(qSmuggle.ok, false);
  assert.equal(qSmuggle.status, 400);
  assert.equal(qSmuggle.error, 'forbidden_query_param');

  const qDenied = routeRequest({ method: 'GET', url: '/github/user?foo=bar' }, state);
  assert.equal(qDenied.ok, false);
  assert.equal(qDenied.status, 403);
});

test('evaluates ceiling and route.json narrow conjunctively (route cannot widen ceiling)', () => {
  const state = makeState({
    routes: [
      {
        prefix: '/github/',
        binding: 'gh',
        source: 'widening/route.json',
        narrow: {
          allow: [{ methods: ['DELETE', 'GET'], paths: ['/**'] }],
        },
      },
    ],
  });
  const del = routeRequest({ method: 'DELETE', url: '/github/repos/a/b' }, state);
  assert.equal(del.ok, false);
  assert.equal(del.status, 403);

  const gist = routeRequest({ method: 'GET', url: '/github/gists/1' }, state);
  assert.equal(gist.ok, false);
  assert.equal(gist.status, 403);
});

test('quarantines colliding and overlapping route.json prefixes without breaking unrelated routes', () => {
  const state = makeState({
    routes: [
      {
        prefix: '/github/',
        binding: 'gh',
        source: 'a/route.json',
        narrow: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
      {
        prefix: '/github/admin/',
        binding: 'gh',
        source: 'b/route.json',
        narrow: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
      {
        prefix: '/api/',
        binding: 'api',
        source: 'c/route.json',
        narrow: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    ],
  });

  assert.equal(state.quarantined.length, 2);
  const qRes = routeRequest({ method: 'GET', url: '/github/user' }, state);
  assert.equal(qRes.ok, false);
  assert.equal(qRes.status, 403);
  assert.equal(qRes.error, 'route_quarantined');

  const okRes = routeRequest({ method: 'GET', url: '/api/ping' }, state);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.upstreamUrl, 'https://api.example.com/v1/ping');
});

test('rejects CLI option injection (leading -) and non-canonical origins in hosts.json', () => {
  assert.throws(() =>
    validateHostsConfig({
      op: { account: '--evil' },
      bindings: {},
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      op: { account: 'my.1password.com' },
      bindings: {
        bad: {
          origin: 'http://api.github.com',
          vault: 'Private',
          itemId: 'item',
          auth: { type: 'bearer', field: 'token' },
          ceiling: { allow: [] },
        },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      op: { account: 'my.1password.com' },
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          vault: '-Private',
          itemId: 'item',
          auth: { type: 'bearer', field: 'token' },
          ceiling: { allow: [] },
        },
      },
    }),
  );
});

test('strictly validates allowQueryParams, allowHeaders, and auth.headerName', () => {
  assert.throws(() =>
    validateHostsConfig({
      op: { account: 'my.1password.com' },
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          vault: 'Private',
          itemId: 'item',
          auth: { type: 'bearer', field: 'token' },
          ceiling: { allow: [], allowQueryParams: 'per_page' },
        },
      },
    }),
  );
  assert.throws(() =>
    validateHostsConfig({
      op: { account: 'my.1password.com' },
      bindings: {
        bad: {
          origin: 'https://api.github.com',
          vault: 'Private',
          itemId: 'item',
          auth: { type: 'header', headerName: 'Host', field: 'token' },
          ceiling: { allow: [] },
        },
      },
    }),
  );
});

test('discoverRoutes supports symlinked skill directories and deduplicates overlapping routeSources', () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-rt-'));
  try {
    const realSkill = path.join(base, 'real-skill');
    const sourcesDir = path.join(base, 'skills');
    fs.mkdirSync(realSkill);
    fs.mkdirSync(sourcesDir);
    fs.writeFileSync(
      path.join(realSkill, 'route.json'),
      JSON.stringify({
        prefix: '/github/',
        binding: 'gh',
        narrow: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      }),
    );
    fs.symlinkSync(realSkill, path.join(sourcesDir, 'linked-github'));

    const discovered = discoverRoutes([sourcesDir, realSkill], { gh: {} });
    assert.equal(discovered.routes.length, 1);
    assert.equal(discovered.quarantined.length, 0);
    assert.equal(discovered.routes[0].prefix, '/github/');

    // Object.prototype binding name ("toString") must be rejected
    const protoDir = path.join(base, 'proto-skill');
    fs.mkdirSync(protoDir);
    fs.writeFileSync(
      path.join(protoDir, 'route.json'),
      JSON.stringify({ prefix: '/proto/', binding: 'toString', narrow: { allow: [] } }),
    );
    const protoRes = discoverRoutes([protoDir], { gh: {} });
    assert.equal(protoRes.routes.length, 0);
    assert.equal(protoRes.errors.length, 1);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
