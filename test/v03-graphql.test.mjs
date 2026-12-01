import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createProxyServer } from '../src/proxy/daemon.mjs';
import { validateHostsConfig, routeRequest } from '../src/proxy/router.mjs';
import { evaluateGraphqlRequest, lexGraphql, parseExecutableDocument } from '../src/proxy/graphql.mjs';
import { buildDialogMessage, mergeConfirmConfigs } from '../src/proxy/confirm.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { udsRequest } from '../src/shared/runtime.mjs';

const makeConfig = (graphql, allow = [{ methods: ['POST'], paths: ['/graphql'] }], extraPolicy = {}) => ({
  providers: { '1password': { account: 'acct.1password.com' } },
  bindings: {
    gql: {
      origin: 'https://api.example.com',
      auth: { type: 'bearer', field: 'token' },
      policy: {
        allow,
        ...extraPolicy,
        ...(graphql !== undefined ? { graphql } : {}),
      },
    },
  },
  secrets: {
    gql: { ref: { vault: 'Work', itemId: 'GQL-Token' } },
  },
});

const sha256 = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');

async function withProxyServer(state, opts = {}, fn) {
  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v03-'));
  fs.chmodSync(tmpDir, 0o700);
  const socketPath = path.join(tmpDir, 'proxy.sock');
  const auditLogPath = path.join(tmpDir, 'audit.jsonl');

  let vaultCalls = 0;
  const mockVault = {
    async resolveCredentials() {
      vaultCalls++;
      return {
        headerName: 'authorization',
        headerValue: 'Bearer super-secret-gql-token-123456',
        secrets: ['super-secret-gql-token-123456'],
        originSource: 'sap_allowed_origin',
      };
    },
    getAllActiveSecrets: () => ['super-secret-gql-token-123456'],
    evictOn401: () => {},
    evictExpired: () => {},
    getPendingCount: () => 0,
  };

  const upstreamRequests = [];
  const defaultFetch = async (url, init) => {
    const bodyText = init.body ? Buffer.from(init.body).toString('utf8') : '';
    upstreamRequests.push({ url, method: init.method, headers: init.headers, bodyText });
    return new Response(JSON.stringify({ data: { ok: true } }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const proxy = createProxyServer({
    state,
    vault: mockVault,
    auditLogPath,
    fetchImpl: opts.fetchImpl ?? defaultFetch,
    confirmImpl: opts.confirmImpl,
    notifyImpl: opts.notifyImpl ?? (async () => ({ ok: true })),
    idleTimeoutMs: 0,
  });

  await proxy.listen(socketPath);
  try {
    await fn({ socketPath, auditLogPath, upstreamRequests, getVaultCalls: () => vaultCalls, tmpDir });
  } finally {
    await proxy.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function sendRawUdsHttp(socketPath, rawHttp) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection(socketPath, () => {
      sock.end(rawHttp);
    });
    const chunks = [];
    sock.on('data', (c) => chunks.push(c));
    sock.on('end', () => {
      const full = Buffer.concat(chunks).toString('utf8');
      const [head, ...rest] = full.split('\r\n\r\n');
      const statusMatch = head.match(/^HTTP\/\d\.\d\s+(\d+)/);
      resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, head, body: rest.join('\r\n\r\n') });
    });
    sock.on('error', reject);
  });
}

test('v0.3 schema validation rejects invalid policy.graphql configurations', () => {
  assert.throws(() => validateHostsConfig(makeConfig(null)), /must be a JSON object/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: [] })), /non-empty array/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], unknownKey: true })), /Unknown key/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: [] })), /non-empty array/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['invalid'] })), /unsupported operation/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowMutations: ['x'] })), /only valid when "mutation"/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['mutation'], allowMutations: [] })), /non-empty array/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['mutation'], allowMutations: ['1bad'] })), /invalid GraphQL name/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowIntrospection: 'false' })), /must be a boolean/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], confirmMutations: 'dialog' })), /only valid when "mutation"/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['mutation'], confirmTtlSeconds: 60 })), /only valid when confirmMutations is "dialog"/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['mutation'], confirmMutations: 'dialog', confirmTtlSeconds: 901 })), /between 0 and 900/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], maxQueryBytes: 0 })), /between 1 and/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], maxTokens: 999999 })), /between 1 and/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], maxDepth: 0 })), /between 1 and/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], trustedDocuments: [] })), /non-empty array/);
  assert.throws(() => validateHostsConfig(makeConfig({ paths: ['/graphql'], trustedDocuments: ['not-a-sha256'] })), /invalid SHA-256/);

  const ok = validateHostsConfig(makeConfig({ paths: ['/graphql'] }));
  assert.deepEqual(ok.bindings.gql.policy.graphql.allowOperations, ['query']);
  assert.equal(ok.bindings.gql.policy.graphql.allowIntrospection, false);
});

test('v0.3 transport hardening: GraphQL-over-GET (405), query smuggling (400), Content-Encoding & duplicate Content-Type (415)', async () => {
  const state = validateHostsConfig(
    makeConfig(
      { paths: ['/graphql'], allowOperations: ['query'] },
      [{ methods: ['GET', 'POST'], paths: ['/**'] }],
    ),
  );

  // GraphQL-over-GET rejected with 405 even when policy.allow permits GET /**
  const getRes = routeRequest(
    { method: 'GET', url: '/graphql?query={viewer{id}}', headers: { 'x-sap-origin': 'https://api.example.com' } },
    state,
  );
  assert.equal(getRes.ok, false);
  assert.equal(getRes.status, 405);
  assert.equal(getRes.error, 'graphql_method_not_allowed');

  // Case-variant /GraphQL also caught by ASCII-case-insensitive GraphQL path matching
  const caseGet = routeRequest(
    { method: 'GET', url: '/GraphQL?query={viewer{id}}', headers: { 'x-sap-origin': 'https://api.example.com' } },
    state,
  );
  assert.equal(caseGet.ok, false);
  assert.equal(caseGet.status, 405);

  // Query param smuggling on POST /graphql
  for (const qp of ['query=x', 'operationName=x', 'variables={}', 'extensions={}']) {
    const qRes = routeRequest(
      {
        method: 'POST',
        url: `/graphql?${qp}`,
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
      },
      state,
    );
    assert.equal(qRes.ok, false);
    assert.equal(qRes.status, 400);
    assert.equal(qRes.error, 'graphql_query_param_forbidden');
  }

  // Raw UDS tests for duplicate Content-Type and empty/non-empty Content-Encoding
  await withProxyServer(state, {}, async ({ socketPath, upstreamRequests }) => {
    const body = JSON.stringify({ query: '{ viewer { id } }' });

    // Duplicate Content-Type headers over raw HTTP socket (Node req.headers drops the second one!)
    const dupCt = await sendRawUdsHttp(
      socketPath,
      `POST /graphql HTTP/1.1\r\nHost: localhost\r\nX-SAP-Origin: https://api.example.com\r\nContent-Type: application/json\r\nContent-Type: application/graphql\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
    );
    assert.equal(dupCt.status, 415);
    assert.equal(JSON.parse(dupCt.body).error, 'graphql_unsupported_media_type');

    // Empty Content-Encoding header
    const emptyCe = await sendRawUdsHttp(
      socketPath,
      `POST /graphql HTTP/1.1\r\nHost: localhost\r\nX-SAP-Origin: https://api.example.com\r\nContent-Type: application/json\r\nContent-Encoding: \r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
    );
    assert.equal(emptyCe.status, 415);
    assert.equal(JSON.parse(emptyCe.body).error, 'graphql_unsupported_encoding');

    // Non-UTF-8 charset and application/graphql rejected
    for (const ct of ['application/graphql', 'application/json; charset=utf-16', 'application/json; foo=bar', 'multipart/form-data']) {
      const r = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': ct },
        body: Buffer.from(body, 'utf8'),
      });
      assert.equal(r.status, 415, `expected 415 for ${ct}`);
      assert.equal(JSON.parse(r.body.toString('utf8')).error, 'graphql_unsupported_media_type');
    }

    // Valid application/json; charset=utf-8 succeeds
    const okRes = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/graphql',
      headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json; charset="UTF-8"' },
      body: Buffer.from(body, 'utf8'),
    });
    assert.equal(okRes.status, 200);
    assert.equal(upstreamRequests.length, 1);
    assert.equal(upstreamRequests[0].headers['content-type'], 'application/json; charset=utf-8');
  });
});

test('v0.3 JSON envelope hardening: batches, duplicate keys re-serialization, extensions, lone surrogates, __proto__, maxQueryBytes', async () => {
  const state = validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['query'], maxQueryBytes: 128 }));
  const gqlPolicy = state.bindings.gql.policy.graphql;

  // Batched array rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from('[{"query":"{ viewer { id } }"}]'), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_batch_not_allowed',
  );

  // extensions rejected unconditionally (including null and {})
  for (const raw of ['{"query":"{ a }","extensions":{}}', '{"query":"{ a }","extensions":null}', '{"query":"{ a }","extensions":{"persistedQuery":{"sha256Hash":"abc"}}}']) {
    assert.throws(
      () => evaluateGraphqlRequest(Buffer.from(raw), gqlPolicy),
      (err) => err.status === 400 && err.code === 'graphql_extensions_forbidden',
    );
  }

  // Unknown top-level key rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from('{"query":"{ a }","documentId":"123"}'), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_invalid_payload',
  );

  // Invalid UTF-8 rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from([0x7b, 0xff, 0x7d]), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_invalid_json',
  );

  // Lone surrogate in JSON \uD800 rejected in query and variables
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from('{"query":"{ a(x:\\"\\uD800\\") }"}'), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_invalid_payload',
  );
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from('{"query":"query($x:String){ a(x:$x) }","variables":{"x":"\\uD800"}}'), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_invalid_payload',
  );

  // "__proto__" key in variables rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from('{"query":"query($x:String){ a(x:$x) }","variables":{"nested":{"__proto__":{"admin":true}}}}'), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_invalid_payload',
  );

  // maxQueryBytes -> 413
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: `{ ${'a'.repeat(130)} }` })), gqlPolicy),
    (err) => err.status === 413 && err.code === 'graphql_query_too_large',
  );

  // Duplicate JSON keys: upstream receives ONLY the single canonical re-serialized key
  await withProxyServer(state, {}, async ({ socketPath, upstreamRequests }) => {
    const dupJson = '{"query":"mutation { deleteAll }","query":"{ viewer { id } }","operationName":null}';
    const res = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/graphql',
      headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
      body: Buffer.from(dupJson, 'utf8'),
    });
    assert.equal(res.status, 200);
    assert.equal(upstreamRequests.length, 1);
    assert.equal(upstreamRequests[0].bodyText, '{"query":"{ viewer { id } }"}');
    assert.equal(upstreamRequests[0].bodyText.includes('deleteAll'), false);
  });
});

test('v0.3 lexer/parser spec edge cases & DoS resistance (block strings, numbers, contextual keywords, proto names, DAG, ListType)', () => {
  const state = validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['query'], maxDepth: 8, maxTokens: 512 }));
  const gqlPolicy = state.bindings.gql.policy.graphql;

  // Comments, BOM, single-line escapes, block strings with \""" and \\""" (Spec §2.9.4!)
  const complexQuery = `\uFEFF# mutation { evil }\nquery toString($a: String = "mutation { \\"x\\" }") { query(b: """hello \\""" still string \\\\""" still string""" ) { on } }`;
  const res = evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: complexQuery, operationName: 'toString' })), gqlPolicy);
  assert.equal(res.ok, true);
  assert.equal(res.operationType, 'query');
  assert.equal(res.operationName, 'toString');
  assert.deepEqual(res.rootFields, ['query']);

  // Block string with \\""" does NOT close the string — attempting to smuggle mutation fails as unterminated or stays inside string
  const smuggleBlock = 'query { a(x: """abc\\\\""" ) } mutation { deleteAll }';
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: smuggleBlock })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_syntax_error',
  );

  // Invalid numbers rejected (01, 1., .5, 123abc)
  for (const bad of ['{ a(x: 01) }', '{ a(x: 1.) }', '{ a(x: .5) }', '{ a(x: 123abc) }']) {
    assert.throws(
      () => lexGraphql(bad),
      (err) => err.status === 400 && err.code === 'graphql_syntax_error',
      `expected syntax error for ${bad}`,
    );
  }

  // Prototype-key fragment names work safely
  const protoFrag = 'query constructor { ...__proto__ } fragment __proto__ on Query { viewer { id } }';
  const pfRes = evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: protoFrag, operationName: 'constructor' })), gqlPolicy);
  assert.deepEqual(pfRes.rootFields, ['viewer']);

  // 0-operation document rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'fragment F on Query { id }' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_no_operations',
  );

  // Anonymous operation with multi-operation document rejected (both shorthand and explicit `query {}`)
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'query { a } query B { b }', operationName: 'B' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_anonymous_operation_not_alone',
  );

  // SDL definitions rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'type Query { id: ID }' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_sdl_forbidden',
  );

  // Deep ListType nesting rejected by maxDepth
  const deepListType = 'query($x: [[[[[[[[[Int]]]]]]]]]) { a }';
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: deepListType })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_max_depth_exceeded',
  );

  // Binary Fragment DAG ("Billion Laughs"): 30-level DAG must complete in < 50ms
  const dagState = validateHostsConfig(makeConfig({ paths: ['/graphql'], allowOperations: ['query'], maxTokens: 4096 }));
  const dagParts = ['query { ...F0 }'];
  for (let i = 0; i < 29; i++) {
    dagParts.push(`fragment F${i} on Query { ...F${i + 1} ...F${i + 1} }`);
  }
  dagParts.push('fragment F29 on Query { viewer { id } }');
  const start = Date.now();
  const dagRes = evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: dagParts.join('\n') })), dagState.bindings.gql.policy.graphql);
  assert.equal(Date.now() - start < 200, true);
  assert.deepEqual(dagRes.rootFields, ['viewer']);
});

test('v0.3 authorization: aliases, inline/named fragments, cycles, introspection, denyMutations precedence', () => {
  const state = validateHostsConfig(makeConfig({
    paths: ['/graphql'],
    allowOperations: ['query', 'mutation'],
    allowMutations: ['issueCreate', 'commentCreate'],
    denyMutations: ['commentCreate'],
    allowIntrospection: false,
  }));
  const gqlPolicy = state.bindings.gql.policy.graphql;

  // Allowed mutation via alias still checks real field name
  const okMut = evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { aliased: issueCreate { id } }' })), gqlPolicy);
  assert.deepEqual(okMut.rootFields, ['issueCreate']);

  // Aliased disallowed mutation blocked
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { issueCreate: issueDelete { id } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );

  // denyMutations takes precedence over allowMutations
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { commentCreate { id } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );

  // Mutation hidden inside inline fragment & nested named fragment blocked
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { ... on Mutation { issueDelete { id } } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { ...A } fragment A on Mutation { ...B } fragment B on Mutation { issueDelete { id } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );

  // Cyclic and undefined fragments rejected
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_fragment_cycle',
  );
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'query { ...Missing }' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_unknown_fragment',
  );

  // Introspection blocked (__schema, __type, nested in fragment), __typename allowed
  assert.equal(evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: '{ viewer { __typename id } }' })), gqlPolicy).ok, true);
  for (const iq of ['{ __schema { types { name } } }', '{ __type(name: "User") { name } }', 'query { ...F } fragment F on Query { viewer { __schema { queryType { name } } } }']) {
    assert.throws(
      () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: iq })), gqlPolicy),
      (err) => err.status === 403 && err.code === 'graphql_introspection_denied',
    );
  }

  // Subscription denied when not in allowOperations
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'subscription { events { id } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_operation_denied',
  );
});

test('v0.3 trustedDocuments mode enforces exact SHA-256 pre-parse and still enforces operation policy', () => {
  const allowedQuery = 'query GetViewer { viewer { id } }';
  const trustedMutation = 'mutation DeleteAll { deleteAll }';
  const state = validateHostsConfig(makeConfig({
    paths: ['/graphql'],
    allowOperations: ['query'],
    trustedDocuments: [sha256(allowedQuery), sha256(trustedMutation)],
  }));
  const gqlPolicy = state.bindings.gql.policy.graphql;

  // Exact match passes
  const ok = evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: allowedQuery })), gqlPolicy);
  assert.equal(ok.documentHash, sha256(allowedQuery));

  // 1-byte whitespace change fails with 403 graphql_untrusted_document
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: allowedQuery + ' ' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_untrusted_document',
  );

  // Trusted mutation still blocked by allowOperations: ["query"]
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: trustedMutation })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_operation_denied',
  );
});

test('v0.3 confirmation integration: queries skip dialog, mutations prompt per-field with cache isolation & audit logging', async () => {
  const state = validateHostsConfig(makeConfig({
    paths: ['/graphql'],
    allowOperations: ['query', 'mutation'],
    allowMutations: ['issueCreate', 'commentCreate'],
    confirmMutations: 'dialog',
    confirmTtlSeconds: 120,
  }));

  const prompts = [];
  let nextOutcome = 'allow';
  await withProxyServer(
    state,
    {
      confirmImpl: async (args) => {
        prompts.push(args);
        return nextOutcome === 'allow' ? { outcome: 'allow', ttlInput: '120' } : { outcome: nextOutcome };
      },
    },
    async ({ socketPath, auditLogPath, getVaultCalls }) => {
      // 1. Read query does NOT prompt
      const qRes = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'query Viewer { viewer { id } }', variables: { secretVar: 'do-not-audit' } })),
      });
      assert.equal(qRes.status, 200);
      assert.equal(prompts.length, 0);

      // 2. Mutation issueCreate prompts with GraphQL line & sanitized display scope
      const m1 = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'mutation CreateIt { issueCreate { id } }' })),
      });
      assert.equal(m1.status, 200);
      assert.equal(prompts.length, 1);
      assert.match(prompts[0].message, /GraphQL: mutation CreateIt \(issueCreate\)/);
      assert.match(prompts[0].message, /A value above 0 covers: POST \/graphql#mutation:issueCreate\n/);
      assert.equal(prompts[0].message.includes('\0'), false);

      // 3. Second issueCreate hits cache (no new prompt)
      const m1Cached = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'mutation { issueCreate { id } }' })),
      });
      assert.equal(m1Cached.status, 200);
      assert.equal(prompts.length, 1);

      // 4. Different mutation commentCreate is NOT cached; denying it makes 0 additional vault calls
      const vaultBeforeDeny = getVaultCalls();
      nextOutcome = 'denied';
      const m2Denied = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'mutation { commentCreate { id } }' })),
      });
      assert.equal(m2Denied.status, 403);
      assert.equal(JSON.parse(m2Denied.body.toString('utf8')).error, 'confirmation_denied');
      assert.equal(prompts.length, 2);
      assert.equal(getVaultCalls(), vaultBeforeDeny);

      // 5. Verify audit log records graphql metadata without leaking variables
      const lines = fs.readFileSync(auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      assert.equal(lines.length, 4);
      assert.equal(lines[0].graphql.operationType, 'query');
      assert.equal(lines[0].graphql.operationName, 'Viewer');
      assert.equal(JSON.stringify(lines).includes('do-not-audit'), false);
      assert.equal(lines[3].decision, 'deny');
      assert.equal(lines[3].graphql.rootFields[0], 'commentCreate');
    },
  );
});

test('v0.3 doctor checks confirmMutations on non-macOS and warns on unreachable policy.graphql.paths', async () => {
  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-v03-doc-'));
  fs.chmodSync(tmpDir, 0o700);
  const configPath = path.join(tmpDir, 'hosts.json');
  const socketPath = path.join(tmpDir, 'proxy.sock');
  fs.writeFileSync(
    configPath,
    JSON.stringify(
      makeConfig(
        { paths: ['/graphql'], allowOperations: ['query', 'mutation'], confirmMutations: 'dialog' },
        [{ methods: ['GET'], paths: ['/rest'] }],
      ),
    ),
    { mode: 0o600 },
  );
  try {
    const res = await runDoctorChecks({
      socketPath,
      configPath,
      platform: 'linux',
      resolveBinaryImpl: (name) => (name === 'node' ? process.execPath : '/usr/bin/osascript'),
      providers: {
        '1password': {
          validateProviderConfig: (c) => c,
          validateSecretConfig: (s) => ({ ...s, provider: '1password' }),
          doctorCheck: () => ({ ok: true }),
        },
      },
    });
    const schemaCheck = res.checks.find((c) => c.name === 'config_schema');
    assert.match(schemaCheck.warning, /not allowed for POST/);
    const confirmCheck = res.checks.find((c) => c.name === 'confirm_dialog');
    assert.equal(confirmCheck.ok, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.3 confirm helpers: mergeConfirmConfigs and buildDialogMessage sanitization', () => {
  const merged = mergeConfirmConfigs(
    { mode: 'dialog', matchedPatterns: [{ pattern: '/graphql', ttlSeconds: 120 }], effectiveTtlSeconds: 120 },
    { mode: 'dialog', matchedPatterns: [{ pattern: 'graphql-mut\0/graphql\0issueCreate', display: '/graphql#mutation:issueCreate', ttlSeconds: 0 }], effectiveTtlSeconds: 0 },
  );
  assert.equal(merged.mode, 'dialog');
  assert.equal(merged.effectiveTtlSeconds, 0);
  assert.equal(merged.matchedPatterns.length, 2);

  const msg = buildDialogMessage({
    bindingId: 'gql',
    origin: 'https://api.example.com',
    method: 'POST',
    pathname: '/graphql',
    graphql: { operationType: 'mutation', operationName: 'Op\u202EInject', rootFields: ['issueCreate'] },
    cachePatterns: ['/graphql#mutation:issueCreate'],
    effectiveTtlSeconds: 60,
  });
  assert.match(msg, /GraphQL: mutation OpInject \(issueCreate\)/);
  assert.equal(msg.includes('\u202E'), false);
});

test('v0.3 adversarial gaps: deny precedence over 405, error headers & audit logs, >16 root fields dialog/audit indicator', async () => {
  // 1. policy.deny takes precedence over 405 graphql_method_not_allowed
  const deniedState = validateHostsConfig(
    makeConfig(
      { paths: ['/graphql'], allowOperations: ['query'] },
      [{ methods: ['GET', 'POST'], paths: ['/**'] }],
      { deny: ['/graphql'] },
    ),
  );
  const denyRes = routeRequest(
    { method: 'GET', url: '/graphql?query={a}', headers: { 'x-sap-origin': 'https://api.example.com' } },
    deniedState,
  );
  assert.equal(denyRes.status, 403);
  assert.equal(denyRes.error, 'policy_denied');

  // 2. Non-POST methods (PUT/PATCH/DELETE/HEAD), percent-encoded /%67raphql, trailing slash, uppercase ?QUERY=
  const gqlState = validateHostsConfig(
    makeConfig(
      { paths: ['/graphql'], allowOperations: ['query'] },
      [{ methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], paths: ['/**'] }],
    ),
  );
  for (const m of ['HEAD', 'PUT', 'PATCH', 'DELETE']) {
    const r = routeRequest({ method: m, url: '/%67raphql/', headers: { 'x-sap-origin': 'https://api.example.com' } }, gqlState);
    assert.equal(r.status, 405, `expected 405 for ${m}`);
    assert.equal(r.error, 'graphql_method_not_allowed');
  }
  const upperQ = routeRequest(
    { method: 'POST', url: '/graphql?QUERY=x', headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' } },
    gqlState,
  );
  assert.equal(upperQ.status, 400);
  assert.equal(upperQ.error, 'graphql_query_param_forbidden');

  // 3. >16 mutation root fields must show (+N more) in dialog AND totalRootFields in audit.jsonl
  const fields18 = Array.from({ length: 18 }, (_, i) => `m${i + 1}`);
  const manyMutState = validateHostsConfig(makeConfig({
    paths: ['/graphql'],
    allowOperations: ['query', 'mutation'],
    allowMutations: fields18,
    confirmMutations: 'dialog',
  }));
  const prompts = [];
  await withProxyServer(
    manyMutState,
    { confirmImpl: async (args) => { prompts.push(args); return { outcome: 'allow' }; } },
    async ({ socketPath, auditLogPath }) => {
      const mutBody = JSON.stringify({ query: `mutation Many { ${fields18.join(' ')} }` });
      const res = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(mutBody),
      });
      assert.equal(res.status, 200);
      assert.equal(prompts.length, 1);
      assert.match(prompts[0].message, /\(\+2 more\)/);

      // Verify x-skill-proxy-error: 1 and audit log on GraphQL error path
      const errRes = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'mutation { disallowedMut }', variables: { secret: 'never-log-me' } })),
      });
      assert.equal(errRes.status, 403);
      assert.equal(errRes.headers['x-skill-proxy-error'], '1');

      const lines = fs.readFileSync(auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      assert.equal(lines[0].graphql.rootFields.length, 16);
      assert.equal(lines[0].graphql.totalRootFields, 18);
      assert.equal(lines[1].errorCode, 'graphql_mutation_denied');
      assert.equal(lines[1].graphql.rootFields[0], 'disallowedMut');
      assert.equal(JSON.stringify(lines).includes('never-log-me'), false);
    },
  );
});

test('v0.3 adversarial gaps: multi-op, variables, inline fragments, lexer escapes, & confirm notify', async () => {
  const state = validateHostsConfig(makeConfig({
    paths: ['/graphql'],
    allowOperations: ['query', 'mutation'],
    allowMutations: ['issueCreate'],
    maxTokens: 64,
    maxDepth: 6,
    confirmMutations: 'notify',
  }));
  const gqlPolicy = state.bindings.gql.policy.graphql;

  // Multi-op selection: ReadIt succeeds even if MutIt is in same document (and vice versa checks)
  const multiDoc = 'query ReadIt { viewer { id } } mutation MutIt { issueCreate { id } }';
  assert.equal(
    evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: multiDoc, operationName: 'ReadIt' })), gqlPolicy).operationType,
    'query',
  );
  // Missing operationName on multi-op -> 400 graphql_ambiguous_operation
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: multiDoc })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_ambiguous_operation',
  );
  // Unknown operationName -> 400 graphql_unknown_operation
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: multiDoc, operationName: 'NoSuch' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_unknown_operation',
  );
  // Duplicate operation & fragment names
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'query A { a } query A { b }', operationName: 'A' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_duplicate_operation',
  );
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'query { ...F } fragment F on Q { a } fragment F on Q { b }' })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_duplicate_fragment',
  );

  // Inline fragment without type condition (`... { ... }` and `... @include(if: $v) { ... }`)
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { ... { issueDelete { id } } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation($v: Boolean!) { ... @include(if: $v) { issueDelete { id } } }' })), gqlPolicy),
    (err) => err.status === 403 && err.code === 'graphql_mutation_denied',
  );

  // Appearance order across spreads: { a ...F b } with F = { c } -> ['a', 'c', 'b']
  const ordered = evaluateGraphqlRequest(
    Buffer.from(JSON.stringify({ query: 'query { a ...F b } fragment F on Query { c }' })),
    gqlPolicy,
  );
  assert.deepEqual(ordered.rootFields, ['a', 'c', 'b']);

  // Lexer standalone surrogate & Unicode escape validation
  assert.throws(() => lexGraphql('{ a(x: "\uD800") }'), (err) => err.code === 'graphql_syntax_error');
  assert.throws(() => lexGraphql('{ a(x: "\\uD83D") }'), (err) => err.code === 'graphql_syntax_error');
  assert.throws(() => lexGraphql('{ a(x: "\\uDC00") }'), (err) => err.code === 'graphql_syntax_error');
  assert.throws(() => lexGraphql('{ a(x: "\\u{D800}") }'), (err) => err.code === 'graphql_syntax_error');
  assert.throws(() => lexGraphql('{ a(x: "\\u{110000}") }'), (err) => err.code === 'graphql_syntax_error');
  assert.ok(lexGraphql('{ a(x: "\\u{1F600}\\uD83D\\uDE00") }').length > 0);

  // maxTokens exceeded
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: `{ ${Array.from({ length: 70 }, (_, i) => `f${i}`).join(' ')} }` })), gqlPolicy),
    (err) => err.status === 400 && err.code === 'graphql_too_many_tokens',
  );

  // Empty selection set, empty args, variable in const default, SDL description string
  for (const bad of ['query {}', 'query { a() }', 'query($a: Int = $b) { a }', '"desc" query { a }']) {
    assert.throws(() => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: bad })), gqlPolicy), (err) => err.status === 400);
  }

  // confirmMutations: "notify" includes mutation root fields in notification banner
  const notifications = [];
  await withProxyServer(
    state,
    { notifyImpl: async (n) => { notifications.push(n); return { ok: true }; } },
    async ({ socketPath }) => {
      const r = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/graphql',
        headers: { 'x-sap-origin': 'https://api.example.com', 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ query: 'mutation { issueCreate { id } }' })),
      });
      assert.equal(r.status, 200);
      assert.equal(notifications.length, 1);
      assert.match(notifications[0].message, /issueCreate/);
    },
  );
});
