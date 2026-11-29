import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ensureProxy } from '../src/cli/ensure-proxy.mjs';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { createProxyServer } from '../src/proxy/server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAP_BIN = process.env.SAP_BIN ? path.resolve(ROOT, process.env.SAP_BIN) : path.join(ROOT, 'bin/sap');

function hasJq() {
  return spawnSync('jq', ['--version'], { encoding: 'utf8' }).status === 0;
}

function runAsync(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) =>
      resolve({ status, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }),
    );
  });
}

test('E2E subprocess: real daemon + hosts.example.json + policy enforcement + audit log + sap stop', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-e2e-'));
  const runDir = path.join(base, 'run');
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(cfgDir, 0o700);

  const configPath = path.join(cfgDir, 'hosts.json');
  fs.copyFileSync(path.join(ROOT, 'hosts.example.json'), configPath);
  fs.chmodSync(configPath, 0o600);

  const socketPath = path.join(runDir, 'proxy.sock');
  const auditLogPath = path.join(runDir, 'audit.jsonl');

  try {
    // 1. Spawn real clean-env daemon via ensureProxy
    const health = await ensureProxy({ socketPath, configPath, auditLogPath });
    assert.equal(health.ok, true);
    assert.deepEqual(health.bindings, [
      { id: 'github-personal', origin: 'https://api.github.com', provider: '1password', authType: 'bearer' },
      { id: 'linear-oauth', origin: 'https://api.linear.app', provider: '1password', authType: 'oauth' },
      { id: 'internal-portal', origin: 'https://portal.internal.example.com', provider: '1password', authType: 'cookie' },
    ]);

    // 2. sap status over real UDS
    const st = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'status']);
    assert.equal(st.status, 0);
    assert.equal(JSON.parse(st.stdout).pid, health.pid);

    // 3. Policy denies (/gists/1, /repos/org/repo/pulls/1/merge) & query smuggling -> 0 stdout, jq exits 4
    const deniedCalls = [
      ['https://api.github.com/gists/1', 'policy_denied'],
      ['https://api.github.com/repos/org/repo/pulls/1/merge', 'policy_denied'],
      ['https://api.github.com/user/repos?%5fmethod=DELETE', 'forbidden_query_param'],
    ];
    for (const [ep, expectedErr] of deniedCalls) {
      const r = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', ep]);
      assert.notEqual(r.status, 0);
      assert.equal(r.stdout, '');
      assert.equal(JSON.parse(r.stderr).error, expectedErr);

      if (hasJq()) {
        const pipe = await runAsync(
          '/bin/sh',
          ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${socketPath}" get "${ep}" | jq -e '.'`],
        );
        assert.equal(pipe.status, 4);
      }
    }

    // 4. Verify 0600 audit.jsonl recorded all denied requests with origin + bindingId
    const auditStat = fs.lstatSync(auditLogPath);
    assert.equal(auditStat.mode & 0o777, 0o600);
    const lines = fs.readFileSync(auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.ok(lines.length >= 3);
    assert.equal(lines[0].decision, 'deny');
    assert.equal(lines[0].origin, 'https://api.github.com');
    assert.equal(lines[0].bindingId, 'github-personal');

    // 5. sap stop cleanly shuts down daemon and unlinks proxy.sock
    const stop = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'stop']);
    assert.equal(stop.status, 0);
    assert.equal(JSON.parse(stop.stdout).stopped, true);
    assert.equal(fs.existsSync(socketPath), false);
  } finally {
    await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'stop']).catch(() => {});
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('E2E full pipeline: bin/sap -> proxy -> real HTTP gzip upstream across basic + header auth with POST --json & scrubbing', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-e2e-http-'));
  const runDir = path.join(base, 'run');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  const socketPath = path.join(runDir, 'proxy.sock');
  const auditLogPath = path.join(runDir, 'audit.jsonl');

  const basicUser = 'user'; // 5-byte "user:" triggers 3-byte base64 quantum shift
  const basicPass = 'superSecretPass!123';
  const expectedBasic = 'Basic ' + Buffer.from(`${basicUser}:${basicPass}`).toString('base64');
  const apiKey = 'ak_live_headerSecret98765';

  // Real local HTTP server simulating upstream API (gzipped JSON + Set-Cookie + echoed auth)
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const payload = JSON.stringify({
        method: req.method,
        url: req.url,
        receivedAuth: req.headers.authorization || req.headers['x-api-key'] || '',
        customHeader: req.headers['x-custom'] || '',
        leakedSapHeader: req.headers['x-sap-origin'] || '',
        body: body ? JSON.parse(body) : null,
      });
      const gz = zlib.gzipSync(Buffer.from(payload, 'utf8'));
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-encoding': 'gzip',
        'content-length': String(gz.length),
        'set-cookie': 'session=should-be-stripped',
      });
      res.end(gz);
    });
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const { port } = upstream.address();

  const state = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      svcBasic: {
        origin: 'https://basic.example.test',
        secret: { vault: 'Private', itemId: 'BasicItem' },
        auth: { type: 'basic', usernameField: 'username', passwordField: 'password' },
        policy: { allow: [{ methods: ['POST'], paths: ['/items/*'] }], allowHeaders: ['X-Custom'] },
      },
      svcHeader: {
        origin: 'https://header.example.test',
        secret: { vault: 'Private', itemId: 'HeaderItem' },
        auth: { type: 'header', headerName: 'X-API-Key', field: 'credential', prefix: 'Key ' },
        policy: { allow: [{ methods: ['GET'], paths: ['/ping'] }] },
      },
    },
  });

  const vault = createVaultResolver({
    executors: {
      '1password': async (args) => {
        if (args.includes('BasicItem')) {
          return {
            fields: [
              { label: 'sap_allowed_origin', value: 'https://basic.example.test' },
              { label: 'username', value: basicUser },
              { label: 'password', value: basicPass },
            ],
          };
        }
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://header.example.test' },
            { label: 'credential', value: apiKey },
          ],
        };
      },
    },
  });

  // Route validated https:// URLs to our real local HTTP upstream for end-to-end network/gzip verification
  const proxy = createProxyServer({
    state,
    vault,
    auditLogPath,
    fetchImpl: (url, init) => {
      const u = new URL(url);
      return fetch(`http://127.0.0.1:${port}${u.pathname}${u.search}`, init);
    },
  });
  await proxy.listen(socketPath);

  try {
    // 1. POST --json with -H X-Custom using Basic auth -> gzipped upstream echoes composite base64 -> scrubbed!
    const postRes = await runAsync(process.execPath, [
      SAP_BIN, '--socket', socketPath, 'post', 'https://basic.example.test/items/doc1:archive',
      '-H', 'X-Custom: hello',
      '-H', 'Authorization: Bearer attacker-spoof',
      '--json', '{"title":"test"}',
    ]);
    assert.equal(postRes.status, 0, postRes.stderr);
    const postJson = JSON.parse(postRes.stdout);
    assert.equal(postJson.method, 'POST');
    assert.equal(postJson.url, '/items/doc1:archive');
    assert.equal(postJson.customHeader, 'hello');
    assert.equal(postJson.leakedSapHeader, '');
    assert.deepEqual(postJson.body, { title: 'test' });
    assert.equal(postJson.receivedAuth, 'Basic [REDACTED]');
    assert.ok(!postRes.stdout.includes(expectedBasic));
    assert.ok(!postRes.stdout.includes(basicPass));

    // 2. GET using custom header auth -> scrubbed!
    const hdrRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://header.example.test/ping']);
    assert.equal(hdrRes.status, 0, hdrRes.stderr);
    const hdrJson = JSON.parse(hdrRes.stdout);
    assert.equal(hdrJson.receivedAuth, 'Key [REDACTED]');
    assert.ok(!hdrRes.stdout.includes(apiKey));

    // 3. Audit log recorded both allowed calls with origin
    const entries = fs.readFileSync(auditLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(entries.length, 2);
    assert.equal(entries[0].decision, 'allow');
    assert.equal(entries[0].origin, 'https://basic.example.test');
    assert.equal(entries[0].pathname, '/items/doc1:archive');
    assert.equal(entries[1].bindingId, 'svcHeader');
    assert.equal(entries[1].origin, 'https://header.example.test');
  } finally {
    await proxy.close();
    await new Promise((r) => upstream.close(r));
    fs.rmSync(base, { recursive: true, force: true });
  }
});
