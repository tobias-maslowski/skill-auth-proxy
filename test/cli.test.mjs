import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validateHostsConfig } from '../src/proxy/router.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { createProxyServer } from '../src/proxy/server.mjs';
import { runDoctorChecks } from '../src/cli/doctor.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { udsRequest } from '../src/shared/runtime.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAP_BIN = process.env.SAP_BIN ? path.resolve(ROOT, process.env.SAP_BIN) : path.join(ROOT, 'bin/sap');

function hasJq() {
  const r = spawnSync('jq', ['--version'], { encoding: 'utf8' });
  return r.status === 0;
}

function runAsync(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) => {
      resolve({
        status,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

test('bin/sap host-direct routing, zero-stdout error contract, jq -e pipeline, and adversarial URL/flag guards', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-cli-'));
  const runDir = path.join(base, 'run');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  const socketPath = path.join(runDir, 'proxy.sock');

  const state = validateHostsConfig({
    providers: { '1password': { account: 'my.1password.com' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        secret: { vault: 'Private', itemId: 'GitHub-PAT' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] },
      },
      'work-a': {
        origin: 'https://multi.example.test',
        secret: { vault: 'Work', itemId: 'MultiA' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] },
      },
      'work-b': {
        origin: 'https://multi.example.test',
        secret: { vault: 'Work', itemId: 'MultiB' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] },
      },
      altport: {
        origin: 'https://alt.example.test:8443',
        secret: { vault: 'Private', itemId: 'AltItem' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
      ipv6: {
        origin: 'https://[::1]',
        secret: { vault: 'Private', itemId: 'Ipv6Item' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    },
  });

  const secret = 'ghp_cliSecretToken98765';
  const vault = createVaultResolver({
    executors: {
      '1password': async (args) => {
        if (args.includes('MultiA') || args.includes('MultiB')) {
          return {
            fields: [
              { label: 'sap_allowed_origin', value: 'https://multi.example.test' },
              { label: 'token', value: args.includes('MultiA') ? 'tok_multi_a_secret_1111' : 'tok_multi_b_secret_2222' },
            ],
          };
        }
        if (args.includes('AltItem')) {
          return {
            fields: [
              { label: 'sap_allowed_origin', value: 'https://alt.example.test:8443' },
              { label: 'token', value: 'tok_alt_port_secret_3333' },
            ],
          };
        }
        if (args.includes('Ipv6Item')) {
          return {
            fields: [
              { label: 'sap_allowed_origin', value: 'https://[::1]' },
              { label: 'token', value: 'tok_ipv6_secret_4444' },
            ],
          };
        }
        return {
          fields: [
            { label: 'sap_allowed_origin', value: 'https://api.github.com' },
            { label: 'token', value: secret },
          ],
        };
      },
    },
  });

  const proxy = createProxyServer({
    state,
    vault,
    fetchImpl: async (url, init) => {
      if (url === 'https://api.github.com/__health') {
        return new Response(JSON.stringify({ upstreamHealth: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://api.github.com/__unlock') {
        return new Response(JSON.stringify({ upstreamUnlock: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://alt.example.test:8443/ping' || url === 'https://[::1]/ping') {
        return new Response(JSON.stringify({ url }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.startsWith('https://multi.example.test/echo')) {
        const bodyText = init.body ? Buffer.from(init.body).toString('utf8') : '';
        return new Response(JSON.stringify({ url, bodyText }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/ok')) {
        return new Response(JSON.stringify({ login: 'octocat', leak: secret }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/big')) {
        const items = Array.from({ length: 1500 }, (_, i) => ({ id: i, name: 'x'.repeat(100) }));
        return new Response(JSON.stringify(items), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/redir')) {
        return new Response(null, {
          status: 302,
          headers: { location: `https://other.example/x?t=${secret}` },
        });
      }
      if (url.endsWith('/notfound')) {
        return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      }
      return new Response('Internal Server Error', { status: 500 });
    },
  });

  await proxy.listen(socketPath);

  try {
    // 2xx: stdout has scrubbed JSON, exit 0 (also verifies uppercase host & explicit :443)
    const okRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://API.GITHUB.COM:443/ok']);
    assert.equal(okRes.status, 0, okRes.stderr);
    assert.equal(okRes.stderr, '');
    const parsed = JSON.parse(okRes.stdout);
    assert.equal(parsed.login, 'octocat');
    assert.equal(parsed.leak, '[REDACTED]');

    // Upstream /__health and /__unlock must NOT be hijacked by daemon's internal endpoints
    const upHealth = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/__health']);
    assert.equal(upHealth.status, 0, upHealth.stderr);
    assert.deepEqual(JSON.parse(upHealth.stdout), { upstreamHealth: true });

    const upUnlock = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'post', 'https://api.github.com/__unlock']);
    assert.equal(upUnlock.status, 0, upUnlock.stderr);
    assert.deepEqual(JSON.parse(upUnlock.stdout), { upstreamUnlock: true });

    // Non-443 explicit port and IPv6 literal origins work cleanly
    const altRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://alt.example.test:8443/ping']);
    assert.equal(altRes.status, 0, altRes.stderr);
    assert.equal(JSON.parse(altRes.stdout).url, 'https://alt.example.test:8443/ping');

    const ipv6Res = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://[::1]/ping']);
    assert.equal(ipv6Res.status, 0, ipv6Res.stderr);
    assert.equal(JSON.parse(ipv6Res.stdout).url, 'https://[::1]/ping');

    // Multi-account ambiguity -> 409 ambiguous_binding with candidates, 0 stdout
    const ambig = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://multi.example.test/echo']);
    assert.notEqual(ambig.status, 0);
    assert.equal(ambig.stdout, '');
    const ambigErr = JSON.parse(ambig.stderr);
    assert.equal(ambigErr.error, 'ambiguous_binding');
    assert.deepEqual(ambigErr.candidates, ['work-a', 'work-b']);

    // -b accepted before verb, after verb, and after URL; -d '-b' is treated as data, not a flag
    for (const argv of [
      [SAP_BIN, '--socket', socketPath, '-b', 'work-a', 'post', 'https://multi.example.test/echo', '-d', '-b'],
      [SAP_BIN, '--socket', socketPath, 'post', '-b', 'work-b', 'https://multi.example.test/echo', '-d', '-b'],
      [SAP_BIN, '--socket', socketPath, 'post', 'https://multi.example.test/echo', '-b', 'work-a', '-d', '-b'],
    ]) {
      const r = await runAsync(process.execPath, argv);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(JSON.parse(r.stdout).bodyText, '-b');
    }

    // 3xx: 0 bytes stdout, upstream_redirect with scrubbed location on stderr, exit 3
    const redirRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/redir']);
    assert.equal(redirRes.status, 3);
    assert.equal(redirRes.stdout, '');
    const redirErr = JSON.parse(redirRes.stderr);
    assert.equal(redirErr.error, 'upstream_redirect');
    assert.equal(redirErr.status, 302);
    assert.equal(redirErr.location, 'https://other.example/x?t=[REDACTED]');

    // 4xx & 5xx & unconfigured origin: 0 bytes stdout, structured stderr, non-zero exit
    for (const ep of ['https://api.github.com/notfound', 'https://api.github.com/boom', 'https://unconfigured.example/path']) {
      const r = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', ep]);
      assert.notEqual(r.status, 0);
      assert.equal(r.stdout, '', `Expected 0 stdout bytes for ${ep}`);
      const errObj = JSON.parse(r.stderr);
      assert.ok(errObj.error);
    }

    // Adversarial client URL & header rejections (must exit 2 with 0 stdout)
    const badUrls = [
      '/github/ok',
      'http://api.github.com/ok',
      'https://@api.github.com/ok',
      'https://:@api.github.com/ok',
      'https://user:pass@api.github.com/ok',
      'https://api.github.com/ok#',
      'https://api.github.com/ok#frag',
      'https://api.gi\tthub.com/ok',
      'https://api.github.com\\evil.com/ok',
      'https://api.github.com/ok space',
      'https://api.github.com/ö',
      'https://api.github.com./ok',
      'https://api.github.com:0443/ok',
      'https://api.github.com:/ok',
      'https://0x7f000001/ok',
    ];
    for (const u of badUrls) {
      const r = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', u]);
      assert.equal(r.status, 2, `Expected exit 2 for bad URL ${JSON.stringify(u)}, got ${r.status}`);
      assert.equal(r.stdout, '');
      assert.equal(JSON.parse(r.stderr).error, 'invalid_url');
    }

    // CLI flag edge cases: -H before verb (must NOT match -h help!), empty/duplicate -b, -b after status, --socket "", GET with -d ""
    for (const badArgv of [
      [SAP_BIN, '-H', 'Accept: application/json', 'get', 'https://api.github.com/ok'],
      [SAP_BIN, '--socket', socketPath, '-b', '', 'get', 'https://api.github.com/ok'],
      [SAP_BIN, '--socket', socketPath, '-b', 'work-a', 'get', '-b', 'work-b', 'https://multi.example.test/echo'],
      [SAP_BIN, '--socket', socketPath, 'status', '-b', 'gh'],
      [SAP_BIN, '--socket', '', 'status'],
      [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/ok', '-d', ''],
    ]) {
      const r = await runAsync(process.execPath, badArgv);
      assert.equal(r.status, 2, `Expected exit 2 for ${badArgv.join(' ')}, got ${r.status}`);
      assert.equal(r.stdout, '');
    }

    // -H '-b: foo' must NOT be misparsed as -b flag
    const hdrDashB = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/ok', '-H', '-b: foo']);
    assert.equal(hdrDashB.status, 0, hdrDashB.stderr);

    // Direct-UDS edge cases: X-SAP-Extra on /__health, #frag on UDS, duplicate X-SAP-Origin, malformed /__unlock JSON & __proto__
    const extraSapHealth = await udsRequest({ socketPath, method: 'GET', reqPath: '/__health', headers: { 'x-sap-extra': '1' } });
    assert.equal(extraSapHealth.status, 400);
    assert.equal(JSON.parse(extraSapHealth.body.toString('utf8')).error, 'missing_origin');

    const udsFrag = await udsRequest({ socketPath, method: 'GET', reqPath: '/ok#frag', headers: { 'x-sap-origin': 'https://api.github.com' } });
    assert.equal(udsFrag.status, 400);
    assert.equal(JSON.parse(udsFrag.body.toString('utf8')).error, 'invalid_target');

    const dupOrigin = await udsRequest({
      socketPath,
      method: 'GET',
      reqPath: '/ok',
      headers: { 'x-sap-origin': ['https://api.github.com', 'https://evil.test'] },
    });
    assert.equal(dupOrigin.status, 400);
    assert.equal(JSON.parse(dupOrigin.body.toString('utf8')).error, 'invalid_origin');

    for (const badUnlockBody of ['null', '{"bindings":"gh"}', '[1,2]']) {
      const r = await udsRequest({
        socketPath,
        method: 'POST',
        reqPath: '/__unlock',
        headers: { 'content-type': 'application/json' },
        body: Buffer.from(badUnlockBody, 'utf8'),
      });
      assert.equal(r.status, 400, `Expected 400 for unlock body ${badUnlockBody}`);
    }
    const protoUnlock = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/__unlock',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from('{"bindings":["__proto__"]}', 'utf8'),
    });
    assert.equal(protoUnlock.status, 502);
    const protoUnlockObj = JSON.parse(protoUnlock.body.toString('utf8'));
    assert.equal(protoUnlockObj.ok, false);
    assert.equal(protoUnlockObj.results.__proto__.error, 'unknown_binding');

    // Traversal in raw URL must survive client parsing verbatim and be rejected by server.mjs (400 invalid_path)
    const trav = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/a/../ok']);
    assert.equal(trav.status, 1);
    assert.equal(trav.stdout, '');
    assert.equal(JSON.parse(trav.stderr).error, 'invalid_path');

    // User -H 'X-SAP-*' header spoofing must be rejected client-side
    const spoofH = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/ok', '-H', 'X-SAP-Origin: https://evil.com']);
    assert.equal(spoofH.status, 2);
    assert.equal(JSON.parse(spoofH.stderr).error, 'invalid_header');

    // -b on non-HTTP command rejected (including doctor)
    const badB = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, '-b', 'gh', 'status']);
    assert.equal(badB.status, 2);
    const badDocB = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'doctor', '-b', 'gh']);
    assert.equal(badDocB.status, 2);

    // bin/sap doctor emits valid JSON report on stdout
    const docSub = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'doctor']);
    assert.equal(docSub.stderr, '');
    const docParsed = JSON.parse(docSub.stdout);
    assert.equal(typeof docParsed.ok, 'boolean');
    assert.ok(Array.isArray(docParsed.checks));

    // Pipeline test with jq -e (without pipefail!) -> >128 KiB 2xx must not truncate, 3xx/4xx/5xx must exit 4
    if (hasJq()) {
      const bigPipe = await runAsync(
        '/bin/sh',
        ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${socketPath}" get "https://api.github.com/big" | jq -e 'length'`],
      );
      assert.equal(bigPipe.status, 0, `Expected 0 on >128 KiB piped jq, got ${bigPipe.status}: ${bigPipe.stderr}`);
      assert.equal(bigPipe.stdout.trim(), '1500');

      for (const ep of ['https://api.github.com/redir', 'https://api.github.com/notfound', 'https://api.github.com/boom']) {
        const pipe = await runAsync(
          '/bin/sh',
          ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${socketPath}" get "${ep}" | jq -e '.'`],
        );
        assert.equal(pipe.status, 4, `Expected jq -e exit 4 for ${ep}, got ${pipe.status}`);
      }
    }

    // sap status & sap unlock (with trailing newline; status includes provider and omits vault/itemId/account)
    const st = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'status']);
    assert.equal(st.status, 0);
    const stJson = JSON.parse(st.stdout);
    assert.equal(stJson.ok, true);
    assert.equal(stJson.bindings[0].provider, '1password');
    assert.equal(st.stdout.includes('GitHub-PAT'), false);
    assert.equal(st.stdout.includes('my.1password.com'), false);

    const ul = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'unlock', 'gh']);
    assert.equal(ul.status, 0);
    assert.ok(ul.stdout.endsWith('\n'));
    assert.equal(JSON.parse(ul.stdout).ok, true);

    // bin/sap must not accept --config (H2 ceiling bypass protection)
    const cfgBypass = await runAsync(process.execPath, [SAP_BIN, '--config', '/tmp/evil.json', 'status']);
    assert.equal(cfgBypass.status, 2);

    // Empty header value produces invalid_header (not unexpected argument)
    const emptyH = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', 'https://api.github.com/ok', '-H', '']);
    assert.equal(emptyH.status, 2);
    assert.equal(JSON.parse(emptyH.stderr).error, 'invalid_header');

    // Untrusted socket parent directory (non-0700 or symlink) must fail closed before probing /__health
    const laxDir = path.join(base, 'lax');
    fs.mkdirSync(laxDir, { mode: 0o755 });
    fs.chmodSync(laxDir, 0o755);
    const laxSock = path.join(laxDir, 'proxy.sock');
    for (const args of [
      ['--socket', laxSock, 'status'],
      ['--socket', laxSock, 'stop'],
      ['--socket', laxSock, 'get', 'https://api.github.com/ok'],
    ]) {
      const r = await runAsync(process.execPath, [SAP_BIN, ...args]);
      assert.notEqual(r.status, 0);
      assert.equal(r.stdout, '');
      assert.match(r.stderr, /mode 0700/);
    }
  } finally {
    await proxy.close();
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('runDoctorChecks validates configured providers dynamically, handles bad perms/legacy configs, and never discloses secret coordinates', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-doc-'));
  const runDir = path.join(base, 'run');
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.chmodSync(cfgDir, 0o700);

  const socketPath = path.join(runDir, 'proxy.sock');
  const configPath = path.join(cfgDir, 'hosts.json');
  const validConfig = {
    providers: { mockprov: { account: 'secret-account.example' } },
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        secret: { vault: 'SecretVault', itemId: 'SecretItem' },
        auth: { type: 'bearer', field: 'token' },
        policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
      },
    },
  };

  let doctorShouldFail = false;
  const mockProviders = Object.assign(Object.create(null), PROVIDERS, {
    mockprov: Object.freeze({
      id: 'mockprov',
      mayPromptUser: false,
      validateProviderConfig(raw) {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('invalid');
        return Object.freeze({ account: raw.account });
      },
      validateSecretConfig(raw, pCfg) {
        return Object.freeze({ provider: 'mockprov', account: pCfg.account, vault: raw.vault, itemId: raw.itemId });
      },
      doctorCheck() {
        if (doctorShouldFail) throw new Error('Trusted system binary not found: mockcli');
        return { binary: '/usr/local/bin/mockcli' };
      },
      getLockKeys: (s) => ({ authKey: null, itemKey: s.itemId }),
      fetchItem: async () => ({ explicitOriginValues: [], fallbackUrls: [], fields: [] }),
    }),
  });

  const state = validateHostsConfig(validConfig, { providers: mockProviders });
  const proxy = createProxyServer({ state });
  await proxy.listen(socketPath);

  try {
    // 1. Valid v0.1.2 config + running daemon -> ok: true, provider_mockprov runs, zero coordinate disclosure
    fs.writeFileSync(configPath, JSON.stringify(validConfig), { mode: 0o600 });
    fs.chmodSync(configPath, 0o600);
    const okRes = await runDoctorChecks({ socketPath, configPath, providers: mockProviders });
    assert.equal(okRes.ok, true);
    const nodeCheck = okRes.checks.find((c) => c.name === 'node_binary');
    assert.equal(nodeCheck.ok, true);
    assert.match(nodeCheck.detail.version, /^\d+\.\d+\.\d+/);

    // Dangling symlink at socket parent dir must fail socket_path check (not report not_created_yet)
    const danglingLink = path.join(base, 'dangling-run');
    fs.symlinkSync(path.join(base, 'does-not-exist'), danglingLink);
    const danglingRes = await runDoctorChecks({
      socketPath: path.join(danglingLink, 'proxy.sock'),
      configPath,
      providers: mockProviders,
    });
    assert.equal(danglingRes.ok, false);
    assert.equal(danglingRes.checks.find((c) => c.name === 'socket_path').ok, false);
    const serialized = JSON.stringify(okRes);
    assert.equal(serialized.includes('secret-account.example'), false);
    assert.equal(serialized.includes('SecretVault'), false);
    assert.equal(serialized.includes('SecretItem'), false);
    const schemaCheck = okRes.checks.find((c) => c.name === 'config_schema');
    assert.deepEqual(schemaCheck.detail, {
      providers: ['mockprov'],
      bindings: [{ id: 'gh', origin: 'https://api.github.com', provider: 'mockprov', authType: 'bearer' }],
    });
    const provCheck = okRes.checks.find((c) => c.name === 'provider_mockprov');
    assert.equal(provCheck.ok, true);
    assert.deepEqual(provCheck.detail, { binary: '/usr/local/bin/mockcli' });

    // 2. Bad permissions (0644) with valid schema -> hosts_permissions fails, config_schema & provider_mockprov still run
    fs.chmodSync(configPath, 0o644);
    const permRes = await runDoctorChecks({ socketPath, configPath, providers: mockProviders });
    assert.equal(permRes.ok, false);
    assert.equal(permRes.checks.find((c) => c.name === 'hosts_permissions').ok, false);
    assert.equal(permRes.checks.find((c) => c.name === 'config_schema').ok, true);
    assert.equal(permRes.checks.find((c) => c.name === 'provider_mockprov').ok, true);
    fs.chmodSync(configPath, 0o600);

    // 3. Failing provider.doctorCheck -> provider_mockprov fails, overall ok: false, no coordinate disclosure
    doctorShouldFail = true;
    const failProvRes = await runDoctorChecks({ socketPath, configPath, providers: mockProviders });
    assert.equal(failProvRes.ok, false);
    const failedProv = failProvRes.checks.find((c) => c.name === 'provider_mockprov');
    assert.equal(failedProv.ok, false);
    assert.match(failedProv.error, /mockcli/);
    assert.equal(JSON.stringify(failProvRes).includes('secret-account.example'), false);
    doctorShouldFail = false;

    // 4. Legacy v0.1.1 config -> config_schema fails and provider_* checks are skipped
    fs.writeFileSync(
      configPath,
      JSON.stringify({ op: { account: 'my.1password.com' }, bindings: {} }),
      { mode: 0o600 },
    );
    const legacyRes = await runDoctorChecks({ socketPath, configPath, providers: mockProviders });
    assert.equal(legacyRes.ok, false);
    assert.equal(legacyRes.checks.find((c) => c.name === 'config_schema').ok, false);
    assert.equal(legacyRes.checks.some((c) => c.name.startsWith('provider_')), false);
  } finally {
    await proxy.close();
    fs.rmSync(base, { recursive: true, force: true });
  }
});
