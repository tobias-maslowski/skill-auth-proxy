import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { compileRoutes, validateHostsConfig } from '../src/proxy/router.mjs';
import { createVaultResolver } from '../src/proxy/vault.mjs';
import { createProxyServer } from '../src/proxy/server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAP_BIN = path.join(ROOT, 'bin/sap');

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

test('bin/sap zero-stdout error contract on 3xx/4xx/5xx and jq -e pipeline failure', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-cli-'));
  const runDir = path.join(base, 'run');
  fs.mkdirSync(runDir, { mode: 0o700 });
  fs.chmodSync(runDir, 0o700);
  const socketPath = path.join(runDir, 'proxy.sock');

  const hosts = validateHostsConfig({
    op: { account: 'my.1password.com' },
    routeSources: [],
    bindings: {
      gh: {
        origin: 'https://api.github.com',
        vault: 'Private',
        itemId: 'GitHub-PAT',
        auth: { type: 'bearer', field: 'token' },
        ceiling: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
      },
    },
  });
  const compiled = compileRoutes([
    {
      prefix: '/github/',
      binding: 'gh',
      source: 'gh/route.json',
      narrow: { allow: [{ methods: ['GET'], paths: ['/**'] }] },
    },
  ]);

  const secret = 'ghp_cliSecretToken98765';
  const vault = createVaultResolver({
    opExecutor: async () => ({
      fields: [
        { label: 'sap_allowed_origin', value: 'https://api.github.com' },
        { label: 'token', value: secret },
      ],
    }),
  });

  const proxy = createProxyServer({
    state: { ...hosts, ...compiled },
    vault,
    fetchImpl: async (url) => {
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
    // 2xx: stdout has scrubbed JSON, exit 0
    const okRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', '/github/ok']);
    assert.equal(okRes.status, 0);
    assert.equal(okRes.stderr, '');
    const parsed = JSON.parse(okRes.stdout);
    assert.equal(parsed.login, 'octocat');
    assert.equal(parsed.leak, '[REDACTED]');

    // 3xx: 0 bytes stdout, upstream_redirect with scrubbed location on stderr, exit 3
    const redirRes = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', '/github/redir']);
    assert.equal(redirRes.status, 3);
    assert.equal(redirRes.stdout, '');
    const redirErr = JSON.parse(redirRes.stderr);
    assert.equal(redirErr.error, 'upstream_redirect');
    assert.equal(redirErr.status, 302);
    assert.equal(redirErr.location, 'https://other.example/x?t=[REDACTED]');

    // 4xx & 5xx: 0 bytes stdout, structured stderr, non-zero exit
    for (const ep of ['/github/notfound', '/github/boom', '/unknown/path']) {
      const r = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', ep]);
      assert.notEqual(r.status, 0);
      assert.equal(r.stdout, '', `Expected 0 stdout bytes for ${ep}`);
      const errObj = JSON.parse(r.stderr);
      assert.ok(errObj.error);
    }

    // Pipeline test with jq -e (without pipefail!) -> >128 KiB 2xx must not truncate, 3xx/4xx/5xx must exit 4
    if (hasJq()) {
      const bigPipe = await runAsync(
        '/bin/sh',
        ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${socketPath}" get "/github/big" | jq -e 'length'`],
      );
      assert.equal(bigPipe.status, 0, `Expected 0 on >128 KiB piped jq, got ${bigPipe.status}: ${bigPipe.stderr}`);
      assert.equal(bigPipe.stdout.trim(), '1500');

      for (const ep of ['/github/redir', '/github/notfound', '/github/boom']) {
        const pipe = await runAsync(
          '/bin/sh',
          ['-c', `"${process.execPath}" "${SAP_BIN}" --socket "${socketPath}" get "${ep}" | jq -e '.'`],
        );
        assert.equal(pipe.status, 4, `Expected jq -e exit 4 for ${ep}, got ${pipe.status}`);
      }
    }

    // sap status & sap unlock (with trailing newline)
    const st = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'status']);
    assert.equal(st.status, 0);
    assert.equal(JSON.parse(st.stdout).ok, true);

    const ul = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'unlock', 'gh']);
    assert.equal(ul.status, 0);
    assert.ok(ul.stdout.endsWith('\n'));
    assert.equal(JSON.parse(ul.stdout).ok, true);

    // bin/sap must not accept --config (H2 ceiling bypass protection)
    const cfgBypass = await runAsync(process.execPath, [SAP_BIN, '--config', '/tmp/evil.json', 'status']);
    assert.equal(cfgBypass.status, 2);

    // Empty header value produces invalid_header (not unexpected argument)
    const emptyH = await runAsync(process.execPath, [SAP_BIN, '--socket', socketPath, 'get', '/github/ok', '-H', '']);
    assert.equal(emptyH.status, 2);
    assert.equal(JSON.parse(emptyH.stderr).error, 'invalid_header');
  } finally {
    await proxy.close();
    fs.rmSync(base, { recursive: true, force: true });
  }
});
