import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  appendAuditLog,
  buildRedactionPatterns,
  forwardUpstream,
  scrubBuffer,
} from '../src/proxy/forward.mjs';

test('scrubs raw, base64, base64url, URL, JSON-escaped, and 3-byte quantum-shifted Basic auth', () => {
  const user = 'user'; // "user:" is 5 bytes -> 5 % 3 === 2 (shifts every bit of password in base64)
  const pass = 's3cr/et&"val<123>';
  const compositeBasic = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');

  const patterns = buildRedactionPatterns([pass, compositeBasic]);
  const payload = [
    `raw=${pass}`,
    `b64=${Buffer.from(pass).toString('base64')}`,
    `b64url=${Buffer.from(pass).toString('base64url')}`,
    `url=${encodeURIComponent(pass)}`,
    `json=${JSON.stringify(pass).slice(1, -1)}`,
    `jsonSlash=${JSON.stringify(pass).slice(1, -1).replaceAll('/', '\\/')}`,
    `jsonHtml=${JSON.stringify(pass).slice(1, -1).replaceAll('&', '\\u0026').replaceAll('<', '\\u003c').replaceAll('>', '\\u003e')}`,
    `basic=${compositeBasic}`,
  ].join('\n');

  const scrubbed = scrubBuffer(Buffer.from(payload, 'utf8'), patterns.buffers).toString('utf8');
  for (const line of scrubbed.split('\n')) {
    assert.ok(line.endsWith('=[REDACTED]'), `Expected line to be redacted: ${line}`);
  }
});

test('gzip-decompressed response strips Content-Encoding/Set-Cookie and recomputes Content-Length', async () => {
  const secret = 'ghp_secretTokenValue999';
  const plainBody = JSON.stringify({ echoed: secret, ok: true });
  const gzipped = zlib.gzipSync(Buffer.from(plainBody, 'utf8'));

  const upstream = http.createServer((req, res) => {
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-encoding': 'gzip',
      'content-length': String(gzipped.length),
      'set-cookie': 'sid=abc; HttpOnly',
      'x-echo': secret,
    });
    res.end(gzipped);
  });

  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const { port } = upstream.address();

  try {
    const res = await forwardUpstream({
      routed: {
        method: 'GET',
        upstreamUrl: `http://127.0.0.1:${port}/test`,
        forwardHeaders: {},
        binding: { maxResponseBodyBytes: 1024 * 1024 },
      },
      cred: {
        headerName: 'authorization',
        headerValue: `Bearer ${secret}`,
        secrets: [secret],
      },
    });

    assert.equal(res.status, 200);
    assert.equal(res.headers['content-encoding'], undefined);
    assert.equal(res.headers['set-cookie'], undefined);
    assert.equal(res.headers['x-echo'], '[REDACTED]');
    assert.equal(Number(res.headers['content-length']), res.body.length);

    const parsed = JSON.parse(res.body.toString('utf8'));
    assert.equal(parsed.echoed, '[REDACTED]');
    assert.equal(parsed.ok, true);
  } finally {
    await new Promise((r) => upstream.close(r));
  }
});

test('enforces maxResponseBodyBytes during streaming decompression and scrubs 3xx Location', async () => {
  const secret = 'tok_redirectSecret9999';
  const huge = Buffer.alloc(4096, 'A');

  const resTooBig = await forwardUpstream({
    routed: {
      method: 'GET',
      upstreamUrl: 'https://example.test/big',
      forwardHeaders: {},
      binding: { maxResponseBodyBytes: 512 },
    },
    cred: { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] },
    fetchImpl: async () => new Response(huge, { status: 200 }),
  }).catch((e) => e);

  assert.equal(resTooBig.code, 'response_too_large');
  assert.equal(resTooBig.status, 502);

  const redir = await forwardUpstream({
    routed: {
      method: 'GET',
      upstreamUrl: 'https://example.test/go',
      forwardHeaders: {},
      binding: { maxResponseBodyBytes: 1024 },
    },
    cred: { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] },
    fetchImpl: async () =>
      new Response(null, {
        status: 302,
        headers: { location: `https://evil.example/cb?token=${secret}` },
      }),
  });

  assert.equal(redir.status, 302);
  assert.equal(redir.headers.location, 'https://evil.example/cb?token=[REDACTED]');
});

test('appendAuditLog writes 0600 JSONL with pathname + queryKeys only and fails safely on lax dir', () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-audit-'));
  const privDir = path.join(base, 'priv');
  fs.mkdirSync(privDir, { mode: 0o700 });
  fs.chmodSync(privDir, 0o700);
  const logPath = path.join(privDir, 'audit.jsonl');
  try {
    appendAuditLog(logPath, {
      bindingId: 'gh',
      origin: 'https://api.github.com',
      method: 'GET',
      pathname: '/user/repos',
      queryKeys: ['per_page'],
      status: 200,
      decision: 'allow',
    });
    const st = fs.lstatSync(logPath);
    assert.equal(st.mode & 0o777, 0o600);
    const entry = JSON.parse(fs.readFileSync(logPath, 'utf8').trim());
    assert.equal(entry.origin, 'https://api.github.com');
    assert.equal(entry.pathname, '/user/repos');
    assert.deepEqual(entry.queryKeys, ['per_page']);
    assert.equal(entry.status, 200);

    // Must not throw on non-0700 directory
    const laxDir = path.join(base, 'lax');
    fs.mkdirSync(laxDir, { mode: 0o755 });
    fs.chmodSync(laxDir, 0o755);
    assert.doesNotThrow(() => appendAuditLog(path.join(laxDir, 'audit.jsonl'), { status: 200 }));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('204 No Content omits Content-Length and HEAD preserves upstream Content-Length', async () => {
  const secret = 'tok_headNoBody12345';
  const r204 = await forwardUpstream({
    routed: { method: 'DELETE', upstreamUrl: 'https://example.test/item/1', forwardHeaders: {}, binding: { maxResponseBodyBytes: 1024 } },
    cred: { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] },
    fetchImpl: async () => new Response(null, { status: 204 }),
  });
  assert.equal(r204.status, 204);
  assert.equal(r204.headers['content-length'], undefined);

  const rHead = await forwardUpstream({
    routed: { method: 'HEAD', upstreamUrl: 'https://example.test/item/1', forwardHeaders: {}, binding: { maxResponseBodyBytes: 1024 } },
    cred: { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] },
    fetchImpl: async () => new Response(null, { status: 200, headers: { 'content-length': '42' } }),
  });
  assert.equal(rHead.status, 200);
  assert.equal(rHead.headers['content-length'], '42');
});

test('forwardUpstream classifies timeout as 504 upstream_timeout and surfaces scrubbed cause.code', async () => {
  const secret = 'tok_fetchErrSecret999';
  const baseArgs = {
    routed: { method: 'GET', upstreamUrl: 'https://example.test/x', forwardHeaders: {}, binding: { maxResponseBodyBytes: 1024 } },
    cred: { headerName: 'authorization', headerValue: `Bearer ${secret}`, secrets: [secret] },
  };

  await assert.rejects(
    () =>
      forwardUpstream({
        ...baseArgs,
        timeoutMs: 30,
        fetchImpl: (_url, { signal }) =>
          new Promise((_, reject) => {
            signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
          }),
      }),
    (err) => {
      assert.equal(err.status, 504);
      assert.equal(err.code, 'upstream_timeout');
      return true;
    },
  );

  await assert.rejects(
    () =>
      forwardUpstream({
        ...baseArgs,
        fetchImpl: async () => {
          const cause = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
          throw Object.assign(new Error(`fetch failed with ${secret}`), { cause });
        },
      }),
    (err) => {
      assert.equal(err.status, 502);
      assert.equal(err.code, 'upstream_error');
      assert.match(err.message, /ECONNREFUSED/);
      assert.equal(err.message.includes(secret), false);
      assert.match(err.message, /\[REDACTED\]/);
      return true;
    },
  );
});

test('appendAuditLog rejects non-regular files (FIFO) without blocking', () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-audit-fifo-'));
  try {
    fs.chmodSync(base, 0o700);
    const fifoPath = path.join(base, 'audit.jsonl');
    execFileSync('/usr/bin/mkfifo', ['-m', '600', fifoPath]);
    const t0 = Date.now();
    assert.doesNotThrow(() => appendAuditLog(fifoPath, { bindingId: 'b', status: 200, decision: 'allow' }));
    assert.ok(Date.now() - t0 < 2000, 'O_NONBLOCK must prevent hanging on a FIFO with no reader');
    assert.equal(fs.lstatSync(fifoPath).isFIFO(), true);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
