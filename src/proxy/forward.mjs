import fs from 'node:fs';
import path from 'node:path';
import { currentUid, formUrlEncodeComponent, verifyPrivateDir } from '../shared/runtime.mjs';

const REDACTED_STR = '[REDACTED]';
const REDACTED_BUF = Buffer.from(REDACTED_STR, 'utf8');
const STRIPPED_RESPONSE_HEADERS = new Set([
  'content-encoding', 'transfer-encoding', 'set-cookie', 'set-cookie2', 'content-length', 'x-skill-proxy-error',
]);

export function buildRedactionPatterns(secrets) {
  const unique = new Set();
  for (const raw of secrets) {
    if (typeof raw !== 'string' || Buffer.byteLength(raw, 'utf8') < 8) continue;
    const buf = Buffer.from(raw, 'utf8');
    const urlEnc = encodeURIComponent(raw);
    const urlEncLower = urlEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    const formUrlEnc = formUrlEncodeComponent(raw);
    const formUrlEncLower = formUrlEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    const formUrlEncStar = formUrlEnc.replaceAll('*', '%2A');
    const formUrlEncStarLower = formUrlEncStar.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    const jsonEsc = JSON.stringify(raw).slice(1, -1);
    const jsonSlash = jsonEsc.replaceAll('/', '\\/');
    const htmlEsc = (s) => s.replaceAll('&', '\\u0026').replaceAll('<', '\\u003c').replaceAll('>', '\\u003e');
    for (const f of [
      raw,
      buf.toString('base64'),
      buf.toString('base64url'),
      urlEnc,
      urlEncLower,
      formUrlEnc,
      formUrlEncLower,
      formUrlEncStar,
      formUrlEncStarLower,
      jsonEsc,
      jsonSlash,
      htmlEsc(jsonEsc),
      htmlEsc(jsonSlash),
    ]) {
      if (f && Buffer.byteLength(f, 'utf8') >= 8) unique.add(f);
    }
  }
  const strings = Array.from(unique).sort((a, b) => b.length - a.length);
  return { strings, buffers: strings.map((s) => Buffer.from(s, 'utf8')) };
}

export function scrubBuffer(input, patternBuffers) {
  let buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  for (const pat of patternBuffers) {
    if (pat.length === 0 || buf.length < pat.length) continue;
    let idx = buf.indexOf(pat);
    if (idx === -1) continue;
    const parts = [];
    let pos = 0;
    while (idx !== -1) {
      if (idx > pos) parts.push(buf.subarray(pos, idx));
      parts.push(REDACTED_BUF);
      pos = idx + pat.length;
      idx = buf.indexOf(pat, pos);
    }
    if (pos < buf.length) parts.push(buf.subarray(pos));
    buf = Buffer.concat(parts);
  }
  return buf;
}

export function scrubString(input, patternStrings) {
  let out = String(input);
  for (const pat of patternStrings) if (out.includes(pat)) out = out.replaceAll(pat, REDACTED_STR);
  return out;
}

export function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let aborted = false;
    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        req.resume();
        return reject(Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), { status: 413, code: 'request_too_large' }));
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!aborted) resolve(total === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, total)); });
    req.on('error', (err) => { if (!aborted) reject(err); });
  });
}

async function readResponseBodyCapped(res, maxBytes, controller) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        controller.abort();
        await reader.cancel().catch(() => {});
        throw Object.assign(new Error(`Upstream decompressed response exceeds ${maxBytes} bytes`), { status: 502, code: 'response_too_large' });
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    reader.releaseLock();
  }
  return total === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, total);
}

export async function forwardUpstream({ routed, cred, activeSecrets = [], reqBody = Buffer.alloc(0), fetchImpl = fetch, timeoutMs = 30_000 }) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const headers = { ...routed.forwardHeaders, [cred.headerName]: cred.headerValue };
  const patterns = buildRedactionPatterns([...cred.secrets, ...activeSecrets]);

  try {
    const res = await fetchImpl(routed.upstreamUrl, {
      method: routed.method,
      headers,
      body: reqBody.length > 0 ? new Uint8Array(reqBody) : undefined,
      redirect: 'manual',
      signal: controller.signal,
    });

    const isNoBodyStatus = res.status === 204 || res.status === 304 || (res.status >= 100 && res.status < 200);
    const isHead = routed.method === 'HEAD';
    const rawBody = isNoBodyStatus || isHead ? Buffer.alloc(0) : await readResponseBodyCapped(res, routed.binding.maxResponseBodyBytes, controller);
    if ((isNoBodyStatus || isHead) && res.body) await res.body.cancel().catch(() => {});

    const scrubbedBody = isNoBodyStatus || isHead ? Buffer.alloc(0) : scrubBuffer(rawBody, patterns.buffers);

    const outHeaders = Object.create(null);
    for (const [k, v] of res.headers.entries()) {
      const lower = k.toLowerCase();
      if (STRIPPED_RESPONSE_HEADERS.has(lower)) continue;
      outHeaders[lower] = scrubString(v, patterns.strings);
    }

    if (isHead) {
      const upstreamLen = res.headers.get('content-length');
      if (upstreamLen && /^\d+$/.test(upstreamLen) && !res.headers.get('content-encoding')) {
        outHeaders['content-length'] = upstreamLen;
      }
    } else if (!isNoBodyStatus) {
      outHeaders['content-length'] = String(scrubbedBody.length);
    }

    return { status: res.status, headers: outHeaders, body: scrubbedBody };
  } catch (err) {
    if (err?.code === 'response_too_large') throw err;
    if (timedOut) {
      throw Object.assign(new Error(`Upstream request timed out after ${timeoutMs}ms`), {
        status: 504,
        code: 'upstream_timeout',
      });
    }
    const rawCauseCode = err?.cause?.code || err?.cause?.errors?.[0]?.code;
    const baseMsg = scrubString(err?.message || 'Upstream fetch failed', patterns.strings);
    const msg = rawCauseCode
      ? `${baseMsg} (${scrubString(String(rawCauseCode), patterns.strings)})`
      : baseMsg;
    throw Object.assign(new Error(msg), {
      status: err?.status || 502,
      code: err?.code || 'upstream_error',
    });
  } finally {
    clearTimeout(timer);
  }
}

export function appendAuditLog(auditPath, entry) {
  if (!auditPath) return;
  let fd;
  try {
    verifyPrivateDir(path.dirname(auditPath));
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
    fd = fs.openSync(auditPath, flags, 0o600);
    const st = fs.fstatSync(fd);
    if (st.uid !== currentUid()) throw new Error('Audit log not owned by current user');
    if ((st.mode & 0o777) !== 0o600) fs.fchmodSync(fd, 0o600);
    const record = {
      timestamp: new Date().toISOString(),
      bindingId: entry.bindingId ?? null,
      origin: entry.origin ?? null,
      method: entry.method ?? null,
      pathname: entry.pathname ?? null,
      queryKeys: entry.queryKeys ?? [],
      status: entry.status ?? 0,
      decision: entry.decision ?? 'deny',
      errorCode: entry.errorCode ?? null,
    };
    if (entry.confirmMode !== undefined) record.confirmMode = entry.confirmMode;
    if (entry.confirmOutcome !== undefined) record.confirmOutcome = entry.confirmOutcome;
    if (entry.graphql && typeof entry.graphql === 'object') {
      record.graphql = {
        operationType: entry.graphql.operationType ?? null,
        operationName: entry.graphql.operationName ?? null,
        rootFields: Array.isArray(entry.graphql.rootFields) ? entry.graphql.rootFields : [],
        documentHash: entry.graphql.documentHash ?? null,
        ...(Number.isInteger(entry.graphql.totalRootFields) ? { totalRootFields: entry.graphql.totalRootFields } : {}),
      };
    }
    if (entry.oauth && typeof entry.oauth === 'object') {
      const oauthRecord = {};
      if (typeof entry.oauth.event === 'string') oauthRecord.event = entry.oauth.event;
      if (typeof entry.oauth.flow === 'string') oauthRecord.flow = entry.oauth.flow;
      if (typeof entry.oauth.grantType === 'string') oauthRecord.grantType = entry.oauth.grantType;
      if (Array.isArray(entry.oauth.bindings)) {
        oauthRecord.bindings = entry.oauth.bindings.filter((x) => typeof x === 'string');
      }
      if (Object.keys(oauthRecord).length > 0) record.oauth = oauthRecord;
    }
    fs.writeSync(fd, JSON.stringify(record) + '\n', undefined, 'utf8');
  } catch (err) {
    process.stderr.write(`audit_log_warning: ${err.message}\n`);
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch {}
  }
}
