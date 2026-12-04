import crypto from 'node:crypto';
import { CONTROL_RE } from '../shared/runtime.mjs';
import { COOKIE_NAME_RE, extractRawSetCookieSecrets } from './cookies.mjs';
import { asciiLower, BASELINE_SAFE_HEADERS, encodePcharSegment, isForbiddenHeader } from './url-guards.mjs';

// ADR-0011: binding-level anti-CSRF token injection. The token is fetched, cached, injected, and scrubbed
// entirely inside the daemon; callers can neither read nor set it.

export const CSRF_WRITE_METHODS = Object.freeze(['POST', 'PUT', 'PATCH', 'DELETE']);
export const CSRF_REFRESH_STATUSES = Object.freeze([400, 403, 419]);
export const CSRF_FETCH_TIMEOUT_MS = 15_000;
export const CSRF_MAX_FETCH_BYTES = 64 * 1024;
export const CSRF_MIN_TOKEN_BYTES = 8;
export const CSRF_MAX_TOKEN_BYTES = 4096;
const DEFAULT_TTL_SECONDS = 300;
const MIN_TTL_SECONDS = 30;
const MAX_TTL_SECONDS = 3600;
const REFRESH_COOLDOWN_MS = 60_000;
const RETIRED_TTL_MS = 600_000;
const MAX_RETIRED_TOKENS = 128;
const MAX_RETIRED_RAW_SET_COOKIES_PER_FETCH = 16;
const MAX_SOURCE_HEADERS = 16;
const MAX_POINTER_CHARS = 512;
const MAX_SOURCE_PATH_CHARS = 2048;

const ALLOWED_CSRF_KEYS = new Set(['source', 'header', 'methods', 'ttlSeconds', 'refreshOnStatus']);
const ALLOWED_SOURCE_KEYS = {
  json: new Set(['type', 'method', 'path', 'pointer', 'headers']),
  header: new Set(['type', 'method', 'path', 'name', 'headers']),
  cookie: new Set(['type', 'name']),
};
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const BAD_SOURCE_PATH_RE = /[*?#\\;%\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
const TOKEN_VALUE_RE = /^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/;
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class CsrfError extends Error {
  constructor(code, message, bindingId) {
    super(message);
    this.name = 'CsrfError';
    this.code = code;
    this.status = 502;
    this.remediation = `Run: sap doctor --probe ${bindingId}`;
  }
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertNoUnknownKeys(obj, allowed, label) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) throw new Error(`Unknown key "${key}" in ${label}`);
  }
}

function validateSourcePath(p, label) {
  if (
    typeof p !== 'string' ||
    !p.startsWith('/') ||
    p.length > MAX_SOURCE_PATH_CHARS ||
    p.includes('//') ||
    BAD_SOURCE_PATH_RE.test(p)
  ) {
    throw new Error(`${label} must be a literal absolute path without wildcards, query, fragment, //, \\, %, ;, or control chars`);
  }
  const hasTrailingSlash = p.length > 1 && p.endsWith('/');
  const trimmed = hasTrailingSlash ? p.slice(1, -1) : p.slice(1);
  const segments = trimmed === '' ? [] : trimmed.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new Error(`${label} must not contain empty, "." or ".." segments`);
  }
  const encoded = '/' + segments.map(encodePcharSegment).join('/') + (hasTrailingSlash ? '/' : '');
  return { path: p, segments, encodedPath: encoded };
}

function validatePointer(ptr, label) {
  if (
    typeof ptr !== 'string' ||
    ptr.length > MAX_POINTER_CHARS ||
    (ptr !== '' && !ptr.startsWith('/')) ||
    CONTROL_RE.test(ptr) ||
    /~(?![01])/.test(ptr)
  ) {
    throw new Error(`${label} must be an RFC 6901 JSON pointer ("" or starting with "/", <= ${MAX_POINTER_CHARS} chars)`);
  }
  return ptr;
}

function authHeaderName(auth) {
  if (auth?.type === 'header') return auth.headerName;
  if (auth?.type === 'cookie') return 'cookie';
  return 'authorization';
}

function validateSourceHeaders(raw, auth, label) {
  if (raw === undefined) return Object.freeze(Object.create(null));
  if (!isPlainObject(raw)) throw new Error(`${label} must be a JSON object`);
  const entries = Object.entries(raw);
  if (entries.length > MAX_SOURCE_HEADERS) throw new Error(`${label} must contain at most ${MAX_SOURCE_HEADERS} entries`);
  const out = Object.create(null);
  for (const [k, v] of entries) {
    if (!HEADER_NAME_RE.test(k) || FORBIDDEN_OBJECT_KEYS.has(k)) {
      throw new Error(`${label} contains invalid header name "${k}"`);
    }
    const lower = asciiLower(k);
    if (isForbiddenHeader(lower) || lower === authHeaderName(auth)) {
      throw new Error(`${label} forbids header "${k}"`);
    }
    if (Object.hasOwn(out, lower)) throw new Error(`${label} contains duplicate header "${lower}"`);
    if (typeof v !== 'string' || v.length > 1024 || CONTROL_RE.test(v)) {
      throw new Error(`${label}.${k} must be a string (<=1024 chars) without control characters`);
    }
    out[lower] = v;
  }
  return Object.freeze(out);
}

/** Validates a raw `bindings.<id>.csrf` block. Unknown keys and out-of-range values fail closed. */
export function validateCsrfConfig(raw, { origin, auth, policy = null, label = 'csrf' }) {
  if (!isPlainObject(raw)) throw new Error(`${label} must be a JSON object`);
  assertNoUnknownKeys(raw, ALLOWED_CSRF_KEYS, label);

  const src = raw.source;
  if (!isPlainObject(src)) throw new Error(`${label}.source must be a JSON object`);
  if (typeof src.type !== 'string' || !Object.hasOwn(ALLOWED_SOURCE_KEYS, src.type)) {
    throw new Error(`${label}.source.type must be "json", "header", or "cookie"`);
  }
  assertNoUnknownKeys(src, ALLOWED_SOURCE_KEYS[src.type], `${label}.source`);

  let source;
  if (src.type === 'cookie') {
    if (auth?.type !== 'cookie') {
      throw new Error(`${label}.source.type "cookie" requires auth.type "cookie"`);
    }
    if (typeof src.name !== 'string' || !COOKIE_NAME_RE.test(src.name)) {
      throw new Error(`${label}.source.name must be a valid cookie name`);
    }
    source = { type: 'cookie', name: src.name };
  } else {
    if (src.method !== undefined && src.method !== 'GET') {
      throw new Error(`${label}.source.method must be "GET"`);
    }
    const { path, segments, encodedPath } = validateSourcePath(src.path, `${label}.source.path`);
    const headers = validateSourceHeaders(src.headers, auth, `${label}.source.headers`);
    source = { type: src.type, method: 'GET', path, segments, encodedPath, headers };
    if (src.type === 'json') {
      source.pointer = validatePointer(src.pointer, `${label}.source.pointer`);
    } else {
      if (typeof src.name !== 'string' || !HEADER_NAME_RE.test(src.name)) {
        throw new Error(`${label}.source.name must be a valid header name`);
      }
      source.name = asciiLower(src.name);
    }
  }

  if (typeof raw.header !== 'string' || !HEADER_NAME_RE.test(raw.header)) {
    throw new Error(`${label}.header must be a valid header name`);
  }
  const header = asciiLower(raw.header);
  if (
    isForbiddenHeader(header) ||
    header === 'proxy-authorization' ||
    BASELINE_SAFE_HEADERS.has(header) ||
    header === authHeaderName(auth)
  ) {
    throw new Error(`${label}.header "${raw.header}" is forbidden (reserved, auth, or caller-controlled header)`);
  }
  if ((policy?.allowHeaders ?? []).some((h) => typeof h === 'string' && asciiLower(h) === header)) {
    throw new Error(`${label}.header "${raw.header}" must not also appear in policy.allowHeaders`);
  }

  let methods = CSRF_WRITE_METHODS.slice();
  if (raw.methods !== undefined) {
    if (!Array.isArray(raw.methods) || raw.methods.length === 0 || raw.methods.some((m) => !CSRF_WRITE_METHODS.includes(m))) {
      throw new Error(`${label}.methods must be a non-empty subset of ${CSRF_WRITE_METHODS.join(', ')}`);
    }
    methods = Array.from(new Set(raw.methods));
  }

  let ttlSeconds = DEFAULT_TTL_SECONDS;
  if (raw.ttlSeconds !== undefined) {
    if (!Number.isInteger(raw.ttlSeconds) || raw.ttlSeconds < MIN_TTL_SECONDS || raw.ttlSeconds > MAX_TTL_SECONDS) {
      throw new Error(`${label}.ttlSeconds must be an integer between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}`);
    }
    ttlSeconds = raw.ttlSeconds;
  }

  let refreshOnStatus = [403];
  if (raw.refreshOnStatus !== undefined) {
    if (!Array.isArray(raw.refreshOnStatus) || raw.refreshOnStatus.some((s) => !CSRF_REFRESH_STATUSES.includes(s))) {
      throw new Error(`${label}.refreshOnStatus must be a subset of ${CSRF_REFRESH_STATUSES.join(', ')}`);
    }
    refreshOnStatus = Array.from(new Set(raw.refreshOnStatus));
  }

  const normalized = { source, header, methods, ttlSeconds, refreshOnStatus };
  const fingerprint = crypto
    .createHash('sha256')
    .update(JSON.stringify({ origin, authType: auth?.type ?? null, ...normalized }))
    .digest('hex');
  return { ...normalized, fingerprint };
}

/**
 * ADR-0011: the token endpoint and the header-source token name are reserved per origin, not per binding:
 * a second binding on the same origin must not be able to read the token. Called once at config load.
 */
export function attachCsrfOriginGuards(bindings) {
  const byOrigin = new Map();
  for (const b of Object.values(bindings)) {
    if (!b.csrf) continue;
    const g = byOrigin.get(b.origin) ?? { reservedPaths: [], responseHeaders: [] };
    const src = b.csrf.source;
    if (src.type === 'json') {
      g.reservedPaths.push({ bindingId: b.id, segments: src.segments.map(asciiLower) });
    }
    if (src.type === 'header' && !g.responseHeaders.includes(src.name)) g.responseHeaders.push(src.name);
    byOrigin.set(b.origin, g);
  }
  for (const b of Object.values(bindings)) {
    const g = byOrigin.get(b.origin);
    if (!g) continue;
    b.csrfOriginGuard = Object.freeze({
      reservedPaths: Object.freeze(g.reservedPaths.map((r) => Object.freeze({ ...r, segments: Object.freeze(r.segments) }))),
      responseHeaders: Object.freeze(g.responseHeaders.slice()),
    });
  }
  return bindings;
}

function originGuardOf(binding) {
  if (binding?.csrfOriginGuard) return binding.csrfOriginGuard;
  const src = binding?.csrf?.source;
  if (!src) return null;
  return {
    reservedPaths: src.type !== 'json' ? [] : [{ bindingId: binding.id, segments: src.segments.map(asciiLower) }],
    responseHeaders: src.type === 'header' ? [src.name] : [],
  };
}

/** Response header names that may carry a minted token for any binding on this binding's origin. */
export function csrfResponseHeadersFor(binding) {
  return originGuardOf(binding)?.responseHeaders ?? [];
}

/** Caller restrictions: the CSRF header is never caller-settable; no token endpoint on the origin is agent-reachable. */
export function checkCsrfCallerRequest(binding, segments, headers) {
  const cfg = binding?.csrf;
  if (cfg) {
    for (const name of Object.keys(headers ?? {})) {
      if (asciiLower(name) === cfg.header) {
        return {
          status: 400,
          error: 'invalid_header',
          reason: `Header "${cfg.header}" is managed by the proxy for binding "${binding.id}" and cannot be set by the caller`,
          remediation: 'Remove the header; sap injects the anti-CSRF token itself.',
        };
      }
    }
  }
  const guard = originGuardOf(binding);
  if (guard) {
    const lowerSegs = segments.map(asciiLower);
    for (const r of guard.reservedPaths) {
      if (r.segments.length === lowerSegs.length && r.segments.every((s, i) => s === lowerSegs[i])) {
        return {
          status: 403,
          error: 'policy_denied',
          reason: `/${segments.join('/')} is reserved for the anti-CSRF token fetch of binding "${r.bindingId}"`,
          remediation: 'Do not request the CSRF token endpoint; sap injects the token on writes.',
        };
      }
    }
  }
  return null;
}

function evaluatePointer(doc, pointer) {
  if (pointer === '') return { found: true, value: doc };
  let cur = doc;
  for (const rawTok of pointer.slice(1).split('/')) {
    const tok = rawTok.replaceAll('~1', '/').replaceAll('~0', '~');
    if (Array.isArray(cur)) {
      if (!/^(0|[1-9][0-9]*)$/.test(tok)) return { found: false };
      const idx = Number(tok);
      if (idx >= cur.length) return { found: false };
      cur = cur[idx];
    } else if (cur && typeof cur === 'object') {
      if (!Object.hasOwn(cur, tok)) return { found: false };
      cur = cur[tok];
    } else {
      return { found: false };
    }
  }
  return { found: true, value: cur };
}

async function readCapped(res, maxBytes, controller) {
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
        return null;
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

/**
 * One approved request may be replayed at most once in total, whether the replay is caused by a CSRF refresh
 * (refreshOnStatus) or by a 401 re-authentication (OAuth refresh / cookie re-login). Shared per request.
 */
export function createReplayBudget(max = 1) {
  let remaining = max;
  return {
    get remaining() {
      return remaining;
    },
    take() {
      if (remaining <= 0) return false;
      remaining--;
      return true;
    },
  };
}

export function clientDisconnectedError() {
  return Object.assign(new Error('Client disconnected; request aborted'), { status: 499, code: 'client_disconnected' });
}

/**
 * Lets one waiter stop waiting for shared singleflight work when its own signal aborts. `onDetach` runs once per
 * waiter that leaves early; the work itself is not cancelled here.
 */
export function detachableWait(promise, signal, onDetach = null) {
  if (!signal) return promise;
  if (signal.aborted) {
    onDetach?.();
    return Promise.reject(clientDisconnectedError());
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      onDetach?.();
      reject(clientDisconnectedError());
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (v) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        resolve(v);
      },
      (e) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        reject(e);
      },
    );
  });
}

export function createCsrfManager({
  fetchImpl = fetch,
  audit = null,
  now = () => Date.now(),
  fetchTimeoutMs = CSRF_FETCH_TIMEOUT_MS,
  maxFetchBytes = CSRF_MAX_FETCH_BYTES,
  refreshCooldownMs = REFRESH_COOLDOWN_MS,
  onAuthRejected = null,
  isCurrentCredential = null,
} = {}) {
  const slots = new Map();
  const locks = new Map();
  const retired = new Map();
  const lastRefresh = new Map();
  const epochs = new Map();
  const credIds = new WeakMap();
  let nextCredId = 1;

  function retire(token) {
    if (typeof token !== 'string') return;
    retired.delete(token);
    retired.set(token, now() + RETIRED_TTL_MS);
    while (retired.size > MAX_RETIRED_TOKENS) retired.delete(retired.keys().next().value);
  }

  function dropSlot(bindingId) {
    const slot = slots.get(bindingId);
    if (!slot) return false;
    retire(slot.token);
    slots.delete(bindingId);
    return true;
  }

  // External invalidation (401, refresh-on-status) always advances the epoch, even with no cached slot, so an
  // in-flight fetch started before it is discarded (ADR-0011 §7, S1).
  function invalidate(bindingId, expectedToken = undefined) {
    if (expectedToken !== undefined && slots.get(bindingId)?.token !== expectedToken) return false;
    const had = dropSlot(bindingId);
    epochs.set(bindingId, (epochs.get(bindingId) ?? 0) + 1);
    return had;
  }

  function staleSessionError(binding) {
    return Object.assign(
      fail(binding, 'csrf_fetch_failed', `Anti-CSRF token for "${binding.id}" was discarded because the session changed during the fetch`),
      { staleSession: true },
    );
  }

  function partitionGeneration(binding, cred) {
    return cred?.type === 'cookie' ? (cred.cookieJar.getPartitionMeta(binding.id, binding.origin)?.generation ?? null) : null;
  }

  function sessionOf(binding, cred) {
    if (cred?.type === 'cookie') {
      const meta = cred.cookieJar.getPartitionMeta(binding.id, binding.origin);
      return { generation: meta?.generation ?? null, expiresAt: meta?.sessionExpiresAt ?? null };
    }
    return { ref: cred && typeof cred === 'object' ? new WeakRef(cred) : null, expiresAt: null };
  }

  function sameSession(slot, binding, cred) {
    if (cred?.type === 'cookie') {
      const meta = cred.cookieJar.getPartitionMeta(binding.id, binding.origin);
      return meta !== null && slot.session.generation === meta.generation;
    }
    return slot.session.ref !== null && slot.session.ref.deref() === cred;
  }

  // Singleflight identity: a fetch started for one session is never shared with a waiter on another session.
  function sessionKey(binding, cred) {
    if (cred?.type === 'cookie') {
      return `g${cred.cookieJar.getPartitionMeta(binding.id, binding.origin)?.generation ?? '-'}`;
    }
    if (!cred || typeof cred !== 'object') return 'none';
    let id = credIds.get(cred);
    if (id === undefined) {
      id = nextCredId++;
      credIds.set(cred, id);
    }
    return `c${id}`;
  }

  function fail(binding, code, message) {
    return new CsrfError(code, message, binding.id);
  }

  function validateToken(binding, value) {
    if (typeof value !== 'string') {
      throw fail(binding, 'csrf_token_invalid', `Anti-CSRF token for "${binding.id}" is not a string`);
    }
    const len = Buffer.byteLength(value, 'utf8');
    if (len < CSRF_MIN_TOKEN_BYTES || len > CSRF_MAX_TOKEN_BYTES || !TOKEN_VALUE_RE.test(value)) {
      throw fail(
        binding,
        'csrf_token_invalid',
        `Anti-CSRF token for "${binding.id}" must be ${CSRF_MIN_TOKEN_BYTES}-${CSRF_MAX_TOKEN_BYTES} bytes of printable ASCII (got ${len} bytes)`,
      );
    }
    return value;
  }

  // Cookie source: read on every use from the cookie that is actually sent for `pathname` (never cached),
  // so Set-Cookie rotation and same-name cookies on different paths are handled.
  function readCookieToken(binding, cred, pathname = null) {
    const name = binding.csrf.source.name;
    const v = cred?.type === 'cookie' ? cred.cookieJar.getCookieValue(binding.id, binding.origin, name, pathname) : null;
    if (v === null) {
      throw fail(binding, 'csrf_token_missing', `Anti-CSRF cookie "${name}" is not in the session of "${binding.id}"`);
    }
    const tok = validateToken(binding, v);
    retire(tok);
    return tok;
  }

  async function fetchFromUpstream(binding, cred, abortSignal, startGeneration = partitionGeneration(binding, cred)) {
    const src = binding.csrf.source;
    const headers = { ...src.headers };
    if (cred?.type === 'cookie') {
      if (startGeneration === null) {
        throw fail(
          binding,
          'csrf_fetch_failed',
          `Anti-CSRF token fetch for "${binding.id}" aborted: no active cookie session`,
        );
      }
      const cookieHdr = cred.cookieJar.getCookieHeader(binding.id, binding.origin, src.encodedPath);
      if (cookieHdr !== null) headers.cookie = cookieHdr;
    } else if (cred?.headerName) {
      headers[cred.headerName] = cred.headerValue;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), fetchTimeoutMs);
    timer.unref?.();
    const onAbort = () => controller.abort();
    if (abortSignal?.aborted) controller.abort();
    else abortSignal?.addEventListener('abort', onAbort, { once: true });
    const abortedMessage = () =>
      abortSignal?.aborted
        ? `Anti-CSRF token fetch for "${binding.id}" was cancelled (no client is waiting)`
        : `Anti-CSRF token fetch for "${binding.id}" timed out after ${fetchTimeoutMs}ms`;
    let status = 0;
    let errorCode = null;
    try {
      let res;
      try {
        res = await fetchImpl(`${binding.origin}${src.encodedPath}`, {
          method: 'GET',
          headers,
          redirect: 'manual',
          signal: controller.signal,
        });
      } catch {
        throw fail(
          binding,
          'csrf_fetch_failed',
          controller.signal.aborted ? abortedMessage() : `Anti-CSRF token fetch for "${binding.id}" failed (network error)`,
        );
      }
      status = res.status;

      if (cred?.type === 'cookie') {
        const rawSetCookies = typeof res.headers?.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
        // Always scrub raw Set-Cookie candidates from CSRF fetches, even if rejected or from a stale session,
        // bounded per response so one response cannot flush the shared retired ring buffer across bindings.
        for (const s of extractRawSetCookieSecrets(rawSetCookies).slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_FETCH)) {
          retire(s);
        }
        // Response-side jar mutations (Set-Cookie, 401 eviction) only apply to the session that sent the fetch;
        // a replacement session created meanwhile (or a pending 2FA session) must not be overwritten or evicted.
        if (startGeneration === null || partitionGeneration(binding, cred) !== startGeneration) {
          await res.body?.cancel?.().catch(() => {});
          throw staleSessionError(binding);
        }
        if (rawSetCookies.length > 0) {
          cred.cookieJar.ingestSetCookies(binding.id, binding.origin, rawSetCookies, { reqPathname: src.encodedPath });
        }
      }

      if (status < 200 || status > 299) {
        await res.body?.cancel?.().catch(() => {});
        if (status === 401 && cred?.type === 'cookie') {
          // Re-check right at the mutation: the session may have been replaced while the body was cancelled.
          if (startGeneration === null || partitionGeneration(binding, cred) !== startGeneration) {
            throw staleSessionError(binding);
          }
          cred.cookieJar.evictPartition(binding.id, binding.origin);
        } else if (status === 401 && typeof onAuthRejected === 'function') {
          // OAuth / static credentials: evict the cached credential like the daemon's ordinary 401 path.
          try {
            onAuthRejected(binding, cred);
          } catch {}
        }
        throw fail(
          binding,
          'csrf_fetch_failed',
          status >= 300 && status < 400
            ? `Anti-CSRF token fetch for "${binding.id}" returned redirect ${status} (redirects are never followed)`
            : `Anti-CSRF token fetch for "${binding.id}" returned HTTP ${status}`,
        );
      }

      let body;
      try {
        body = await readCapped(res, maxFetchBytes, controller);
      } catch {
        throw fail(
          binding,
          'csrf_fetch_failed',
          controller.signal.aborted ? abortedMessage() : `Anti-CSRF token fetch for "${binding.id}" failed while reading the response`,
        );
      }
      if (body === null) {
        throw fail(binding, 'csrf_fetch_failed', `Anti-CSRF token response for "${binding.id}" exceeds ${maxFetchBytes} bytes`);
      }

      if (src.type === 'header') {
        const v = res.headers.get(src.name);
        if (v === null || v === '') {
          throw fail(binding, 'csrf_token_missing', `Anti-CSRF token header "${src.name}" missing in response for "${binding.id}"`);
        }
        // Headers.get() joins repeated fields with ", ": never inject an ambiguous combined value.
        if (v.includes(',')) {
          throw fail(binding, 'csrf_token_invalid', `Anti-CSRF token header "${src.name}" for "${binding.id}" has multiple or comma-separated values`);
        }
        return validateToken(binding, v);
      }

      let doc;
      try {
        doc = JSON.parse(body.toString('utf8'));
      } catch {
        throw fail(binding, 'csrf_token_invalid', `Anti-CSRF token response for "${binding.id}" is not valid JSON`);
      }
      const hit = evaluatePointer(doc, src.pointer);
      if (!hit.found || hit.value === null || hit.value === '') {
        throw fail(binding, 'csrf_token_missing', `Anti-CSRF token not found at JSON pointer "${src.pointer}" for "${binding.id}"`);
      }
      return validateToken(binding, hit.value);
    } catch (err) {
      errorCode = err?.code ?? 'csrf_fetch_failed';
      throw err;
    } finally {
      clearTimeout(timer);
      abortSignal?.removeEventListener('abort', onAbort);
      if (typeof audit === 'function') {
        audit({
          type: 'csrf_fetch',
          bindingId: binding.id,
          origin: binding.origin,
          method: 'GET',
          pathname: src.path,
          status,
          decision: errorCode ? 'error' : 'allow',
          errorCode,
        });
      }
    }
  }

  /**
   * Returns the token for `binding`. Fetched sources are cached per binding and fetched under a singleflight
   * keyed by session identity; a waiter whose `signal` aborts detaches, and the shared fetch is cancelled only
   * when no live waiter remains. Cookie sources are read from the jar for `pathname` on every call.
   */
  async function getToken(binding, cred, opts = {}) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await getTokenOnce(binding, cred, opts);
      } catch (err) {
        // A token from a session that changed during the fetch is discarded; refetch once for the current session
        // (for non-cookie auth, only if the caller's credential is still the active one).
        const credStillCurrent =
          cred?.type === 'cookie' || typeof isCurrentCredential !== 'function' || isCurrentCredential(binding, cred);
        if (!err?.staleSession || attempt >= 1 || !credStillCurrent) throw err;
        if (opts.signal?.aborted) throw clientDisconnectedError();
      }
    }
  }

  async function getTokenOnce(binding, cred, { force = false, signal = null, pathname = null } = {}) {
    if (signal?.aborted) throw clientDisconnectedError();
    const cfg = binding.csrf;
    if (cfg.source.type === 'cookie') return readCookieToken(binding, cred, pathname);

    const slot = slots.get(binding.id);
    if (slot) {
      const fresh =
        slot.fingerprint === cfg.fingerprint && now() < slot.expiresAt && sameSession(slot, binding, cred);
      if (fresh && !force) return slot.token;
      if (!fresh) dropSlot(binding.id);
    }
    const lockKey = `${binding.id}\0csrf\0${sessionKey(binding, cred)}`;
    let entry = locks.get(lockKey);
    if (!entry) {
      const controller = new AbortController();
      entry = { controller, waiters: 0, promise: null };
      const startEpoch = epochs.get(binding.id) ?? 0;
      const startGeneration = partitionGeneration(binding, cred);
      const session = sessionOf(binding, cred);
      const self = entry;
      entry.promise = (async () => {
        const token = await fetchFromUpstream(binding, cred, controller.signal, startGeneration);
        if (controller.signal.aborted) {
          retire(token);
          throw fail(binding, 'csrf_fetch_failed', `Anti-CSRF token fetch for "${binding.id}" was cancelled (no client is waiting)`);
        }
        const credStillCurrent =
          cred?.type === 'cookie' || typeof isCurrentCredential !== 'function' || isCurrentCredential(binding, cred);
        if (
          (epochs.get(binding.id) ?? 0) !== startEpoch ||
          !sameSession({ session }, binding, cred) ||
          !credStillCurrent
        ) {
          retire(token);
          throw staleSessionError(binding);
        }
        // Always retire any displaced slot token so overlapping fetches never drop an active token from scrubbing.
        dropSlot(binding.id);
        let expiresAt = now() + Math.min(cfg.ttlSeconds, binding.secretTtlSeconds ?? Infinity) * 1000;
        if (Number.isFinite(session.expiresAt)) expiresAt = Math.min(expiresAt, session.expiresAt);
        slots.set(binding.id, { token, expiresAt, fingerprint: cfg.fingerprint, session });
        return token;
      })().finally(() => {
        if (locks.get(lockKey) === self) locks.delete(lockKey);
      });
      entry.promise.catch(() => {});
      locks.set(lockKey, entry);
    }
    const e = entry;
    e.waiters++;
    let detached = false;
    try {
      return await detachableWait(e.promise, signal, () => {
        detached = true;
        e.waiters--;
        if (e.waiters === 0) {
          // Unjoinable before cancelling, so a new caller starts a fresh fetch instead of inheriting the abort.
          if (locks.get(lockKey) === e) locks.delete(lockKey);
          e.controller.abort();
        }
      });
    } finally {
      if (!detached) e.waiters--;
    }
  }

  function claimRefresh(bindingId) {
    const t = now();
    const last = lastRefresh.get(bindingId);
    if (last !== undefined && t - last < refreshCooldownMs) return false;
    lastRefresh.set(bindingId, t);
    return true;
  }

  function getSecrets() {
    const t = now();
    const out = [];
    for (const [id, slot] of slots) {
      if (t >= slot.expiresAt) {
        retire(slot.token);
        slots.delete(id);
      }
    }
    for (const slot of slots.values()) out.push(slot.token);
    for (const [tok, exp] of retired) {
      if (t >= exp) retired.delete(tok);
      else out.push(tok);
    }
    return out;
  }

  const appliesTo = (binding, method) => Boolean(binding?.csrf) && binding.csrf.methods.includes(method);

  /**
   * Wraps forwardUpstream: injects the token per hop on CSRF-protected methods and replays the already-approved
   * request (no second confirmation) when the upstream status is in refreshOnStatus and the request's shared
   * replay budget (`opts.replayBudget`) still allows one replay. Every forward also scrubs active and retired
   * CSRF tokens plus any token minted in a same-origin header-source response header.
   */
  async function forward(opts, forwardImpl) {
    const { routed, cred, signal = null } = opts;
    const binding = routed.binding;
    const budget = opts.replayBudget ?? createReplayBudget();
    const wirePathname = new URL(routed.upstreamUrl).pathname;
    const captureResponseHeaders = csrfResponseHeadersFor(binding);
    const send = async (csrfInjection) => {
      if (signal?.aborted) throw clientDisconnectedError();
      const baseSecrets =
        typeof opts.getActiveSecrets === 'function' ? opts.getActiveSecrets() : (opts.activeSecrets ?? []);
      const upstream = await forwardImpl({
        ...opts,
        csrfInjection,
        captureResponseHeaders,
        activeSecrets: [...baseSecrets, ...getSecrets()],
      });
      for (const v of upstream?.capturedSecrets ?? []) retire(v);
      return upstream;
    };
    if (!appliesTo(binding, routed.method)) return send(null);

    const cfg = binding.csrf;
    const isCookieSource = cfg.source.type === 'cookie';
    const injectionFor = (tok) => ({
      header: cfg.header,
      methods: cfg.methods,
      valueFor: isCookieSource ? (pathname) => readCookieToken(binding, cred, pathname) : () => tok,
    });
    let token = await getToken(binding, cred, { signal, pathname: wirePathname });
    let upstream = await send(injectionFor(token));
    if (
      upstream.status !== 401 &&
      // S2: only a rejection on hop 0 (no redirect hop, including 307/308, and no POST->GET downgrade) may replay the write.
      (upstream.finalHop ?? 0) === 0 &&
      (upstream.finalMethod ?? routed.method) === routed.method &&
      cfg.refreshOnStatus.includes(upstream.status) &&
      budget.remaining > 0 &&
      !signal?.aborted
    ) {
      let replay = false;
      if (isCookieSource) {
        let next = null;
        // Compare the token actually sent on the rejected hop with the jar's current value for that hop's path.
        const sent = upstream.sentCsrfToken ?? null;
        try {
          next = readCookieToken(binding, cred, upstream.finalWirePathname ?? wirePathname);
        } catch {}
        replay = sent !== null && next !== null && next !== sent && claimRefresh(binding.id);
      } else if (claimRefresh(binding.id)) {
        invalidate(binding.id, token);
        try {
          token = await getToken(binding, cred, { signal, pathname: wirePathname });
        } catch (err) {
          // The singleflight error is shared with other waiters: wrap it per request instead of mutating it.
          if (err instanceof CsrfError) {
            const wrapped = new CsrfError(
              err.code,
              `${err.message} (the original ${routed.method} was already sent and rejected with HTTP ${upstream.status}; it was not replayed)`,
              binding.id,
            );
            wrapped.remediation = err.remediation;
            wrapped.cause = err;
            throw wrapped;
          }
          throw err;
        }
        replay = true;
      }
      if (replay) {
        if (signal?.aborted) throw clientDisconnectedError();
        if (budget.take()) upstream = await send(injectionFor(token));
      }
    }
    if (upstream.status === 401) invalidateAfter401(binding, cred, upstream.cookieGeneration);
    return upstream;
  }

  // Cookie auth: a 401 only invalidates CSRF state of the session that was rejected. If the partition already moved
  // to a replacement session, its cached token and in-flight fetch survive; only a slot left over from the failed
  // generation is retired (ADR-0011 §7).
  function invalidateAfter401(binding, cred, failedGeneration) {
    if (cred?.type === 'cookie' && failedGeneration !== undefined && failedGeneration !== null) {
      if (partitionGeneration(binding, cred) !== failedGeneration) {
        if (slots.get(binding.id)?.session?.generation === failedGeneration) dropSlot(binding.id);
        return false;
      }
    }
    return invalidate(binding.id);
  }

  /** POST /__csrf/probe: exercises the token fetch (never a write) for the requested bindings. */
  function createProbeHandler({ state, vaultResolver, sendJson, redact = null }) {
    return async (req, res) => {
      const ac = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) ac.abort();
      };
      res.on('close', onClose);
      try {
        return await handle(req, res, ac.signal);
      } finally {
        res.off('close', onClose);
      }
    };
    async function handle(req, res, signal) {
      const chunks = [];
      let total = 0;
      for await (const chunk of req) {
        total += chunk.length;
        if (total > 16 * 1024) {
          return sendJson(res, 413, { error: 'request_too_large', reason: 'Body too large' }, { 'x-skill-proxy-error': '1' });
        }
        chunks.push(chunk);
      }
      let requested = Object.keys(state.bindings).filter((id) => state.bindings[id].csrf);
      if (total > 0) {
        let parsed;
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          parsed = null;
        }
        if (!isPlainObject(parsed) || (parsed.bindings !== undefined && (!Array.isArray(parsed.bindings) || parsed.bindings.some((x) => typeof x !== 'string')))) {
          return sendJson(res, 400, { error: 'invalid_json', reason: 'Pass {"bindings": ["id"]}' }, { 'x-skill-proxy-error': '1' });
        }
        if (parsed.bindings?.length > 0) requested = Array.from(new Set(parsed.bindings));
      }
      const results = Object.create(null);
      let allOk = true;
      for (const id of requested) {
        if (!Object.hasOwn(state.bindings, id)) {
          results[id] = { ok: false, csrf: 'unknown_binding', reason: `Binding "${id}" not found` };
          allOk = false;
          continue;
        }
        const b = state.bindings[id];
        if (!b.csrf) {
          results[id] = { ok: true, csrf: 'not_configured' };
          continue;
        }
        try {
          if (signal.aborted) return;
          const cred = await detachableWait(vaultResolver.resolveCredentials(b), signal);
          await getToken(b, cred, { force: true, signal });
          results[id] = { ok: true, csrf: 'ok', source: b.csrf.source.type };
        } catch (err) {
          if (err?.code === 'client_disconnected' || signal.aborted) return;
          allOk = false;
          let reason = String(err?.message ?? 'CSRF probe failed');
          if (typeof redact === 'function') {
            reason = redact(reason, getSecrets());
          } else {
            for (const s of getSecrets()) reason = reason.replaceAll(s, '[REDACTED]');
          }
          results[id] = { ok: false, csrf: err?.code || 'csrf_fetch_failed', reason };
        }
      }
      return sendJson(res, allOk ? 200 : 502, { ok: allOk, results }, allOk ? {} : { 'x-skill-proxy-error': '1' });
    }
  }

  function evictExpired() {
    getSecrets();
  }

  return {
    appliesTo,
    getToken,
    invalidate,
    claimRefresh,
    getSecrets,
    forward,
    createProbeHandler,
    evictExpired,
    getPendingCount: () => locks.size,
  };
}
