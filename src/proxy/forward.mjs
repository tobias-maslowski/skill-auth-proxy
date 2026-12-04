import fs from 'node:fs';
import path from 'node:path';
import { currentUid, formUrlEncodeComponent, verifyPrivateDir } from '../shared/runtime.mjs';
import { extractRawSetCookieSecrets } from './cookies.mjs';
import { validateRedirectHopTarget } from './router.mjs';

const REDACTED_STR = '[REDACTED]';
const REDACTED_BUF = Buffer.from(REDACTED_STR, 'utf8');
const STRIPPED_RESPONSE_HEADERS = new Set([
  'content-encoding', 'transfer-encoding', 'set-cookie', 'set-cookie2', 'content-length', 'x-skill-proxy-error',
]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_LOCATION_BYTES = 8192;
const PRINTABLE_NON_SPACE_ASCII_RE = /^[\x21-\x7E]+$/;
const SCHEME_PREFIX_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const ABS_SCHEME_URL_RE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#\\]*)([/?].*)?$/;
const PROTO_REL_URL_RE = /^\/\/([^/?#\\]*)([/?].*)?$/;
const REL_FORBIDDEN_ENC_RE = /%2e|%2f|%5c/i;
const PRESERVED_FORWARD_ERROR_CODES = new Set([
  'response_too_large',
  'cookie_header_too_large',
  'invalid_redirect_location',
  'redirect_loop_detected',
  'too_many_redirects',
  'redirect_policy_denied',
  'redirect_graphql_forbidden',
  'redirect_query_param_denied',
  'forbidden_query_param',
  'redirect_confirmation_required',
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

function validateAuthorityOrigin(rawScheme, rawAuthority) {
  if (!rawAuthority || rawAuthority.includes('@')) return null;
  let u;
  try {
    u = new URL(`${rawScheme}://${rawAuthority}`);
  } catch {
    return null;
  }
  if (
    u.username ||
    u.password ||
    u.pathname !== '/' ||
    u.search ||
    u.hash ||
    !u.hostname ||
    u.hostname.endsWith('.')
  ) {
    return null;
  }
  const normAuth = rawAuthority.toLowerCase().replace(rawScheme === 'https' ? /:443$/ : /:80$/, '');
  if (normAuth !== u.host) return null;
  return u.origin;
}

function resolveRedirectLocation(rawLocation, bindingOrigin, currentUrl) {
  if (
    typeof rawLocation !== 'string' ||
    !rawLocation ||
    Buffer.byteLength(rawLocation, 'utf8') > MAX_LOCATION_BYTES ||
    !PRINTABLE_NON_SPACE_ASCII_RE.test(rawLocation) ||
    rawLocation.includes('\\')
  ) {
    return { action: 'invalid', reason: 'Malformed or unsafe redirect Location header' };
  }

  const noFrag = rawLocation.split('#')[0];
  if (noFrag === '') {
    return { action: 'invalid', reason: 'Redirect Location cannot be an empty or fragment-only reference' };
  }

  // Case 1: Scheme-prefixed URL
  if (SCHEME_PREFIX_RE.test(noFrag)) {
    const m = noFrag.match(ABS_SCHEME_URL_RE);
    if (!m) {
      return { action: 'invalid', reason: 'Relative-with-scheme or malformed absolute redirect Location' };
    }
    const rawScheme = m[1].toLowerCase();
    const rawAuthority = m[2];
    const rest = m[3] ?? '';
    const origin = validateAuthorityOrigin(rawScheme, rawAuthority);
    if (!origin) {
      return { action: 'invalid', reason: 'Invalid authority in redirect Location' };
    }
    if (origin !== bindingOrigin) {
      return { action: 'cross_origin' };
    }
    const rawTarget = rest === '' ? '/' : rest.startsWith('?') ? '/' + rest : rest;
    return { action: 'follow', rawTarget };
  }

  // Case 2: Protocol-relative URL (//host/...)
  if (noFrag.startsWith('//')) {
    const m = noFrag.match(PROTO_REL_URL_RE);
    if (!m || !m[1]) {
      return { action: 'invalid', reason: 'Invalid protocol-relative redirect Location' };
    }
    const origin = validateAuthorityOrigin('https', m[1]);
    if (!origin) {
      return { action: 'invalid', reason: 'Invalid authority in protocol-relative redirect Location' };
    }
    if (origin !== bindingOrigin) {
      return { action: 'cross_origin' };
    }
    const rest = m[2] ?? '';
    const rawTarget = rest === '' ? '/' : rest.startsWith('?') ? '/' + rest : rest;
    return { action: 'follow', rawTarget };
  }

  // Case 3: Origin-form (/...)
  if (noFrag.startsWith('/')) {
    return { action: 'follow', rawTarget: noFrag };
  }

  // Case 4: Relative-path or query-only reference
  const curPath = new URL(currentUrl).pathname;
  const qIdx = noFrag.indexOf('?');
  const relPath = qIdx === -1 ? noFrag : noFrag.slice(0, qIdx);
  const relQuery = qIdx === -1 ? '' : noFrag.slice(qIdx + 1);

  if (relPath === '') {
    return { action: 'follow', rawTarget: `${curPath}?${relQuery}` };
  }
  if (
    relPath.includes('//') ||
    relPath.includes(';') ||
    REL_FORBIDDEN_ENC_RE.test(relPath) ||
    relPath.split('/').some((s) => s === '.' || s === '..')
  ) {
    return { action: 'invalid', reason: 'Forbidden traversal or separator in relative redirect Location' };
  }
  const lastSlash = curPath.lastIndexOf('/');
  const dirPrefix = lastSlash === -1 ? '/' : curPath.slice(0, lastSlash + 1);
  const joined = `${dirPrefix}${relPath}`;
  return { action: 'follow', rawTarget: relQuery !== '' ? `${joined}?${relQuery}` : joined };
}

export async function forwardUpstream({
  routed,
  cred,
  activeSecrets = [],
  reqBody = Buffer.alloc(0),
  fetchImpl = fetch,
  timeoutMs = 30_000,
  confirmationManager = null,
  reviewApproved = false,
  signal = null,
  csrfInjection = null,
  captureResponseHeaders = [],
}) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onClientAbort = () => controller.abort();
  if (signal?.aborted) controller.abort();
  else signal?.addEventListener('abort', onClientAbort, { once: true });

  const redirectPolicy = routed.binding?.policy?.redirects?.mode === 'same-origin'
    ? routed.binding.policy.redirects
    : null;
  const maxHops = redirectPolicy ? redirectPolicy.maxHops : 0;

  let currentMethod = routed.method;
  let currentUrl = routed.upstreamUrl;
  let currentPathname = routed.pathname ?? new URL(routed.upstreamUrl).pathname;
  let currentQueryKeys = routed.queryKeys ?? [];
  let currentHeaders = { ...routed.forwardHeaders };
  let currentBody = reqBody;
  const visitedSet = new Set([`${currentMethod} ${currentUrl}`]);
  const dynamicSecrets = [...(cred?.secrets ?? []), ...activeSecrets];
  // ADR-0011: response headers that may carry a freshly minted anti-CSRF token (header sources of any
  // binding on this origin). Their values are captured before scrubbing and never forwarded.
  const capturedHeaderNames = Array.from(new Set(captureResponseHeaders.map((h) => String(h).toLowerCase())));
  const capturedSecrets = [];
  let finalCsrfToken = null;

  try {
    for (let hops = 0; ; hops++) {
      const reqHeaders = { ...currentHeaders };
      // Cookie path-matching (RFC 6265 §5.1.4) and the cookie-sourced CSRF token use the encoded path actually sent.
      const wirePathname = new URL(currentUrl).pathname;
      const sentGeneration =
        cred?.type === 'cookie'
          ? (cred.cookieJar.getPartitionMeta(routed.binding.id, routed.binding.origin)?.generation ?? null)
          : null;
      if (cred?.type === 'cookie') {
        const cookieHdr = cred.cookieJar.getCookieHeader(routed.binding.id, routed.binding.origin, wirePathname);
        if (cookieHdr !== null) reqHeaders.cookie = cookieHdr;
        // Include current jar secrets (e.g. cookies minted/rotated during a CSRF fetch or pre-replay attempt).
        dynamicSecrets.push(...cred.cookieJar.getPartitionSecrets(routed.binding.id, routed.binding.origin));
      } else {
        reqHeaders[cred.headerName] = cred.headerValue;
      }
      // ADR-0011: inject the anti-CSRF token per hop, only while the outbound method is a configured CSRF method
      // (a 301/302/303 downgrade to GET must not carry it).
      if (csrfInjection) {
        if (csrfInjection.methods.includes(currentMethod)) {
          const tok = csrfInjection.valueFor(wirePathname);
          dynamicSecrets.push(tok);
          reqHeaders[csrfInjection.header] = tok;
          finalCsrfToken = tok;
        } else {
          delete reqHeaders[csrfInjection.header];
          finalCsrfToken = null;
        }
      }

      const res = await fetchImpl(currentUrl, {
        method: currentMethod,
        headers: reqHeaders,
        body: currentBody.length > 0 ? new Uint8Array(currentBody) : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });

      // Extract raw candidate Set-Cookie secrets BEFORE attribute validation so rejected cookies are still scrubbed.
      const rawSetCookies = typeof res.headers?.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      if (rawSetCookies.length > 0) {
        const rawScSecrets = extractRawSetCookieSecrets(rawSetCookies);
        if (rawScSecrets.length > 0) {
          dynamicSecrets.push(...rawScSecrets);
        }
        // Only the session that sent this hop may absorb its Set-Cookie (re-checked after the fetch await).
        const sameSession =
          cred?.type === 'cookie' &&
          sentGeneration !== null &&
          (cred.cookieJar.getPartitionMeta(routed.binding.id, routed.binding.origin)?.generation ?? null) === sentGeneration;
        if (sameSession) {
          cred.cookieJar.ingestSetCookies(routed.binding.id, routed.binding.origin, rawSetCookies, {
            reqPathname: wirePathname,
          });
          dynamicSecrets.push(...cred.cookieJar.getPartitionSecrets(routed.binding.id, routed.binding.origin));
        }
      }

      for (const name of capturedHeaderNames) {
        const v = res.headers.get(name);
        if (v === null || v === '') continue;
        // Headers.get() joins repeated fields with ", ": scrub every piece as well as the combined value.
        for (const piece of new Set([v, ...v.split(',').map((x) => x.trim())])) {
          if (piece === '') continue;
          capturedSecrets.push(piece);
          dynamicSecrets.push(piece);
        }
      }

      const isRedirectStatus = REDIRECT_STATUSES.has(res.status);
      const rawLocation = isRedirectStatus ? res.headers.get('location') : null;
      const shouldInspectRedirect =
        redirectPolicy !== null &&
        !routed.isGraphql &&
        isRedirectStatus &&
        rawLocation !== null &&
        rawLocation !== '';

      if (shouldInspectRedirect) {
        // RFC 9110 §15.4 safety: never auto-replay or silently downgrade PUT/PATCH/DELETE on 301/302.
        const isUnsafe301302 =
          (res.status === 301 || res.status === 302) &&
          (currentMethod === 'PUT' || currentMethod === 'PATCH' || currentMethod === 'DELETE');

        if (!isUnsafe301302) {
          const resolved = resolveRedirectLocation(rawLocation, routed.binding.origin, currentUrl);
          if (resolved.action === 'invalid') {
            await res.body?.cancel?.().catch(() => {});
            throw Object.assign(new Error(resolved.reason), {
              status: 502,
              code: 'invalid_redirect_location',
            });
          }

          if (resolved.action === 'follow') {
            if (hops >= maxHops) {
              await res.body?.cancel?.().catch(() => {});
              throw Object.assign(
                new Error(`Redirect chain exceeded maximum of ${maxHops} same-origin hop(s)`),
                { status: 502, code: 'too_many_redirects' },
              );
            }

            let nextMethod = currentMethod;
            let nextBody = currentBody;
            const nextHeaders = { ...currentHeaders };
            if (
              (res.status === 303 && currentMethod !== 'GET' && currentMethod !== 'HEAD') ||
              ((res.status === 301 || res.status === 302) && currentMethod === 'POST')
            ) {
              nextMethod = 'GET';
              nextBody = Buffer.alloc(0);
              delete nextHeaders['content-type'];
              delete nextHeaders['if-match'];
            }

            const hopCheck = validateRedirectHopTarget(routed.binding, nextMethod, resolved.rawTarget);
            if (!hopCheck.ok) {
              await res.body?.cancel?.().catch(() => {});
              throw Object.assign(new Error(hopCheck.reason), {
                status: hopCheck.status,
                code: hopCheck.code,
              });
            }

            const visitedKey = `${nextMethod} ${hopCheck.upstreamUrl}`;
            if (visitedSet.has(visitedKey)) {
              await res.body?.cancel?.().catch(() => {});
              throw Object.assign(new Error(`Redirect loop detected at ${nextMethod} ${hopCheck.pathname}`), {
                status: 502,
                code: 'redirect_loop_detected',
              });
            }
            visitedSet.add(visitedKey);

            if (hopCheck.confirm?.mode === 'dialog') {
              // ADR-0012 §7: one interactive Allow covers the reviewed request's same-origin redirect hops.
              const approved =
                reviewApproved ||
                (confirmationManager &&
                typeof confirmationManager.isCacheApproved === 'function' &&
                confirmationManager.isCacheApproved(routed.binding.id, nextMethod, hopCheck.confirm.matchedPatterns));
              if (!approved) {
                await res.body?.cancel?.().catch(() => {});
                throw Object.assign(
                  new Error(
                    `Redirect target ${nextMethod} ${hopCheck.pathname} requires interactive write confirmation; request the target URL directly`,
                  ),
                  { status: 403, code: 'redirect_confirmation_required' },
                );
              }
            } else if (hopCheck.confirm?.mode === 'notify') {
              confirmationManager
                ?.sendNotification?.({
                  title: 'skill-auth-proxy',
                  subtitle: `${routed.binding.id}: ${nextMethod}`,
                  // The hop path comes from upstream: scrub it before it reaches the notifier's argv.
                  message: `${routed.binding.origin}${scrubString(hopCheck.pathname, buildRedactionPatterns(dynamicSecrets).strings)}`,
                })
                .catch(() => {});
            }

            await res.body?.cancel?.().catch(() => {});
            currentMethod = nextMethod;
            currentUrl = hopCheck.upstreamUrl;
            currentPathname = hopCheck.pathname;
            currentQueryKeys = hopCheck.queryKeys;
            currentHeaders = nextHeaders;
            currentBody = nextBody;
            continue;
          }
          // resolved.action === 'cross_origin': fall through and return scrubbed 3xx immediately
        }
      }

      const patterns = buildRedactionPatterns(dynamicSecrets);
      const isNoBodyStatus = res.status === 204 || res.status === 304 || (res.status >= 100 && res.status < 200);
      const isHead = currentMethod === 'HEAD';
      const rawBody =
        isNoBodyStatus || isHead
          ? Buffer.alloc(0)
          : await readResponseBodyCapped(res, routed.binding.maxResponseBodyBytes, controller);
      if ((isNoBodyStatus || isHead) && res.body) await res.body.cancel().catch(() => {});

      const scrubbedBody = isNoBodyStatus || isHead ? Buffer.alloc(0) : scrubBuffer(rawBody, patterns.buffers);

      const outHeaders = Object.create(null);
      for (const [k, v] of res.headers.entries()) {
        const lower = k.toLowerCase();
        if (STRIPPED_RESPONSE_HEADERS.has(lower) || capturedHeaderNames.includes(lower)) continue;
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

      return {
        status: res.status,
        headers: outHeaders,
        body: scrubbedBody,
        // Redirect targets come from upstream: scrub them before they reach the audit log.
        finalPathname: scrubString(currentPathname, patterns.strings),
        finalQueryKeys: currentQueryKeys.map((k) => scrubString(k, patterns.strings)),
        // The status above was produced by this hop and method (S2: only the original method may trigger a replay).
        finalMethod: currentMethod,
        finalHop: hops,
        // Partition generation that sent the final hop (falling back to cred.generation if the session was pending/evicted).
        cookieGeneration: sentGeneration ?? (cred?.type === 'cookie' ? (cred.generation ?? null) : null),
        // Value of the injected anti-CSRF token on the final hop (null if none was sent).
        sentCsrfToken: finalCsrfToken,
        finalWirePathname: wirePathname,
        redirectCount: hops,
        capturedSecrets,
      };
    }
  } catch (err) {
    const patterns = buildRedactionPatterns(dynamicSecrets);
    if (signal?.aborted && !timedOut) {
      throw Object.assign(new Error('Client disconnected; upstream request aborted'), { status: 499, code: 'client_disconnected' });
    }
    if (PRESERVED_FORWARD_ERROR_CODES.has(err?.code)) {
      err.message = scrubString(err.message || err.code, patterns.strings);
      throw err;
    }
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
      ...(typeof err?.remediation === 'string' ? { remediation: err.remediation } : {}),
    });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onClientAbort);
  }
}

export function appendAuditLog(auditPath, entry) {
  if (!auditPath) return;
  let fd;
  try {
    verifyPrivateDir(path.dirname(auditPath));
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_APPEND |
      fs.constants.O_NOFOLLOW |
      (fs.constants.O_NONBLOCK ?? 0);
    fd = fs.openSync(auditPath, flags, 0o600);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.uid !== currentUid()) throw new Error('Audit log must be a regular file owned by current user');
    if ((st.mode & 0o777) !== 0o600) fs.fchmodSync(fd, 0o600);
    if (entry.type === 'setup') {
      // ADR-0015 §10.5: one record per setup dialog decision, without policy content.
      fs.writeSync(fd, JSON.stringify({
        timestamp: new Date().toISOString(),
        type: 'setup',
        approvedVia: typeof entry.approvedVia === 'string' ? entry.approvedVia : null,
        outcome: typeof entry.outcome === 'string' ? entry.outcome : null,
        pluginId: typeof entry.pluginId === 'string' ? entry.pluginId : null,
        bindings: Array.isArray(entry.bindings) ? entry.bindings.filter((x) => typeof x === 'string') : [],
        configHash: typeof entry.configHash === 'string' ? entry.configHash : null,
        reviewOpened: entry.reviewOpened === true,
      }) + '\n', undefined, 'utf8');
      return;
    }
    const record = {
      timestamp: new Date().toISOString(),
      ...(entry.type === 'csrf_fetch' ? { type: 'csrf_fetch' } : {}),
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
    if (entry.cookie && typeof entry.cookie === 'object') {
      const cookieRecord = {};
      if (typeof entry.cookie.event === 'string') cookieRecord.event = entry.cookie.event;
      if (Number.isInteger(entry.cookie.status)) cookieRecord.status = entry.cookie.status;
      if (Number.isInteger(entry.cookie.cookieCount)) cookieRecord.cookieCount = entry.cookie.cookieCount;
      if (Object.keys(cookieRecord).length > 0) record.cookie = cookieRecord;
    }
    if (Number.isInteger(entry.redirectCount) && entry.redirectCount > 0) {
      record.redirectCount = entry.redirectCount;
      if (typeof entry.finalMethod === 'string') record.finalMethod = entry.finalMethod;
    }
    if (typeof entry.reviewedPathname === 'string') {
      record.reviewedPathname = entry.reviewedPathname;
      record.reviewedQueryKeys = Array.isArray(entry.reviewedQueryKeys) ? entry.reviewedQueryKeys : [];
    }
    if (Number.isInteger(entry.bodyBytes) && entry.bodyBytes > 0 && typeof entry.bodySha256 === 'string') {
      record.bodyBytes = entry.bodyBytes;
      record.bodySha256 = entry.bodySha256;
    }
    if (entry.reviewOpened === true) record.reviewOpened = true;
    fs.writeSync(fd, JSON.stringify(record) + '\n', undefined, 'utf8');
  } catch (err) {
    process.stderr.write(`audit_log_warning: ${err.message}\n`);
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch {}
  }
}
