import { CONTROL_RE, QUERY_VALUE_CONTROL_RE } from '../shared/runtime.mjs';
import { DEFAULT_CONFIRM_TTL_SECONDS } from './confirm.mjs';
import { FORBIDDEN_GRAPHQL_QUERY_PARAMS, validateGraphqlTransportHeaders } from './graphql.mjs';
import { checkCsrfCallerRequest } from './csrf.mjs';
import {
  ALLOWED_METHODS,
  BASELINE_SAFE_HEADERS,
  BINDING_ID_RE,
  BLOCKED_QUERY_KEYS,
  asciiLower,
  assertCanonicalHttpsOrigin,
  encodePcharSegment,
  isForbiddenHeader,
  splitPattern,
} from './url-guards.mjs';

export {
  ALLOWED_METHODS,
  BASELINE_SAFE_HEADERS,
  BLOCKED_QUERY_KEYS,
  FORBIDDEN_HEADERS,
  assertCanonicalHttpsEndpointUrl,
  assertCanonicalHttpsOrigin,
  assertCanonicalIssuerUrl,
  encodePcharSegment,
  isForbiddenHeader,
} from './url-guards.mjs';
export { loadRouterConfig, validateHostsConfig } from './config.mjs';

const BAD_SEGMENT_RE = /[\/\\;%\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;

function matchSegments(pat, segs) {
  const dp = Array.from({ length: pat.length + 1 }, () => new Array(segs.length + 1).fill(false));
  dp[0][0] = true;
  for (let i = 1; i <= pat.length && pat[i - 1] === '**'; i++) dp[i][0] = true;
  for (let i = 1; i <= pat.length; i++) {
    for (let j = 1; j <= segs.length; j++) {
      dp[i][j] = pat[i - 1] === '**'
        ? dp[i - 1][j] || dp[i][j - 1]
        : (pat[i - 1] === '*' || pat[i - 1] === segs[j - 1]) && dp[i - 1][j - 1];
    }
  }
  return dp[pat.length][segs.length];
}

export function isDeniedByPolicy(policy, method, segments) {
  const lowerSegs = segments.map(asciiLower);
  for (const d of policy.deny ?? []) {
    if (typeof d === 'string' && matchSegments(splitPattern(d).map(asciiLower), lowerSegs)) {
      return true;
    }
    if (
      typeof d === 'object' &&
      (!d.methods || d.methods.includes(method)) &&
      d.paths.some((p) => matchSegments(splitPattern(p).map(asciiLower), lowerSegs))
    ) {
      return true;
    }
  }
  return false;
}

export function matchesGraphqlPath(graphqlPolicy, segments) {
  if (!graphqlPolicy) return false;
  const lowerSegs = segments.map(asciiLower);
  const patterns = graphqlPolicy.lowerPathPatterns ?? graphqlPolicy.paths.map((p) => splitPattern(p).map(asciiLower));
  return patterns.some((pat) => matchSegments(pat, lowerSegs));
}

export function evaluatePolicy(policy, method, segments) {
  if (isDeniedByPolicy(policy, method, segments)) {
    return { allowed: false, confirm: null };
  }
  let allowed = false;
  let hasDialog = false;
  let hasNotify = false;
  const dialogPatternTtls = new Map();

  for (const r of policy.allow ?? []) {
    if (!r.methods.includes(method)) continue;
    let ruleMatched = false;
    for (const p of r.paths) {
      const patSegs = splitPattern(p);
      if (!matchSegments(patSegs, segments)) continue;
      ruleMatched = true;
      allowed = true;
      if (r.confirm === 'dialog') {
        hasDialog = true;
        const normPattern = '/' + patSegs.join('/');
        const isCatchAll = patSegs.includes('**');
        const ruleTtl = r.confirmTtlSeconds !== undefined
          ? r.confirmTtlSeconds
          : (isCatchAll || method === 'DELETE' ? 0 : DEFAULT_CONFIRM_TTL_SECONDS);
        const prev = dialogPatternTtls.get(normPattern);
        dialogPatternTtls.set(normPattern, prev === undefined ? ruleTtl : Math.min(prev, ruleTtl));
      }
    }
    if (ruleMatched && r.confirm === 'notify') hasNotify = true;
  }

  if (!allowed) return { allowed: false, confirm: null };
  if (hasDialog) {
    const matchedPatterns = Array.from(dialogPatternTtls.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([pattern, ttlSeconds]) => ({ pattern, ttlSeconds }));
    const effectiveTtlSeconds = Math.min(...matchedPatterns.map((x) => x.ttlSeconds));
    return { allowed: true, confirm: { mode: 'dialog', matchedPatterns, effectiveTtlSeconds } };
  }
  if (hasNotify) {
    return { allowed: true, confirm: { mode: 'notify', matchedPatterns: [], effectiveTtlSeconds: 0 } };
  }
  return { allowed: true, confirm: null };
}

export function matchesPolicy(policy, method, segments) {
  return evaluatePolicy(policy, method, segments).allowed;
}

const errRes = (status, error, reason, remediation, extra = {}) => ({ ok: false, status, error, reason, remediation, ...extra });

function getSingleHeader(headers, targetLower) {
  let found;
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === targetLower && v !== undefined) {
      found = v;
      count++;
    }
  }
  if (count === 0) return { present: false, value: undefined };
  if (count > 1 || Array.isArray(found)) return { present: true, duplicate: true, value: found };
  return { present: true, duplicate: false, value: found };
}

// Origin (+ optional -b binding ID) -> binding resolution shared by request routing and /__ready.
// targetOrigin must already be canonical; bindingId must be null or a BINDING_ID_RE-valid string.
export function resolveBinding(state, targetOrigin, bindingId = null) {
  if (bindingId !== null) {
    if (!Object.hasOwn(state.bindings, bindingId)) {
      return errRes(404, 'unknown_binding', `Binding "${bindingId}" not found`, 'Check configured bindings with: sap doctor', { origin: targetOrigin });
    }
    const binding = state.bindings[bindingId];
    if (binding.origin !== targetOrigin) {
      return errRes(
        400,
        'origin_mismatch',
        `Binding "${bindingId}" is pinned to ${binding.origin}, not ${targetOrigin}`,
        'Use the matching origin or select the right binding with -b.',
        { origin: targetOrigin, bindingId },
      );
    }
    return { ok: true, binding };
  }
  const matches = Object.values(state.bindings).filter((b) => b.origin === targetOrigin);
  if (matches.length === 0) {
    return errRes(
      404,
      'host_not_configured',
      `No binding configured for origin ${targetOrigin}`,
      'Add a binding for this origin in hosts.json or run: sap doctor',
      { origin: targetOrigin },
    );
  }
  if (matches.length > 1) {
    const candidates = matches.map((b) => b.id).sort();
    return errRes(
      409,
      'ambiguous_binding',
      `Multiple bindings match ${targetOrigin}: ${candidates.join(', ')}`,
      `Re-run with -b <bindingId> (candidates: ${candidates.join(', ')})`,
      { origin: targetOrigin, candidates },
    );
  }
  return { ok: true, binding: matches[0] };
}

export function routeRequest({ method, url, headers = {}, rawHeaders = null, hasBody = false }, state) {
  if (!ALLOWED_METHODS.has(method)) return errRes(405, 'method_not_allowed', `Method ${method} is not allowed`, 'Use GET, HEAD, POST, PUT, PATCH, or DELETE.');
  if ((method === 'GET' || method === 'HEAD') && hasBody) return errRes(400, 'invalid_request', `${method} requests must not carry a body`, 'Remove the request body or use POST/PUT/PATCH.');
  if (typeof url !== 'string' || !url.startsWith('/') || url.startsWith('//') || url.includes('#')) {
    return errRes(400, 'invalid_target', 'Request target must be origin-form starting with a single / without # fragments', 'Use sap <method> https://<host>/<path>.');
  }

  const originHdr = getSingleHeader(headers, 'x-sap-origin');
  if (!originHdr.present) {
    return errRes(400, 'missing_origin', 'Missing required X-SAP-Origin header', 'Use sap <method> https://<host>/<path>.');
  }
  if (originHdr.duplicate || typeof originHdr.value !== 'string') {
    return errRes(400, 'invalid_origin', 'X-SAP-Origin must be a single canonical https:// origin string', 'Use sap <method> https://<host>/<path>.');
  }
  let targetOrigin;
  try {
    targetOrigin = assertCanonicalHttpsOrigin(originHdr.value, 'X-SAP-Origin');
  } catch (err) {
    return errRes(400, 'invalid_origin', err.message, 'Pass a canonical https:// origin.');
  }

  const bindingHdr = getSingleHeader(headers, 'x-sap-binding');
  if (bindingHdr.present && (bindingHdr.duplicate || typeof bindingHdr.value !== 'string' || !BINDING_ID_RE.test(bindingHdr.value))) {
    return errRes(400, 'invalid_binding', 'X-SAP-Binding must be a valid non-empty binding ID', 'Pass a valid binding ID with -b <bindingId>.', { origin: targetOrigin });
  }
  const resolved = resolveBinding(state, targetOrigin, bindingHdr.present ? bindingHdr.value : null);
  if (!resolved.ok) return resolved;
  const { binding } = resolved;

  const meta = { origin: binding.origin, bindingId: binding.id };
  const qIdx = url.indexOf('?');
  const rawPath = qIdx === -1 ? url : url.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : url.slice(qIdx + 1);

  const rest = rawPath.slice(1);
  if (rest.includes('//') || rawPath.endsWith('//')) {
    return errRes(400, 'invalid_path', 'Empty or duplicate path segments are forbidden', 'Remove duplicate slashes.', meta);
  }
  const hasTrailingSlash = rest.length > 0 && rest.endsWith('/');
  const trimmedRest = hasTrailingSlash ? rest.slice(0, -1) : rest;

  const segments = [];
  for (const rawSeg of trimmedRest === '' ? [] : trimmedRest.split('/')) {
    if (!rawSeg) return errRes(400, 'invalid_path', 'Empty path segment rejected', 'Normalize the request path.', meta);
    let decoded;
    try { decoded = decodeURIComponent(rawSeg); } catch {
      return errRes(400, 'invalid_path', 'Malformed percent-encoding in path segment', 'Ensure valid UTF-8.', meta);
    }
    if (!decoded || decoded === '.' || decoded === '..' || BAD_SEGMENT_RE.test(decoded)) {
      return errRes(400, 'invalid_path', 'Forbidden path segment or control character', 'Remove traversal, separator, or control characters.', meta);
    }
    segments.push(decoded);
  }

  if (isDeniedByPolicy(binding.policy, method, segments)) {
    return errRes(
      403,
      'policy_denied',
      `${method} /${segments.join('/')} denied by binding "${binding.id}" policy`,
      'Verify allowed methods and paths in hosts.json.',
      meta,
    );
  }

  const isGraphql = binding.policy.graphql ? matchesGraphqlPath(binding.policy.graphql, segments) : false;
  if (isGraphql && method !== 'POST') {
    return errRes(
      405,
      'graphql_method_not_allowed',
      `${method} /${segments.join('/')} is forbidden on GraphQL endpoint (only POST is allowed)`,
      'Send GraphQL operations via POST with Content-Type: application/json.',
      meta,
    );
  }

  const policyEval = evaluatePolicy(binding.policy, method, segments);
  if (!policyEval.allowed) {
    return errRes(
      403,
      'policy_denied',
      `${method} /${segments.join('/')} denied by binding "${binding.id}" policy`,
      'Verify allowed methods and paths in hosts.json.',
      meta,
    );
  }

  const csrfViolation = checkCsrfCallerRequest(binding, segments, headers);
  if (csrfViolation) {
    return errRes(csrfViolation.status, csrfViolation.error, csrfViolation.reason, csrfViolation.remediation, meta);
  }

  const rebuiltParams = new URLSearchParams();
  const queryKeys = [];
  const policyQ = binding.policy.allowQueryParams ? new Set(binding.policy.allowQueryParams) : null;
  if (rawQuery !== '') {
    if (QUERY_VALUE_CONTROL_RE.test(rawQuery)) return errRes(400, 'invalid_query', 'Control character in query string', 'Remove control characters.', meta);
    for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
      if (CONTROL_RE.test(k) || QUERY_VALUE_CONTROL_RE.test(v)) return errRes(400, 'invalid_query', 'Control character in query parameter', 'Remove control characters.', meta);
      if (BLOCKED_QUERY_KEYS.has(k.toLowerCase())) return errRes(400, 'forbidden_query_param', `Query parameter "${k}" is forbidden`, 'Remove auth/override query parameters.', meta);
      if (isGraphql && FORBIDDEN_GRAPHQL_QUERY_PARAMS.has(k.toLowerCase())) {
        return errRes(
          400,
          'graphql_query_param_forbidden',
          `Query parameter "${k}" is forbidden on GraphQL endpoints`,
          'Send GraphQL parameters in the JSON POST body.',
          meta,
        );
      }
      if (policyQ && !policyQ.has(k)) return errRes(403, 'query_param_denied', `Query parameter "${k}" not allowed by binding policy`, 'Update policy.allowQueryParams if needed.', meta);
      queryKeys.push(k);
      rebuiltParams.append(k, v);
    }
  }

  if (isGraphql) {
    const transportCheck = validateGraphqlTransportHeaders(headers, rawHeaders);
    if (!transportCheck.ok) {
      return errRes(transportCheck.status, transportCheck.error, transportCheck.reason, transportCheck.remediation, meta);
    }
  }

  const policyH = new Set((binding.policy.allowHeaders ?? []).map((h) => h.toLowerCase()));
  const forwardHeaders = Object.create(null);
  for (const [rawName, rawVal] of Object.entries(headers)) {
    if (rawVal === undefined) continue;
    const name = rawName.toLowerCase();
    if (isForbiddenHeader(name)) continue;
    if (!BASELINE_SAFE_HEADERS.has(name) && !policyH.has(name)) continue;
    const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal);
    if (CONTROL_RE.test(valStr)) return errRes(400, 'invalid_header', `Control character in header ${name}`, 'Remove control characters.', meta);
    forwardHeaders[name] = valStr;
  }

  const encodedPath = segments.map(encodePcharSegment).join('/');
  let fullPath = '/' + encodedPath;
  if (hasTrailingSlash && !fullPath.endsWith('/')) fullPath += '/';
  const qs = rebuiltParams.toString();

  return {
    ok: true, binding, origin: binding.origin, method, segments,
    pathname: '/' + segments.join('/'),
    queryKeys, forwardHeaders,
    confirm: policyEval.confirm,
    isGraphql,
    upstreamUrl: `${binding.origin}${fullPath}${qs ? '?' + qs : ''}`,
  };
}

/**
 * Full per-hop Construct-Don't-Filter RFC 3986 + policy re-validation for same-origin redirects.
 */
export function validateRedirectHopTarget(binding, method, rawTarget) {
  if (!ALLOWED_METHODS.has(method)) {
    return { ok: false, status: 403, code: 'redirect_policy_denied', reason: `Method ${method} is not allowed on redirect` };
  }
  if (typeof rawTarget !== 'string' || !rawTarget.startsWith('/') || rawTarget.startsWith('//') || rawTarget.includes('#')) {
    return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Redirect target must be origin-form starting with a single /' };
  }

  const qIdx = rawTarget.indexOf('?');
  const rawPath = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : rawTarget.slice(qIdx + 1);

  const rest = rawPath.slice(1);
  if (rest.includes('//') || rawPath.endsWith('//')) {
    return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Empty or duplicate path segments in redirect Location' };
  }
  const hasTrailingSlash = rest.length > 0 && rest.endsWith('/');
  const trimmedRest = hasTrailingSlash ? rest.slice(0, -1) : rest;

  const segments = [];
  for (const rawSeg of trimmedRest === '' ? [] : trimmedRest.split('/')) {
    if (!rawSeg) {
      return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Empty path segment in redirect Location' };
    }
    let decoded;
    try {
      decoded = decodeURIComponent(rawSeg);
    } catch {
      return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Malformed percent-encoding in redirect Location' };
    }
    if (!decoded || decoded === '.' || decoded === '..' || BAD_SEGMENT_RE.test(decoded)) {
      return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Forbidden path segment or control character in redirect Location' };
    }
    segments.push(decoded);
  }

  if (binding.policy.graphql && matchesGraphqlPath(binding.policy.graphql, segments)) {
    return {
      ok: false,
      status: 403,
      code: 'redirect_graphql_forbidden',
      reason: `Redirect target ${method} /${segments.join('/')} lands on a GraphQL endpoint`,
    };
  }

  const policyEval = evaluatePolicy(binding.policy, method, segments);
  if (!policyEval.allowed || checkCsrfCallerRequest(binding, segments, {})) {
    return {
      ok: false,
      status: 403,
      code: 'redirect_policy_denied',
      reason: `Redirect target ${method} /${segments.join('/')} denied by binding "${binding.id}" policy`,
    };
  }

  const rebuiltParams = new URLSearchParams();
  const queryKeys = [];
  const policyQ = binding.policy.allowQueryParams ? new Set(binding.policy.allowQueryParams) : null;
  if (rawQuery !== '') {
    if (QUERY_VALUE_CONTROL_RE.test(rawQuery)) {
      return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Control character in redirect query string' };
    }
    for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
      if (CONTROL_RE.test(k) || QUERY_VALUE_CONTROL_RE.test(v)) {
        return { ok: false, status: 502, code: 'invalid_redirect_location', reason: 'Control character in redirect query parameter' };
      }
      if (BLOCKED_QUERY_KEYS.has(k.toLowerCase())) {
        return { ok: false, status: 400, code: 'forbidden_query_param', reason: `Redirect query parameter "${k}" is forbidden` };
      }
      if (policyQ && !policyQ.has(k)) {
        return { ok: false, status: 403, code: 'redirect_query_param_denied', reason: `Redirect query parameter "${k}" not allowed by binding policy` };
      }
      queryKeys.push(k);
      rebuiltParams.append(k, v);
    }
  }

  const encodedPath = segments.map(encodePcharSegment).join('/');
  let fullPath = '/' + encodedPath;
  if (hasTrailingSlash && !fullPath.endsWith('/')) fullPath += '/';
  const qs = rebuiltParams.toString();

  return {
    ok: true,
    segments,
    pathname: '/' + segments.join('/'),
    queryKeys,
    confirm: policyEval.confirm,
    upstreamUrl: `${binding.origin}${fullPath}${qs ? '?' + qs : ''}`,
  };
}
