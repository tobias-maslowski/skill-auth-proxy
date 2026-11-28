import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { verifyPrivateFile } from '../shared/runtime.mjs';

export const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
export const FORBIDDEN_HEADERS = new Set([
  'host', 'authorization', 'cookie', 'transfer-encoding', 'content-length',
  'content-encoding', 'connection', 'upgrade', 'expect', 'x-http-method-override',
  'x-http-method', 'x-method-override', 'x-original-url', 'x-rewrite-url', 'forwarded',
]);
const DISALLOWED_AUTH_HEADERS = new Set([
  'host', 'cookie', 'transfer-encoding', 'content-length', 'content-encoding',
  'connection', 'upgrade', 'expect', 'x-http-method-override', 'x-http-method',
  'x-method-override', 'x-original-url', 'x-rewrite-url', 'forwarded',
]);
export const BASELINE_SAFE_HEADERS = new Set(['accept', 'accept-language', 'content-type', 'if-none-match', 'if-match']);
export const BLOCKED_QUERY_KEYS = new Set([
  '_method', 'access_token', 'api_key', 'apikey', 'token', 'key', 'private_token', 'client_secret', 'auth',
]);

const CONTROL_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029]/;
const BAD_SEGMENT_RE = /[\/\\;%\x00-\x1F\x7F-\x9F\u2028\u2029]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PCHAR_NO_SEMI = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,=:@".split('').map((c) => c.charCodeAt(0)),
);

export const isForbiddenHeader = (name) => {
  const lower = name.toLowerCase();
  return FORBIDDEN_HEADERS.has(lower) || lower.startsWith('proxy-') || lower.startsWith('x-forwarded-');
};

export function encodePcharSegment(segment) {
  let out = '';
  for (const b of Buffer.from(segment, 'utf8')) {
    out += PCHAR_NO_SEMI.has(b) ? String.fromCharCode(b) : '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

export function assertCanonicalHttpsOrigin(raw, label = 'origin') {
  if (typeof raw !== 'string' || !raw) throw new Error(`${label} must be a non-empty string`);
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:') throw new Error(`${label} must use https: scheme: ${raw}`);
  if (u.username || u.password || u.pathname !== '/' || u.search || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a bare canonical origin: ${raw}`);
  }
  if (raw !== u.origin) throw new Error(`${label} must already be in canonical form (${u.origin}): ${raw}`);
  return u.origin;
}

function assertSafeOpArg(val, label) {
  if (typeof val !== 'string' || !val || val.startsWith('-') || CONTROL_RE.test(val)) {
    throw new Error(`Invalid ${label}: must be non-empty and not start with '-'`);
  }
}

function assertStringArray(val, label) {
  if (!Array.isArray(val) || val.some((x) => typeof x !== 'string' || !x)) {
    throw new Error(`${label} must be an array of non-empty strings`);
  }
}

function validatePolicy(policy, label) {
  if (!policy || typeof policy !== 'object') throw new Error(`${label} must be an object`);
  if (!Array.isArray(policy.allow)) throw new Error(`${label}.allow must be an array`);
  for (const rule of policy.allow) {
    if (!rule || typeof rule !== 'object' || !Array.isArray(rule.methods) || !Array.isArray(rule.paths)) {
      throw new Error(`${label}.allow entries require methods[] and paths[]`);
    }
    for (const m of rule.methods) if (!ALLOWED_METHODS.has(m)) throw new Error(`${label} disallowed method: ${m}`);
    assertStringArray(rule.paths, `${label}.allow[].paths`);
  }
  if (policy.deny !== undefined) {
    if (!Array.isArray(policy.deny)) throw new Error(`${label}.deny must be an array`);
    for (const d of policy.deny) {
      if (typeof d === 'string') {
        if (!d) throw new Error(`${label}.deny entry must be non-empty`);
        continue;
      }
      if (!d || typeof d !== 'object' || !Array.isArray(d.paths)) throw new Error(`${label}.deny entry invalid`);
      if (d.methods !== undefined && (!Array.isArray(d.methods) || d.methods.some((m) => !ALLOWED_METHODS.has(m)))) {
        throw new Error(`${label}.deny[].methods invalid`);
      }
      assertStringArray(d.paths, `${label}.deny[].paths`);
    }
  }
  if (policy.allowHeaders !== undefined) {
    assertStringArray(policy.allowHeaders, `${label}.allowHeaders`);
    for (const h of policy.allowHeaders) {
      if (!HEADER_NAME_RE.test(h) || isForbiddenHeader(h)) throw new Error(`${label}.allowHeaders forbidden: ${h}`);
    }
  }
  if (policy.allowQueryParams !== undefined) assertStringArray(policy.allowQueryParams, `${label}.allowQueryParams`);
  return policy;
}

export function validateHostsConfig(rawConfig) {
  if (!rawConfig || typeof rawConfig !== 'object') throw new Error('hosts.json must be a JSON object');
  const defaultAccount = rawConfig.op?.account;
  if (defaultAccount !== undefined) assertSafeOpArg(defaultAccount, 'op.account');
  if (rawConfig.routeSources !== undefined && !Array.isArray(rawConfig.routeSources)) {
    throw new Error('hosts.json routeSources must be an array');
  }
  const routeSources = rawConfig.routeSources ?? [];
  if (!rawConfig.bindings || typeof rawConfig.bindings !== 'object' || Array.isArray(rawConfig.bindings)) {
    throw new Error('hosts.json requires bindings object');
  }

  const bindings = {};
  for (const [id, b] of Object.entries(rawConfig.bindings)) {
    if (!b || typeof b !== 'object') throw new Error(`bindings.${id} must be an object`);
    const origin = assertCanonicalHttpsOrigin(b.origin, `bindings.${id}.origin`);
    const basePath = b.basePath ?? '/';
    if (
      typeof basePath !== 'string' || !basePath.startsWith('/') || basePath.includes('//') ||
      basePath.includes('..') || basePath.includes('\\') || basePath.includes('?') ||
      basePath.includes('#') || CONTROL_RE.test(basePath)
    ) throw new Error(`bindings.${id}.basePath is invalid: ${basePath}`);

    const account = b.account ?? defaultAccount;
    assertSafeOpArg(account, `bindings.${id}.account`);
    assertSafeOpArg(b.vault, `bindings.${id}.vault`);
    assertSafeOpArg(b.itemId, `bindings.${id}.itemId`);

    const auth = b.auth;
    if (!auth || typeof auth !== 'object') throw new Error(`bindings.${id}.auth required`);
    let normalizedAuth;
    if (auth.type === 'bearer') {
      if (typeof auth.field !== 'string' || !auth.field) throw new Error(`bindings.${id}.auth.field required`);
      normalizedAuth = { type: 'bearer', field: auth.field };
    } else if (auth.type === 'basic') {
      if (!auth.usernameField || !auth.passwordField) throw new Error(`bindings.${id}.auth basic fields required`);
      normalizedAuth = { type: 'basic', usernameField: auth.usernameField, passwordField: auth.passwordField };
    } else if (auth.type === 'header') {
      const hLower = typeof auth.headerName === 'string' ? auth.headerName.toLowerCase() : '';
      if (
        !hLower || !HEADER_NAME_RE.test(hLower) || DISALLOWED_AUTH_HEADERS.has(hLower) ||
        hLower.startsWith('proxy-') || hLower.startsWith('x-forwarded-') || !auth.field
      ) throw new Error(`bindings.${id}.auth header config invalid`);
      normalizedAuth = { type: 'header', headerName: hLower, field: auth.field, prefix: auth.prefix ?? '' };
    } else {
      throw new Error(`bindings.${id}.auth.type unsupported: ${auth.type}`);
    }

    const posInt = (v, def, name) => {
      if (v === undefined) return def;
      if (!Number.isInteger(v) || v <= 0) throw new Error(`bindings.${id}.${name} must be a positive integer`);
      return v;
    };

    bindings[id] = {
      id, origin, basePath, account, vault: b.vault, itemId: b.itemId,
      secretTtlSeconds: posInt(b.secretTtlSeconds, 600, 'secretTtlSeconds'),
      maxRequestBodyBytes: posInt(b.maxRequestBodyBytes, 2 * 1024 * 1024, 'maxRequestBodyBytes'),
      maxResponseBodyBytes: posInt(b.maxResponseBodyBytes, 10 * 1024 * 1024, 'maxResponseBodyBytes'),
      auth: normalizedAuth,
      ceiling: validatePolicy(b.ceiling, `bindings.${id}.ceiling`),
    };
  }
  return { op: { account: defaultAccount }, routeSources, bindings };
}

const expandHome = (p) => (p === '~' ? os.userInfo().homedir : p.startsWith('~/') ? path.join(os.userInfo().homedir, p.slice(2)) : p);

export function discoverRoutes(routeSources, bindings) {
  const candidates = [];
  const errors = [];
  const seenFiles = new Set();

  for (const src of routeSources) {
    const dir = path.resolve(expandHome(src));
    if (!fs.existsSync(dir)) continue;
    const files = [];
    const direct = path.join(dir, 'route.json');
    if (fs.existsSync(direct)) files.push(direct);

    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const ent of entries) {
      const sub = path.join(dir, ent.name);
      let isDir = ent.isDirectory();
      if (!isDir && ent.isSymbolicLink()) {
        try { isDir = fs.statSync(sub).isDirectory(); } catch {}
      }
      if (isDir) {
        const nested = path.join(sub, 'route.json');
        if (fs.existsSync(nested)) files.push(nested);
      }
    }
    for (const file of files) {
      let real;
      try { real = fs.realpathSync(file); } catch { continue; }
      if (seenFiles.has(real)) continue;
      seenFiles.add(real);
      try {
        const parsed = JSON.parse(fs.readFileSync(real, 'utf8'));
        const prefix = parsed.prefix;
        if (
          typeof prefix !== 'string' || prefix.length < 3 || !prefix.startsWith('/') || !prefix.endsWith('/') ||
          prefix.startsWith('/__') || prefix.includes('//') || prefix.includes('..') || prefix.includes('?') || CONTROL_RE.test(prefix)
        ) throw new Error(`Invalid route prefix: ${prefix}`);
        if (!Object.hasOwn(bindings, parsed.binding)) throw new Error(`Unknown binding "${parsed.binding}"`);
        candidates.push({ prefix, binding: parsed.binding, narrow: validatePolicy(parsed.narrow, `${file}:narrow`), source: file });
      } catch (err) {
        errors.push({ source: file, error: err.message });
      }
    }
  }
  return compileRoutes(candidates, errors);
}

export function compileRoutes(candidates, errors = []) {
  const collided = new Set();
  const quarantined = new Map();
  for (let i = 0; i < candidates.length; i++) {
    for (let j = i + 1; j < candidates.length; j++) {
      const [a, b] = [candidates[i].prefix, candidates[j].prefix];
      if (a === b || a.startsWith(b) || b.startsWith(a)) { collided.add(i); collided.add(j); }
    }
  }
  const routes = [];
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    if (collided.has(i)) {
      const q = quarantined.get(c.prefix) ?? { prefix: c.prefix, sources: [], reason: 'prefix_collision' };
      q.sources.push(c.source ?? '<inline>');
      quarantined.set(c.prefix, q);
    } else {
      routes.push(c);
    }
  }
  return { routes, quarantined: Array.from(quarantined.values()), errors };
}

export function loadRouterConfig(configPath, { verifyPermissions = true } = {}) {
  if (verifyPermissions) verifyPrivateFile(configPath);
  const config = validateHostsConfig(JSON.parse(fs.readFileSync(configPath, 'utf8')));
  return { ...config, ...discoverRoutes(config.routeSources, config.bindings) };
}

const splitPattern = (p) => {
  const trimmed = p.replace(/^\/|\/$/g, '');
  return trimmed === '' ? [] : trimmed.split('/');
};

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

export function matchesPolicy(policy, method, segments) {
  for (const d of policy.deny ?? []) {
    if (typeof d === 'string' && matchSegments(splitPattern(d), segments)) return false;
    if (typeof d === 'object' && (!d.methods || d.methods.includes(method)) && d.paths.some((p) => matchSegments(splitPattern(p), segments))) {
      return false;
    }
  }
  return (policy.allow ?? []).some(
    (r) => r.methods.includes(method) && r.paths.some((p) => matchSegments(splitPattern(p), segments)),
  );
}

const errRes = (status, error, reason, remediation) => ({ ok: false, status, error, reason, remediation });

export function routeRequest({ method, url, headers = {}, hasBody = false }, state) {
  if (!ALLOWED_METHODS.has(method)) return errRes(405, 'method_not_allowed', `Method ${method} is not allowed`, 'Use GET, HEAD, POST, PUT, PATCH, or DELETE.');
  if ((method === 'GET' || method === 'HEAD') && hasBody) return errRes(400, 'invalid_request', `${method} requests must not carry a body`, 'Remove the request body or use POST/PUT/PATCH.');
  if (typeof url !== 'string' || !url.startsWith('/') || url.startsWith('//')) return errRes(400, 'invalid_target', 'Request target must be origin-form starting with a single /', 'Pass a relative path like /github/user.');

  const qIdx = url.indexOf('?');
  const rawPath = qIdx === -1 ? url : url.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : url.slice(qIdx + 1);

  for (const q of state.quarantined) {
    if (rawPath.startsWith(q.prefix)) return errRes(403, 'route_quarantined', `Prefix ${q.prefix} is quarantined due to route collision`, 'Run: sap doctor');
  }
  const route = state.routes.find((r) => rawPath.startsWith(r.prefix));
  if (!route) return errRes(404, 'route_not_found', `No route matches ${rawPath}`, 'Check route.json prefixes or run: sap doctor');
  const binding = state.bindings[route.binding];

  const rest = rawPath.slice(route.prefix.length);
  if (rest.includes('//') || rawPath.endsWith('//')) return errRes(400, 'invalid_path', 'Empty or duplicate path segments are forbidden', 'Remove duplicate slashes.');
  const hasTrailingSlash = rest.length > 0 && rest.endsWith('/');
  const trimmedRest = hasTrailingSlash ? rest.slice(0, -1) : rest;

  const segments = [];
  for (const rawSeg of trimmedRest === '' ? [] : trimmedRest.split('/')) {
    if (!rawSeg) return errRes(400, 'invalid_path', 'Empty path segment rejected', 'Normalize the request path.');
    let decoded;
    try { decoded = decodeURIComponent(rawSeg); } catch { return errRes(400, 'invalid_path', 'Malformed percent-encoding in path segment', 'Ensure valid UTF-8.'); }
    if (!decoded || decoded === '.' || decoded === '..' || BAD_SEGMENT_RE.test(decoded)) {
      return errRes(400, 'invalid_path', 'Forbidden path segment or control character', 'Remove traversal, separator, or control characters.');
    }
    segments.push(decoded);
  }

  if (!matchesPolicy(binding.ceiling, method, segments) || !matchesPolicy(route.narrow, method, segments)) {
    return errRes(403, 'policy_denied', `${method} /${segments.join('/')} denied by binding ceiling or route policy`, 'Verify allowed methods/paths in hosts.json and route.json.');
  }

  const rebuiltParams = new URLSearchParams();
  const queryKeys = [];
  const ceilingQ = binding.ceiling.allowQueryParams ? new Set(binding.ceiling.allowQueryParams) : null;
  const routeQ = route.narrow.allowQueryParams ? new Set(route.narrow.allowQueryParams) : null;
  if (rawQuery !== '') {
    if (CONTROL_RE.test(rawQuery)) return errRes(400, 'invalid_query', 'Control character in query string', 'Remove control characters.');
    for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
      if (CONTROL_RE.test(k) || CONTROL_RE.test(v)) return errRes(400, 'invalid_query', 'Control character in query parameter', 'Remove control characters.');
      if (BLOCKED_QUERY_KEYS.has(k.toLowerCase())) return errRes(400, 'forbidden_query_param', `Query parameter "${k}" is forbidden`, 'Remove auth/override query parameters.');
      if (ceilingQ && !ceilingQ.has(k)) return errRes(403, 'query_param_denied', `Query parameter "${k}" not allowed by binding ceiling`, 'Update ceiling.allowQueryParams if needed.');
      if (routeQ && !routeQ.has(k)) return errRes(403, 'query_param_denied', `Query parameter "${k}" not allowed by route`, 'Update route.json narrow.allowQueryParams if needed.');
      queryKeys.push(k);
      rebuiltParams.append(k, v);
    }
  }

  const ceilingH = new Set((binding.ceiling.allowHeaders ?? []).map((h) => h.toLowerCase()));
  const routeH = route.narrow.allowHeaders ? new Set(route.narrow.allowHeaders.map((h) => h.toLowerCase())) : null;
  const forwardHeaders = {};
  for (const [rawName, rawVal] of Object.entries(headers)) {
    if (rawVal === undefined) continue;
    const name = rawName.toLowerCase();
    if (isForbiddenHeader(name)) continue;
    if (!BASELINE_SAFE_HEADERS.has(name) && !(ceilingH.has(name) && (!routeH || routeH.has(name)))) continue;
    const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal);
    if (CONTROL_RE.test(valStr)) return errRes(400, 'invalid_header', `Control character in header ${name}`, 'Remove control characters.');
    forwardHeaders[name] = valStr;
  }

  const encodedPath = segments.map(encodePcharSegment).join('/');
  const base = binding.basePath.endsWith('/') ? binding.basePath : binding.basePath + '/';
  let fullPath = encodedPath ? `${base}${encodedPath}` : binding.basePath;
  if (hasTrailingSlash && !fullPath.endsWith('/')) fullPath += '/';
  const qs = rebuiltParams.toString();

  return {
    ok: true, route, binding, method, segments,
    pathname: '/' + segments.join('/'),
    queryKeys, forwardHeaders,
    upstreamUrl: `${binding.origin}${fullPath}${qs ? '?' + qs : ''}`,
  };
}
