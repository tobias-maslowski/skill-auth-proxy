import crypto from 'node:crypto';
import fs from 'node:fs';
import { CONTROL_RE, QUERY_VALUE_CONTROL_RE, verifyHardenedConfigFile, verifyPrivateFile } from '../shared/runtime.mjs';
import { DEFAULT_CONFIRM_TTL_SECONDS, MAX_CONFIRM_TTL_SECONDS } from './confirm.mjs';
import {
  ALLOWED_GRAPHQL_OPERATIONS,
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_QUERY_BYTES,
  DEFAULT_MAX_TOKENS,
  FORBIDDEN_GRAPHQL_QUERY_PARAMS,
  GRAPHQL_NAME_RE,
  MAX_DEPTH_LIMIT,
  MAX_QUERY_BYTES_LIMIT,
  MAX_TOKENS_LIMIT,
  SHA256_HEX_RE,
  validateGraphqlTransportHeaders,
} from './graphql.mjs';
import { PROVIDERS, getProvider } from './providers/index.mjs';
import { COOKIE_NAME_RE } from './cookies.mjs';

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

const BAD_SEGMENT_RE = /[\/\\;%\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
const BAD_POLICY_PATH_RE = /[?#\\;%\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
const PRINTABLE_NON_SPACE_ASCII_RE = /^[\x21-\x7E]+$/;
const SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const RESERVED_AUTHZ_QUERY_PARAMS = new Set([
  'response_type', 'client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'scope',
]);
const RESERVED_TOKEN_QUERY_PARAMS = new Set([
  'grant_type', 'code', 'redirect_uri', 'client_id', 'client_secret', 'code_verifier', 'refresh_token', 'device_code', 'scope',
]);
const ALLOWED_TOKEN_AUTH_METHODS = new Set(['none', 'client_secret_basic', 'client_secret_post']);
const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
const BINDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PCHAR_NO_SEMI = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,=:@".split('').map((c) => c.charCodeAt(0)),
);

export const isForbiddenHeader = (name) => {
  const lower = name.toLowerCase();
  return (
    FORBIDDEN_HEADERS.has(lower) ||
    lower.startsWith('proxy-') ||
    lower.startsWith('x-forwarded-') ||
    lower.startsWith('x-sap-')
  );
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

export function assertCanonicalHttpsEndpointUrl(raw, label = 'endpointUrl') {
  if (typeof raw !== 'string' || !raw || !PRINTABLE_NON_SPACE_ASCII_RE.test(raw)) {
    throw new Error(`${label} must be a non-empty printable ASCII URL`);
  }
  if (raw.includes('#') || raw.includes('\\')) {
    throw new Error(`${label} must not contain fragments or backslashes: ${raw}`);
  }
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a canonical https: URL without userinfo or trailing dot: ${raw}`);
  }
  const afterOrigin = raw.slice(u.origin.length);
  if (!raw.startsWith(u.origin) || (afterOrigin !== '' && !afterOrigin.startsWith('/') && !afterOrigin.startsWith('?'))) {
    throw new Error(`${label} must use canonical lowercase host without default :443 port (${u.origin}): ${raw}`);
  }
  const qIdx = afterOrigin.indexOf('?');
  const rawPath = qIdx === -1 ? afterOrigin : afterOrigin.slice(0, qIdx);
  if (rawPath.includes('//') || rawPath.split('/').some((seg) => seg === '.' || seg === '..') ||
      u.pathname.includes('//') || u.pathname.split('/').some((seg) => seg === '..')) {
    throw new Error(`${label} must not contain ".", "..", or "//" path segments: ${raw}`);
  }
  return raw;
}

export function assertCanonicalIssuerUrl(raw, label = 'issuer') {
  if (typeof raw !== 'string' || !raw || !PRINTABLE_NON_SPACE_ASCII_RE.test(raw)) {
    throw new Error(`${label} must be a non-empty printable ASCII URL`);
  }
  if (raw.includes('?') || raw.includes('#') || raw.includes('\\')) {
    throw new Error(`${label} must not contain query, fragment, or backslash: ${raw}`);
  }
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a canonical https: issuer URL: ${raw}`);
  }
  const rawPath = raw.slice(u.origin.length);
  if (!raw.startsWith(u.origin) || (rawPath !== '' && !rawPath.startsWith('/'))) {
    throw new Error(`${label} must use canonical lowercase origin without default :443 port (${u.origin}): ${raw}`);
  }
  if (rawPath.includes('//') || rawPath.split('/').some((seg) => seg === '.' || seg === '..') ||
      u.pathname.includes('//') || u.pathname.split('/').some((seg) => seg === '..')) {
    throw new Error(`${label} must not contain ".", "..", or "//" path segments: ${raw}`);
  }
  return raw;
}

function assertStringArray(val, label) {
  if (!Array.isArray(val) || val.some((x) => typeof x !== 'string' || !x)) {
    throw new Error(`${label} must be an array of non-empty strings`);
  }
}

function assertPolicyPath(p, label) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.includes('//') || p.includes('..') || BAD_POLICY_PATH_RE.test(p)) {
    throw new Error(`${label} contains invalid path pattern "${p}": must start with '/' and omit ?, #, //, .., \\, %, ;, and control chars`);
  }
}

const ALLOWED_TOP_LEVEL_KEYS = new Set(['providers', 'bindings', 'notifications']);
const ALLOWED_BINDING_KEYS = new Set([
  'origin', 'secret', 'secretTtlSeconds', 'maxRequestBodyBytes', 'maxResponseBodyBytes', 'auth', 'policy',
]);
const ALLOWED_POLICY_KEYS = new Set(['allow', 'deny', 'allowHeaders', 'allowQueryParams', 'graphql', 'redirects']);
const ALLOWED_REDIRECTS_KEYS = new Set(['mode', 'maxHops']);
const ALLOWED_COOKIE_LOGIN_KEYS = new Set([
  'url', 'method', 'format', 'fields', 'extraParams', 'headers', 'successStatuses', 'requiredCookies',
]);
const ALLOWED_COOKIE_SUCCESS_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_GRAPHQL_POLICY_KEYS = new Set([
  'paths', 'allowOperations', 'allowMutations', 'denyMutations', 'allowIntrospection',
  'confirmMutations', 'confirmTtlSeconds', 'maxQueryBytes', 'maxTokens', 'maxDepth', 'trustedDocuments',
]);
const ALLOWED_ALLOW_RULE_KEYS = new Set(['methods', 'paths', 'confirm', 'confirmTtlSeconds']);
const ALLOWED_DENY_RULE_KEYS = new Set(['methods', 'paths']);
const ALLOWED_CONFIRM_MODES = new Set(['dialog', 'notify']);
const ALLOWED_AUTH_KEYS = {
  bearer: new Set(['type', 'field']),
  basic: new Set(['type', 'usernameField', 'passwordField']),
  header: new Set(['type', 'headerName', 'field', 'prefix']),
  cookie: new Set(['type', 'login']),
  oauth: new Set([
    'type',
    'clientId',
    'authorizationUrl',
    'tokenUrl',
    'deviceAuthorizationUrl',
    'issuer',
    'scopes',
    'callbackPort',
    'callbackPath',
    'clientSecretField',
    'tokenEndpointAuthMethod',
    'tokenField',
  ]),
};

function assertNoQueryCollisions(rawUrl, reservedKeys, label) {
  const u = new URL(rawUrl);
  for (const k of u.searchParams.keys()) {
    if (reservedKeys.has(asciiLower(k))) {
      throw new Error(`${label} must not contain reserved OAuth query parameter "${k}"`);
    }
  }
}

function validateOAuthConfig(auth, label) {
  assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.oauth, label);

  if (typeof auth.clientId !== 'string' || !auth.clientId || auth.clientId.length > 512 || CONTROL_RE.test(auth.clientId)) {
    throw new Error(`${label}.clientId must be a non-empty string (<= 512 chars) without control characters`);
  }

  const tokenUrl = assertCanonicalHttpsEndpointUrl(auth.tokenUrl, `${label}.tokenUrl`);
  assertNoQueryCollisions(tokenUrl, RESERVED_TOKEN_QUERY_PARAMS, `${label}.tokenUrl`);

  let authorizationUrl = null;
  if (auth.authorizationUrl !== undefined) {
    authorizationUrl = assertCanonicalHttpsEndpointUrl(auth.authorizationUrl, `${label}.authorizationUrl`);
    assertNoQueryCollisions(authorizationUrl, RESERVED_AUTHZ_QUERY_PARAMS, `${label}.authorizationUrl`);
  }

  let deviceAuthorizationUrl = null;
  if (auth.deviceAuthorizationUrl !== undefined) {
    deviceAuthorizationUrl = assertCanonicalHttpsEndpointUrl(auth.deviceAuthorizationUrl, `${label}.deviceAuthorizationUrl`);
    assertNoQueryCollisions(deviceAuthorizationUrl, RESERVED_TOKEN_QUERY_PARAMS, `${label}.deviceAuthorizationUrl`);
  }

  if (!authorizationUrl && !deviceAuthorizationUrl) {
    throw new Error(`${label} requires at least one of authorizationUrl or deviceAuthorizationUrl`);
  }

  const issuer = auth.issuer !== undefined ? assertCanonicalIssuerUrl(auth.issuer, `${label}.issuer`) : null;

  let scopes = [];
  if (auth.scopes !== undefined) {
    if (!Array.isArray(auth.scopes)) throw new Error(`${label}.scopes must be an array`);
    const seen = new Set();
    for (const s of auth.scopes) {
      if (typeof s !== 'string' || !s || !SCOPE_TOKEN_RE.test(s)) {
        throw new Error(`${label}.scopes entries must be valid RFC 6749 scope tokens`);
      }
      if (!seen.has(s)) {
        seen.add(s);
        scopes.push(s);
      }
    }
  }

  if (!authorizationUrl && (auth.callbackPort !== undefined || auth.callbackPath !== undefined)) {
    throw new Error(`${label}.callbackPort and callbackPath are only valid when authorizationUrl is configured`);
  }

  let callbackPort = 0;
  if (auth.callbackPort !== undefined) {
    if (!Number.isInteger(auth.callbackPort) || (auth.callbackPort !== 0 && (auth.callbackPort < 1024 || auth.callbackPort > 65535))) {
      throw new Error(`${label}.callbackPort must be 0 or an integer between 1024 and 65535`);
    }
    callbackPort = auth.callbackPort;
  }

  let callbackPath = '/oauth/callback';
  if (auth.callbackPath !== undefined) {
    assertPolicyPath(auth.callbackPath, `${label}.callbackPath`);
    if (auth.callbackPath.includes('*') || auth.callbackPath === '/__' || auth.callbackPath.startsWith('/__')) {
      throw new Error(`${label}.callbackPath must not contain wildcards or reserved /__ prefix`);
    }
    callbackPath = auth.callbackPath;
  }

  let clientSecretField = null;
  if (auth.clientSecretField !== undefined) {
    if (typeof auth.clientSecretField !== 'string' || !auth.clientSecretField || CONTROL_RE.test(auth.clientSecretField)) {
      throw new Error(`${label}.clientSecretField must be a non-empty string without control characters`);
    }
    if (auth.clientSecretField === 'sap_allowed_origin') {
      throw new Error(`${label}.clientSecretField cannot be "sap_allowed_origin"`);
    }
    clientSecretField = auth.clientSecretField;
  }

  let tokenField = 'oauth_token';
  if (auth.tokenField !== undefined) {
    if (typeof auth.tokenField !== 'string' || !auth.tokenField || CONTROL_RE.test(auth.tokenField)) {
      throw new Error(`${label}.tokenField must be a non-empty string without control characters`);
    }
    if (auth.tokenField === 'sap_allowed_origin') {
      throw new Error(`${label}.tokenField cannot be "sap_allowed_origin"`);
    }
    tokenField = auth.tokenField;
  }

  if (clientSecretField !== null && tokenField === clientSecretField) {
    throw new Error(`${label}.tokenField must not equal ${label}.clientSecretField`);
  }

  const defaultMethod = clientSecretField === null ? 'none' : 'client_secret_basic';
  const tokenEndpointAuthMethod = auth.tokenEndpointAuthMethod !== undefined ? auth.tokenEndpointAuthMethod : defaultMethod;
  if (typeof tokenEndpointAuthMethod !== 'string' || !ALLOWED_TOKEN_AUTH_METHODS.has(tokenEndpointAuthMethod)) {
    throw new Error(`${label}.tokenEndpointAuthMethod must be "none", "client_secret_basic", or "client_secret_post"`);
  }
  if (tokenEndpointAuthMethod === 'none' && clientSecretField !== null) {
    throw new Error(`${label}.tokenEndpointAuthMethod "none" is only valid when clientSecretField is omitted`);
  }
  if (tokenEndpointAuthMethod !== 'none' && clientSecretField === null) {
    throw new Error(`${label}.tokenEndpointAuthMethod "${tokenEndpointAuthMethod}" requires clientSecretField`);
  }

  return {
    type: 'oauth',
    clientId: auth.clientId,
    authorizationUrl,
    tokenUrl,
    deviceAuthorizationUrl,
    issuer,
    scopes,
    callbackPort: authorizationUrl ? callbackPort : null,
    callbackPath: authorizationUrl ? callbackPath : null,
    clientSecretField,
    tokenEndpointAuthMethod,
    tokenField,
  };
}

function validateCookieAuthConfig(auth, origin, label) {
  assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.cookie, label);
  const login = auth.login;
  if (!login || typeof login !== 'object' || Array.isArray(login)) {
    throw new Error(`${label}.login must be a JSON object`);
  }
  assertNoUnknownKeys(login, ALLOWED_COOKIE_LOGIN_KEYS, `${label}.login`);

  const url = assertCanonicalHttpsEndpointUrl(login.url, `${label}.login.url`);
  if (new URL(url).origin !== origin) {
    throw new Error(`${label}.login.url origin must match binding origin ${origin}`);
  }

  const method = login.method !== undefined ? login.method : 'POST';
  if (method !== 'POST') {
    throw new Error(`${label}.login.method must be "POST"`);
  }

  const format = login.format !== undefined ? login.format : 'json';
  if (format !== 'json' && format !== 'form') {
    throw new Error(`${label}.login.format must be "json" or "form"`);
  }

  if (!login.fields || typeof login.fields !== 'object' || Array.isArray(login.fields)) {
    throw new Error(`${label}.login.fields must be a non-empty JSON object`);
  }
  const fieldEntries = Object.entries(login.fields);
  if (fieldEntries.length < 1 || fieldEntries.length > 8) {
    throw new Error(`${label}.login.fields must contain between 1 and 8 entries`);
  }
  const fields = {};
  for (const [k, v] of fieldEntries) {
    if (
      typeof k !== 'string' ||
      !k ||
      k.length > 128 ||
      CONTROL_RE.test(k) ||
      FORBIDDEN_OBJECT_KEYS.has(k)
    ) {
      throw new Error(`${label}.login.fields contains invalid payload key "${k}"`);
    }
    if (
      typeof v !== 'string' ||
      !v ||
      v.length > 128 ||
      CONTROL_RE.test(v) ||
      v === 'sap_allowed_origin'
    ) {
      throw new Error(`${label}.login.fields.${k} must be a valid vault field name (not "sap_allowed_origin")`);
    }
    fields[k] = v;
  }

  const extraParams = {};
  if (login.extraParams !== undefined) {
    if (!login.extraParams || typeof login.extraParams !== 'object' || Array.isArray(login.extraParams)) {
      throw new Error(`${label}.login.extraParams must be a JSON object`);
    }
    const extraEntries = Object.entries(login.extraParams);
    if (extraEntries.length > 16) {
      throw new Error(`${label}.login.extraParams must contain at most 16 entries`);
    }
    for (const [k, v] of extraEntries) {
      if (
        typeof k !== 'string' ||
        !k ||
        k.length > 128 ||
        CONTROL_RE.test(k) ||
        FORBIDDEN_OBJECT_KEYS.has(k)
      ) {
        throw new Error(`${label}.login.extraParams contains invalid key "${k}"`);
      }
      if (Object.hasOwn(fields, k)) {
        throw new Error(`${label}.login.extraParams key "${k}" collides with login.fields`);
      }
      const validPrimitive =
        (typeof v === 'string' && v.length <= 512 && !CONTROL_RE.test(v)) ||
        (typeof v === 'number' && Number.isFinite(v)) ||
        typeof v === 'boolean';
      if (!validPrimitive) {
        throw new Error(`${label}.login.extraParams.${k} must be a string (<=512 chars), finite number, or boolean`);
      }
      extraParams[k] = v;
    }
  }

  const headers = {};
  if (login.headers !== undefined) {
    if (!login.headers || typeof login.headers !== 'object' || Array.isArray(login.headers)) {
      throw new Error(`${label}.login.headers must be a JSON object`);
    }
    const hdrEntries = Object.entries(login.headers);
    if (hdrEntries.length > 16) {
      throw new Error(`${label}.login.headers must contain at most 16 entries`);
    }
    for (const [k, v] of hdrEntries) {
      if (typeof k !== 'string' || !k || !HEADER_NAME_RE.test(k) || FORBIDDEN_OBJECT_KEYS.has(k)) {
        throw new Error(`${label}.login.headers contains invalid header name "${k}"`);
      }
      const lower = asciiLower(k);
      if (lower === 'content-type' || isForbiddenHeader(lower)) {
        throw new Error(`${label}.login.headers forbids header "${k}"`);
      }
      if (Object.hasOwn(headers, lower)) {
        throw new Error(`${label}.login.headers contains duplicate header "${lower}"`);
      }
      if (typeof v !== 'string' || v.length > 1024 || CONTROL_RE.test(v)) {
        throw new Error(`${label}.login.headers.${k} must be a string (<=1024 chars) without control characters`);
      }
      headers[lower] = v;
    }
  }

  let successStatuses = [200, 201, 204, 302, 303];
  if (login.successStatuses !== undefined) {
    if (!Array.isArray(login.successStatuses) || login.successStatuses.length < 1 || login.successStatuses.length > 16) {
      throw new Error(`${label}.login.successStatuses must be a non-empty array of 1..16 status codes`);
    }
    const seen = new Set();
    const deduped = [];
    for (const st of login.successStatuses) {
      const okStatus =
        Number.isInteger(st) &&
        ((st >= 200 && st <= 299) || ALLOWED_COOKIE_SUCCESS_REDIRECT_STATUSES.has(st));
      if (!okStatus) {
        throw new Error(`${label}.login.successStatuses contains invalid status code: ${st}`);
      }
      if (!seen.has(st)) {
        seen.add(st);
        deduped.push(st);
      }
    }
    successStatuses = deduped;
  }

  let requiredCookies = [];
  if (login.requiredCookies !== undefined) {
    if (!Array.isArray(login.requiredCookies) || login.requiredCookies.length > 16) {
      throw new Error(`${label}.login.requiredCookies must be an array of at most 16 cookie names`);
    }
    const seen = new Set();
    const deduped = [];
    for (const c of login.requiredCookies) {
      if (typeof c !== 'string' || !COOKIE_NAME_RE.test(c)) {
        throw new Error(`${label}.login.requiredCookies contains invalid cookie name "${c}"`);
      }
      if (!seen.has(c)) {
        seen.add(c);
        deduped.push(c);
      }
    }
    requiredCookies = deduped;
  }

  return {
    type: 'cookie',
    login: {
      url,
      method,
      format,
      fields,
      extraParams,
      headers,
      successStatuses,
      requiredCookies,
    },
  };
}

function validateRedirectsPolicy(rawRedirects, label) {
  if (rawRedirects === undefined) return null;
  if (!rawRedirects || typeof rawRedirects !== 'object' || Array.isArray(rawRedirects)) {
    throw new Error(`${label} must be a JSON object`);
  }
  assertNoUnknownKeys(rawRedirects, ALLOWED_REDIRECTS_KEYS, label);
  if (rawRedirects.mode === 'off') {
    if (rawRedirects.maxHops !== undefined && rawRedirects.maxHops !== 0) {
      throw new Error(`${label}.maxHops must be omitted or 0 when mode is "off"`);
    }
    return null;
  }
  if (rawRedirects.mode === 'same-origin') {
    const maxHops = rawRedirects.maxHops !== undefined ? rawRedirects.maxHops : 3;
    if (!Number.isInteger(maxHops) || maxHops < 1 || maxHops > 5) {
      throw new Error(`${label}.maxHops must be an integer between 1 and 5`);
    }
    return { mode: 'same-origin', maxHops };
  }
  throw new Error(`${label}.mode must be "off" or "same-origin"`);
}

function assertNoUnknownKeys(obj, allowed, label) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`Unknown key "${key}" in ${label}`);
    }
  }
}

function validatePolicy(policy, label) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error(`${label} must be an object`);
  assertNoUnknownKeys(policy, ALLOWED_POLICY_KEYS, label);
  if (!Array.isArray(policy.allow)) throw new Error(`${label}.allow must be an array`);
  for (const rule of policy.allow) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule) || !Array.isArray(rule.methods) || !Array.isArray(rule.paths)) {
      throw new Error(`${label}.allow entries require methods[] and paths[]`);
    }
    assertNoUnknownKeys(rule, ALLOWED_ALLOW_RULE_KEYS, `${label}.allow[]`);
    for (const m of rule.methods) if (!ALLOWED_METHODS.has(m)) throw new Error(`${label} disallowed method: ${m}`);
    assertStringArray(rule.paths, `${label}.allow[].paths`);
    for (const p of rule.paths) assertPolicyPath(p, `${label}.allow[].paths`);
    if (rule.confirm !== undefined && (typeof rule.confirm !== 'string' || !ALLOWED_CONFIRM_MODES.has(rule.confirm))) {
      throw new Error(`${label}.allow[].confirm must be "dialog" or "notify"`);
    }
    if (rule.confirmTtlSeconds !== undefined) {
      if (rule.confirm !== 'dialog') {
        throw new Error(`${label}.allow[].confirmTtlSeconds is only valid when confirm is "dialog"`);
      }
      if (!Number.isInteger(rule.confirmTtlSeconds) || rule.confirmTtlSeconds < 0 || rule.confirmTtlSeconds > MAX_CONFIRM_TTL_SECONDS) {
        throw new Error(`${label}.allow[].confirmTtlSeconds must be an integer between 0 and ${MAX_CONFIRM_TTL_SECONDS}`);
      }
    }
  }
  if (policy.deny !== undefined) {
    if (!Array.isArray(policy.deny)) throw new Error(`${label}.deny must be an array`);
    for (const d of policy.deny) {
      if (typeof d === 'string') {
        assertPolicyPath(d, `${label}.deny`);
        continue;
      }
      if (!d || typeof d !== 'object' || Array.isArray(d) || !Array.isArray(d.paths)) throw new Error(`${label}.deny entry invalid`);
      assertNoUnknownKeys(d, ALLOWED_DENY_RULE_KEYS, `${label}.deny[]`);
      if (d.methods !== undefined && (!Array.isArray(d.methods) || d.methods.some((m) => !ALLOWED_METHODS.has(m)))) {
        throw new Error(`${label}.deny[].methods invalid`);
      }
      assertStringArray(d.paths, `${label}.deny[].paths`);
      for (const p of d.paths) assertPolicyPath(p, `${label}.deny[].paths`);
    }
  }
  if (policy.allowHeaders !== undefined) {
    assertStringArray(policy.allowHeaders, `${label}.allowHeaders`);
    for (const h of policy.allowHeaders) {
      if (!HEADER_NAME_RE.test(h) || isForbiddenHeader(h)) throw new Error(`${label}.allowHeaders forbidden: ${h}`);
    }
  }
  if (policy.allowQueryParams !== undefined) assertStringArray(policy.allowQueryParams, `${label}.allowQueryParams`);
  let normalizedGraphql = null;
  if (policy.graphql !== undefined) {
    normalizedGraphql = validateGraphqlPolicy(policy.graphql, `${label}.graphql`);
  }
  const normalizedRedirects = validateRedirectsPolicy(policy.redirects, `${label}.redirects`);
  return {
    ...policy,
    ...(normalizedGraphql ? { graphql: normalizedGraphql } : {}),
    redirects: normalizedRedirects,
  };
}

function validateGraphqlPolicy(gql, label) {
  if (!gql || typeof gql !== 'object' || Array.isArray(gql)) {
    throw new Error(`${label} must be a JSON object`);
  }
  assertNoUnknownKeys(gql, ALLOWED_GRAPHQL_POLICY_KEYS, label);

  assertStringArray(gql.paths, `${label}.paths`);
  if (gql.paths.length === 0) throw new Error(`${label}.paths must be a non-empty array`);
  for (const p of gql.paths) assertPolicyPath(p, `${label}.paths`);

  let allowOperations = ['query'];
  if (gql.allowOperations !== undefined) {
    assertStringArray(gql.allowOperations, `${label}.allowOperations`);
    if (gql.allowOperations.length === 0) throw new Error(`${label}.allowOperations must be a non-empty array`);
    for (const op of gql.allowOperations) {
      if (!ALLOWED_GRAPHQL_OPERATIONS.has(op)) {
        throw new Error(`${label}.allowOperations contains unsupported operation: ${op}`);
      }
    }
    allowOperations = Array.from(new Set(gql.allowOperations));
  }
  const allowOperationSet = new Set(allowOperations);

  let allowMutationSet = null;
  if (gql.allowMutations !== undefined) {
    if (!allowOperationSet.has('mutation')) {
      throw new Error(`${label}.allowMutations is only valid when "mutation" is in allowOperations`);
    }
    assertStringArray(gql.allowMutations, `${label}.allowMutations`);
    if (gql.allowMutations.length === 0) throw new Error(`${label}.allowMutations must be a non-empty array`);
    for (const m of gql.allowMutations) {
      if (!GRAPHQL_NAME_RE.test(m)) throw new Error(`${label}.allowMutations contains invalid GraphQL name: ${m}`);
    }
    allowMutationSet = new Set(gql.allowMutations);
  }

  const denyMutationSet = new Set();
  if (gql.denyMutations !== undefined) {
    assertStringArray(gql.denyMutations, `${label}.denyMutations`);
    for (const m of gql.denyMutations) {
      if (!GRAPHQL_NAME_RE.test(m)) throw new Error(`${label}.denyMutations contains invalid GraphQL name: ${m}`);
      denyMutationSet.add(m);
    }
  }

  if (gql.allowIntrospection !== undefined && typeof gql.allowIntrospection !== 'boolean') {
    throw new Error(`${label}.allowIntrospection must be a boolean`);
  }
  const allowIntrospection = gql.allowIntrospection ?? false;

  let confirmMutations = null;
  if (gql.confirmMutations !== undefined) {
    if (!allowOperationSet.has('mutation')) {
      throw new Error(`${label}.confirmMutations is only valid when "mutation" is in allowOperations`);
    }
    if (typeof gql.confirmMutations !== 'string' || !ALLOWED_CONFIRM_MODES.has(gql.confirmMutations)) {
      throw new Error(`${label}.confirmMutations must be "dialog" or "notify"`);
    }
    confirmMutations = gql.confirmMutations;
  }

  let confirmTtlSeconds = 0;
  if (gql.confirmTtlSeconds !== undefined) {
    if (confirmMutations !== 'dialog') {
      throw new Error(`${label}.confirmTtlSeconds is only valid when confirmMutations is "dialog"`);
    }
    if (!Number.isInteger(gql.confirmTtlSeconds) || gql.confirmTtlSeconds < 0 || gql.confirmTtlSeconds > MAX_CONFIRM_TTL_SECONDS) {
      throw new Error(`${label}.confirmTtlSeconds must be an integer between 0 and ${MAX_CONFIRM_TTL_SECONDS}`);
    }
    confirmTtlSeconds = gql.confirmTtlSeconds;
  }

  const boundedInt = (val, def, max, name) => {
    if (val === undefined) return def;
    if (!Number.isInteger(val) || val < 1 || val > max) {
      throw new Error(`${label}.${name} must be an integer between 1 and ${max}`);
    }
    return val;
  };

  const maxQueryBytes = boundedInt(gql.maxQueryBytes, DEFAULT_MAX_QUERY_BYTES, MAX_QUERY_BYTES_LIMIT, 'maxQueryBytes');
  const maxTokens = boundedInt(gql.maxTokens, DEFAULT_MAX_TOKENS, MAX_TOKENS_LIMIT, 'maxTokens');
  const maxDepth = boundedInt(gql.maxDepth, DEFAULT_MAX_DEPTH, MAX_DEPTH_LIMIT, 'maxDepth');

  let trustedDocumentSet = null;
  if (gql.trustedDocuments !== undefined) {
    assertStringArray(gql.trustedDocuments, `${label}.trustedDocuments`);
    if (gql.trustedDocuments.length === 0) throw new Error(`${label}.trustedDocuments must be a non-empty array`);
    for (const hash of gql.trustedDocuments) {
      if (!SHA256_HEX_RE.test(hash)) {
        throw new Error(`${label}.trustedDocuments contains invalid SHA-256 hex digest: ${hash}`);
      }
    }
    trustedDocumentSet = new Set(gql.trustedDocuments);
  }

  return {
    paths: gql.paths.slice(),
    lowerPathPatterns: gql.paths.map((p) => splitPattern(p).map(asciiLower)),
    allowOperations,
    allowOperationSet,
    allowMutationSet,
    denyMutationSet,
    allowIntrospection,
    confirmMutations,
    confirmTtlSeconds,
    maxQueryBytes,
    maxTokens,
    maxDepth,
    trustedDocumentSet,
  };
}

export function validateHostsConfig(rawConfig, { providers: registry = PROVIDERS } = {}) {
  if (!rawConfig || typeof rawConfig !== 'object' || Array.isArray(rawConfig)) {
    throw new Error('hosts.json must be a JSON object');
  }
  if (rawConfig.routeSources !== undefined) {
    throw new Error('hosts.json routeSources was removed in v0.1.1; remove routeSources and configure access in bindings.<id>.policy');
  }
  if (rawConfig.op !== undefined) {
    throw new Error('hosts.json top-level "op" was replaced by "providers.1password" in v0.1.2');
  }
  assertNoUnknownKeys(rawConfig, ALLOWED_TOP_LEVEL_KEYS, 'hosts.json');
  if (rawConfig.notifications !== undefined && typeof rawConfig.notifications !== 'boolean') {
    throw new Error('hosts.json notifications must be a boolean');
  }
  const notifications = rawConfig.notifications ?? true;

  if (rawConfig.providers === undefined) {
    const hasLegacyBindingSecret =
      rawConfig.bindings &&
      typeof rawConfig.bindings === 'object' &&
      !Array.isArray(rawConfig.bindings) &&
      Object.values(rawConfig.bindings).some(
        (b) => b && typeof b === 'object' && !Array.isArray(b) && (b.vault !== undefined || b.itemId !== undefined || b.account !== undefined),
      );
    if (hasLegacyBindingSecret) {
      throw new Error('hosts.json requires "providers" (e.g. providers.1password) and per-binding "secret" in v0.1.2; move vault/itemId/account under bindings.<id>.secret');
    }
    throw new Error('hosts.json requires non-empty providers object');
  }
  if (!rawConfig.providers || typeof rawConfig.providers !== 'object' || Array.isArray(rawConfig.providers)) {
    throw new Error('hosts.json providers must be a JSON object');
  }
  const rawProviderEntries = Object.entries(rawConfig.providers);
  if (rawProviderEntries.length === 0) {
    throw new Error('hosts.json providers must configure at least one provider');
  }

  const normalizedProviders = Object.create(null);
  for (const [providerId, rawProviderCfg] of rawProviderEntries) {
    const provider = getProvider(providerId, registry);
    if (!provider) {
      throw new Error(`Unknown secret provider "${providerId}" in hosts.json providers`);
    }
    normalizedProviders[providerId] = provider.validateProviderConfig(rawProviderCfg, `providers.${providerId}`);
  }
  const configuredProviderIds = Object.keys(normalizedProviders);

  if (!rawConfig.bindings || typeof rawConfig.bindings !== 'object' || Array.isArray(rawConfig.bindings)) {
    throw new Error('hosts.json requires bindings object');
  }

  const bindings = Object.create(null);
  for (const [id, b] of Object.entries(rawConfig.bindings)) {
    if (!BINDING_ID_RE.test(id)) {
      throw new Error(`Invalid binding id "${id}": must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`);
    }
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw new Error(`bindings.${id} must be an object`);
    if (b.basePath !== undefined) {
      throw new Error(`bindings.${id}.basePath was removed in v0.1.1; move the subpath prefix into bindings.${id}.policy paths`);
    }
    if (b.ceiling !== undefined) {
      throw new Error(`bindings.${id}.ceiling was renamed to bindings.${id}.policy in v0.1.1`);
    }
    if (b.default !== undefined) {
      throw new Error(`bindings.${id}.default is not supported; pass -b <bindingId> when multiple bindings share an origin`);
    }
    for (const legacyKey of ['vault', 'itemId', 'account']) {
      if (b[legacyKey] !== undefined) {
        throw new Error(`bindings.${id}.${legacyKey} moved under bindings.${id}.secret in v0.1.2`);
      }
    }
    if (b.provider !== undefined) {
      throw new Error(`bindings.${id}.provider must be configured under bindings.${id}.secret.provider`);
    }
    assertNoUnknownKeys(b, ALLOWED_BINDING_KEYS, `bindings.${id}`);

    const origin = assertCanonicalHttpsOrigin(b.origin, `bindings.${id}.origin`);

    const auth = b.auth;
    if (!auth || typeof auth !== 'object' || Array.isArray(auth)) throw new Error(`bindings.${id}.auth required`);
    let normalizedAuth;
    if (auth.type === 'bearer') {
      assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.bearer, `bindings.${id}.auth`);
      if (typeof auth.field !== 'string' || !auth.field || CONTROL_RE.test(auth.field)) {
        throw new Error(`bindings.${id}.auth.field must be a valid non-empty string`);
      }
      normalizedAuth = { type: 'bearer', field: auth.field };
    } else if (auth.type === 'basic') {
      assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.basic, `bindings.${id}.auth`);
      if (
        typeof auth.usernameField !== 'string' || !auth.usernameField || CONTROL_RE.test(auth.usernameField) ||
        typeof auth.passwordField !== 'string' || !auth.passwordField || CONTROL_RE.test(auth.passwordField)
      ) throw new Error(`bindings.${id}.auth basic fields must be valid non-empty strings`);
      normalizedAuth = { type: 'basic', usernameField: auth.usernameField, passwordField: auth.passwordField };
    } else if (auth.type === 'header') {
      assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.header, `bindings.${id}.auth`);
      const hLower = typeof auth.headerName === 'string' ? auth.headerName.toLowerCase() : '';
      const prefix = auth.prefix !== undefined ? auth.prefix : '';
      if (
        !hLower || !HEADER_NAME_RE.test(hLower) || DISALLOWED_AUTH_HEADERS.has(hLower) ||
        hLower.startsWith('proxy-') || hLower.startsWith('x-forwarded-') || hLower.startsWith('x-sap-') ||
        typeof auth.field !== 'string' || !auth.field || CONTROL_RE.test(auth.field) ||
        typeof prefix !== 'string' || CONTROL_RE.test(prefix)
      ) throw new Error(`bindings.${id}.auth header config invalid`);
      normalizedAuth = { type: 'header', headerName: hLower, field: auth.field, prefix };
    } else if (auth.type === 'oauth') {
      normalizedAuth = validateOAuthConfig(auth, `bindings.${id}.auth`);
    } else if (auth.type === 'cookie') {
      normalizedAuth = validateCookieAuthConfig(auth, origin, `bindings.${id}.auth`);
    } else {
      throw new Error(`bindings.${id}.auth.type unsupported: ${auth.type}`);
    }

    if (!b.secret || typeof b.secret !== 'object' || Array.isArray(b.secret)) {
      throw new Error(`bindings.${id}.secret must be an object`);
    }
    let providerId;
    if (b.secret.provider !== undefined) {
      if (typeof b.secret.provider !== 'string' || !b.secret.provider) {
        throw new Error(`bindings.${id}.secret.provider must be a non-empty string`);
      }
      if (!getProvider(b.secret.provider, registry)) {
        throw new Error(`Unknown secret provider "${b.secret.provider}" in bindings.${id}.secret.provider`);
      }
      if (!Object.hasOwn(normalizedProviders, b.secret.provider)) {
        throw new Error(`Secret provider "${b.secret.provider}" referenced by bindings.${id} is not configured under providers`);
      }
      providerId = b.secret.provider;
    } else if (configuredProviderIds.length === 1) {
      providerId = configuredProviderIds[0];
    } else {
      throw new Error(
        `Multiple providers configured (${configuredProviderIds.slice().sort().join(', ')}); specify bindings.${id}.secret.provider`,
      );
    }

    const provider = getProvider(providerId, registry);
    if (normalizedAuth.type === 'oauth' && typeof provider.writeItem !== 'function') {
      throw new Error(
        `Secret provider "${providerId}" is read-only and cannot be used with auth.type "oauth" in bindings.${id} (provider lacks writeItem support)`,
      );
    }
    const secret = provider.validateSecretConfig(
      b.secret,
      normalizedProviders[providerId],
      `bindings.${id}.secret`,
      { auth: Object.freeze({ ...normalizedAuth }) },
    );

    const posInt = (v, def, name) => {
      if (v === undefined) return def;
      if (!Number.isInteger(v) || v <= 0) throw new Error(`bindings.${id}.${name} must be a positive integer`);
      return v;
    };

    bindings[id] = {
      id,
      origin,
      secret,
      secretTtlSeconds: posInt(b.secretTtlSeconds, 600, 'secretTtlSeconds'),
      maxRequestBodyBytes: posInt(b.maxRequestBodyBytes, 2 * 1024 * 1024, 'maxRequestBodyBytes'),
      maxResponseBodyBytes: posInt(b.maxResponseBodyBytes, 10 * 1024 * 1024, 'maxResponseBodyBytes'),
      auth: normalizedAuth,
      policy: validatePolicy(b.policy, `bindings.${id}.policy`),
    };
  }
  return { providers: normalizedProviders, bindings, notifications };
}

export function loadRouterConfig(
  configPath,
  { verifyPermissions = true, hardened = false, expectedRootUid = 0, providers = PROVIDERS } = {},
) {
  let rawBytes;
  if (hardened) {
    if (verifyPermissions) {
      rawBytes = verifyHardenedConfigFile(configPath, { expectedRootUid }).rawBytes;
    } else {
      rawBytes = fs.readFileSync(configPath);
    }
  } else {
    if (verifyPermissions) verifyPrivateFile(configPath);
    rawBytes = fs.readFileSync(configPath);
  }
  const configHash = crypto.createHash('sha256').update(rawBytes).digest('hex');
  return { ...validateHostsConfig(JSON.parse(rawBytes.toString('utf8')), { providers }), configHash };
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

  let binding;
  const bindingHdr = getSingleHeader(headers, 'x-sap-binding');
  if (bindingHdr.present) {
    if (bindingHdr.duplicate || typeof bindingHdr.value !== 'string' || !BINDING_ID_RE.test(bindingHdr.value)) {
      return errRes(400, 'invalid_binding', 'X-SAP-Binding must be a valid non-empty binding ID', 'Pass a valid binding ID with -b <bindingId>.', { origin: targetOrigin });
    }
    const bindingId = bindingHdr.value;
    if (!Object.hasOwn(state.bindings, bindingId)) {
      return errRes(404, 'unknown_binding', `Binding "${bindingId}" not found`, 'Check configured bindings with: sap doctor', { origin: targetOrigin });
    }
    binding = state.bindings[bindingId];
    if (binding.origin !== targetOrigin) {
      return errRes(
        400,
        'origin_mismatch',
        `Binding "${bindingId}" is pinned to ${binding.origin}, not ${targetOrigin}`,
        'Use the matching origin or select the right binding with -b.',
        { origin: targetOrigin, bindingId },
      );
    }
  } else {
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
    binding = matches[0];
  }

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
  if (!policyEval.allowed) {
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
