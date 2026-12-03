import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { CONTROL_RE, verifyHardenedConfigFile, verifyPrivateFile } from '../shared/runtime.mjs';
import { MAX_CONFIRM_TTL_SECONDS } from './confirm.mjs';
import {
  ALLOWED_GRAPHQL_OPERATIONS,
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_QUERY_BYTES,
  DEFAULT_MAX_TOKENS,
  GRAPHQL_NAME_RE,
  MAX_DEPTH_LIMIT,
  MAX_QUERY_BYTES_LIMIT,
  MAX_TOKENS_LIMIT,
  SHA256_HEX_RE,
} from './graphql.mjs';
import { PROVIDERS, getProvider } from './providers/index.mjs';
import { COOKIE_NAME_RE } from './cookies.mjs';
import { attachCsrfOriginGuards, validateCsrfConfig } from './csrf.mjs';
import {
  ALLOWED_METHODS,
  BINDING_ID_RE,
  assertCanonicalHttpsEndpointUrl,
  assertCanonicalHttpsOrigin,
  assertCanonicalIssuerUrl,
  asciiLower,
  isForbiddenHeader,
  splitPattern,
} from './url-guards.mjs';

const DISALLOWED_AUTH_HEADERS = new Set([
  'host', 'cookie', 'transfer-encoding', 'content-length', 'content-encoding',
  'connection', 'upgrade', 'expect', 'x-http-method-override', 'x-http-method',
  'x-method-override', 'x-original-url', 'x-rewrite-url', 'forwarded',
]);

const BAD_POLICY_PATH_RE = /[?#\\;%\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
const SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const RESERVED_AUTHZ_QUERY_PARAMS = new Set([
  'response_type', 'client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'scope',
]);
const RESERVED_TOKEN_QUERY_PARAMS = new Set([
  'grant_type', 'code', 'redirect_uri', 'client_id', 'client_secret', 'code_verifier', 'refresh_token', 'device_code', 'scope',
]);
const ALLOWED_TOKEN_AUTH_METHODS = new Set(['none', 'client_secret_basic', 'client_secret_post']);
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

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

const ALLOWED_TOP_LEVEL_KEYS = new Set(['providers', 'bindings', 'secrets', 'plugins', 'notifications', 'tls']);
const ALLOWED_BINDING_KEYS = new Set(['origin', 'maxRequestBodyBytes', 'maxResponseBodyBytes', 'auth', 'policy', 'csrf']);
const ALLOWED_SECRET_MAPPING_KEYS = new Set(['provider', 'ttlSeconds', 'ref']);
const ALLOWED_PLUGIN_KEYS = new Set(['bindings', 'overlays']);
const ALLOWED_OVERLAY_KEYS = new Set(['allow', 'deny', 'basis']);
const ALLOWED_OVERLAY_BASIS_KEYS = new Set(['origin', 'credentialUse']);
const ALLOWED_POLICY_KEYS = new Set(['allow', 'deny', 'allowHeaders', 'allowQueryParams', 'graphql', 'redirects']);
const ALLOWED_REDIRECTS_KEYS = new Set(['mode', 'maxHops']);
const ALLOWED_COOKIE_LOGIN_KEYS = new Set([
  'url', 'method', 'format', 'fields', 'totp', 'extraParams', 'headers', 'successStatuses', 'requiredCookies', 'then',
]);
const ALLOWED_LOGIN_STEP_KEYS = new Set([
  'url', 'method', 'format', 'fields', 'totp', 'extraParams', 'headers', 'successStatuses', 'successLocation',
]);
const MAX_LOGIN_STEPS = 2;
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

  const request = validateLoginRequest(login, origin, label, { step: false });

  let then = [];
  if (login.then !== undefined) {
    if (!Array.isArray(login.then) || login.then.length < 1 || login.then.length > MAX_LOGIN_STEPS) {
      throw new Error(`${label}.login.then must be an array of 1..${MAX_LOGIN_STEPS} login steps`);
    }
    then = login.then.map((step, i) => {
      const stepLabel = `${label}.login.then[${i}]`;
      if (!step || typeof step !== 'object' || Array.isArray(step)) {
        throw new Error(`${stepLabel} must be a JSON object`);
      }
      assertNoUnknownKeys(step, ALLOWED_LOGIN_STEP_KEYS, `${stepLabel}.login`);
      return validateLoginRequest(step, origin, stepLabel, { step: true });
    });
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

  return { type: 'cookie', login: { ...request, ...(then.length > 0 ? { then } : {}), requiredCookies } };
}

// One login request (the initial POST, or a `then` step). Only steps may GET; any request may carry TOTP fields.
function validateLoginRequest(login, origin, label, { step }) {
  const url = assertCanonicalHttpsEndpointUrl(login.url, `${label}.login.url`);
  if (new URL(url).origin !== origin) {
    throw new Error(`${label}.login.url origin must match binding origin ${origin}`);
  }

  const method = login.method !== undefined ? login.method : 'POST';
  if (method !== 'POST' && !(step && method === 'GET')) {
    throw new Error(`${label}.login.method must be ${step ? '"GET" or "POST"' : '"POST"'}`);
  }

  const format = login.format !== undefined ? login.format : 'json';
  if (format !== 'json' && format !== 'form') {
    throw new Error(`${label}.login.format must be "json" or "form"`);
  }

  const rawFields = step && login.fields === undefined ? {} : login.fields;
  if (!rawFields || typeof rawFields !== 'object' || Array.isArray(rawFields)) {
    throw new Error(`${label}.login.fields must be a non-empty JSON object`);
  }
  const fieldEntries = Object.entries(rawFields);
  if (fieldEntries.length > 8 || (fieldEntries.length < 1 && !step)) {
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

  const totp = {};
  if (login.totp !== undefined) {
    if (!login.totp || typeof login.totp !== 'object' || Array.isArray(login.totp)) {
      throw new Error(`${label}.login.totp must be a JSON object`);
    }
    const totpEntries = Object.entries(login.totp);
    if (totpEntries.length < 1 || totpEntries.length > 2) {
      throw new Error(`${label}.login.totp must contain 1 or 2 entries`);
    }
    for (const [k, v] of totpEntries) {
      if (!k || k.length > 128 || CONTROL_RE.test(k) || FORBIDDEN_OBJECT_KEYS.has(k)) {
        throw new Error(`${label}.login.totp contains invalid payload key "${k}"`);
      }
      if (Object.hasOwn(fields, k) || Object.hasOwn(extraParams, k)) {
        throw new Error(`${label}.login.totp key "${k}" collides with login.fields or login.extraParams`);
      }
      if (typeof v !== 'string' || !v || v.length > 128 || CONTROL_RE.test(v) || v === 'sap_allowed_origin') {
        throw new Error(`${label}.login.totp.${k} must be a valid vault field name (not "sap_allowed_origin")`);
      }
      totp[k] = v;
    }
  }

  if (step && method === 'GET' && (fieldEntries.length > 0 || Object.keys(totp).length > 0 || Object.keys(extraParams).length > 0)) {
    throw new Error(`${label}.login must not carry fields, totp, or extraParams when method is "GET"`);
  }

  // Optional same-origin path the step's redirect must target (proves e.g. a PIN was accepted, not bounced back to the challenge).
  let successLocation;
  if (login.successLocation !== undefined) {
    const loc = login.successLocation;
    if (
      typeof loc !== 'string' || loc.length > 1024 || !loc.startsWith('/') || loc.startsWith('//') ||
      CONTROL_RE.test(loc) || /[?#\\]/.test(loc)
    ) {
      throw new Error(`${label}.login.successLocation must be an absolute path (no query, fragment, or backslash)`);
    }
    successLocation = loc;
  }

  return {
    url, method, format, fields, ...(Object.keys(totp).length > 0 ? { totp } : {}), extraParams, headers, successStatuses,
    ...(successLocation !== undefined ? { successLocation } : {}),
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

/** Shape checks for `allow` and `deny` rule lists (shared with ADR-0015 overlays). */
export function validatePolicyRules(policy, label) {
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
}

function validatePolicy(policy, label) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new Error(`${label} must be an object`);
  assertNoUnknownKeys(policy, ALLOWED_POLICY_KEYS, label);
  validatePolicyRules(policy, label);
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

function assertPlainObjectValue(val, label) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) throw new Error(`${label} must be an object`);
}

function positiveIntOr(v, def, label) {
  if (v === undefined) return def;
  if (!Number.isInteger(v) || v <= 0) throw new Error(`${label} must be a positive integer`);
  return v;
}

function assertBindingId(id, label = 'binding id') {
  if (typeof id !== 'string' || !BINDING_ID_RE.test(id)) {
    throw new Error(`Invalid ${label} "${id}": must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`);
  }
}

const SECRET_MAPPING_SHAPE = 'secrets.<id> = { provider?, ttlSeconds?, ref: { ...provider-specific... } }';

/**
 * Validates the plugin-authored part of a binding (everything except the user's secret mapping).
 * Shared by hosts.json loading and `sap setup` fragment validation.
 */
export function validateBindingDefinition(id, b, label = `bindings.${id}`) {
  assertBindingId(id);
  assertPlainObjectValue(b, label);
  if (b.basePath !== undefined) {
    throw new Error(`${label}.basePath was removed in v0.1.1; move the subpath prefix into ${label}.policy paths`);
  }
  if (b.ceiling !== undefined) {
    throw new Error(`${label}.ceiling was renamed to ${label}.policy in v0.1.1`);
  }
  if (b.default !== undefined) {
    throw new Error(`${label}.default is not supported; pass -b <bindingId> when multiple bindings share an origin`);
  }
  for (const legacyKey of ['vault', 'itemId', 'account']) {
    if (b[legacyKey] !== undefined) {
      throw new Error(`${label}.${legacyKey} moved to secrets.${id}.ref.${legacyKey} in v0.6 (ADR-0009)`);
    }
  }
  if (b.provider !== undefined) {
    throw new Error(`${label}.provider moved to secrets.${id}.provider in v0.6 (ADR-0009)`);
  }
  if (b.secret !== undefined) {
    throw new Error(`${label}.secret moved to top-level secrets.${id} in v0.6 (ADR-0009): ${SECRET_MAPPING_SHAPE}`);
  }
  if (b.secretTtlSeconds !== undefined) {
    throw new Error(`${label}.secretTtlSeconds moved to secrets.${id}.ttlSeconds in v0.6 (ADR-0009)`);
  }
  assertNoUnknownKeys(b, ALLOWED_BINDING_KEYS, label);

  const origin = assertCanonicalHttpsOrigin(b.origin, `${label}.origin`);

  const auth = b.auth;
  if (!auth || typeof auth !== 'object' || Array.isArray(auth)) throw new Error(`${label}.auth required`);
  let normalizedAuth;
  if (auth.type === 'bearer') {
    assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.bearer, `${label}.auth`);
    if (typeof auth.field !== 'string' || !auth.field || CONTROL_RE.test(auth.field)) {
      throw new Error(`${label}.auth.field must be a valid non-empty string`);
    }
    normalizedAuth = { type: 'bearer', field: auth.field };
  } else if (auth.type === 'basic') {
    assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.basic, `${label}.auth`);
    if (
      typeof auth.usernameField !== 'string' || !auth.usernameField || CONTROL_RE.test(auth.usernameField) ||
      typeof auth.passwordField !== 'string' || !auth.passwordField || CONTROL_RE.test(auth.passwordField)
    ) throw new Error(`${label}.auth basic fields must be valid non-empty strings`);
    normalizedAuth = { type: 'basic', usernameField: auth.usernameField, passwordField: auth.passwordField };
  } else if (auth.type === 'header') {
    assertNoUnknownKeys(auth, ALLOWED_AUTH_KEYS.header, `${label}.auth`);
    const hLower = typeof auth.headerName === 'string' ? auth.headerName.toLowerCase() : '';
    const prefix = auth.prefix !== undefined ? auth.prefix : '';
    if (
      !hLower || !HEADER_NAME_RE.test(hLower) || DISALLOWED_AUTH_HEADERS.has(hLower) ||
      hLower.startsWith('proxy-') || hLower.startsWith('x-forwarded-') || hLower.startsWith('x-sap-') ||
      typeof auth.field !== 'string' || !auth.field || CONTROL_RE.test(auth.field) ||
      typeof prefix !== 'string' || CONTROL_RE.test(prefix)
    ) throw new Error(`${label}.auth header config invalid`);
    normalizedAuth = { type: 'header', headerName: hLower, field: auth.field, prefix };
  } else if (auth.type === 'oauth') {
    normalizedAuth = validateOAuthConfig(auth, `${label}.auth`);
  } else if (auth.type === 'cookie') {
    normalizedAuth = validateCookieAuthConfig(auth, origin, `${label}.auth`);
  } else {
    throw new Error(`${label}.auth.type unsupported: ${auth.type}`);
  }

  const policy = validatePolicy(b.policy, `${label}.policy`);
  const csrf = b.csrf === undefined
    ? null
    : validateCsrfConfig(b.csrf, { origin, auth: normalizedAuth, policy, label: `${label}.csrf` });
  return {
    id,
    origin,
    maxRequestBodyBytes: positiveIntOr(b.maxRequestBodyBytes, 2 * 1024 * 1024, `${label}.maxRequestBodyBytes`),
    maxResponseBodyBytes: positiveIntOr(b.maxResponseBodyBytes, 10 * 1024 * 1024, `${label}.maxResponseBodyBytes`),
    auth: normalizedAuth,
    policy,
    ...(csrf ? { csrf } : {}),
  };
}

/**
 * Validates the provider-neutral secret envelope. `ref` is passed verbatim to the provider; this
 * function never inspects provider-specific keys.
 */
export function validateSecretMapping(
  id,
  raw,
  normalizedProviders,
  { providers: registry = PROVIDERS, auth = null, label = `secrets.${id}` } = {},
) {
  assertBindingId(id, 'secrets id');
  assertPlainObjectValue(raw, label);
  assertNoUnknownKeys(raw, ALLOWED_SECRET_MAPPING_KEYS, label);
  const configuredProviderIds = Object.keys(normalizedProviders);
  let providerId;
  if (raw.provider !== undefined) {
    if (typeof raw.provider !== 'string' || !raw.provider) {
      throw new Error(`${label}.provider must be a non-empty string`);
    }
    if (!getProvider(raw.provider, registry)) {
      throw new Error(`Unknown secret provider "${raw.provider}" in ${label}.provider`);
    }
    if (!Object.hasOwn(normalizedProviders, raw.provider)) {
      throw new Error(`Secret provider "${raw.provider}" referenced by ${label} is not configured under providers`);
    }
    providerId = raw.provider;
  } else if (configuredProviderIds.length === 1) {
    providerId = configuredProviderIds[0];
  } else {
    throw new Error(
      `Multiple providers configured (${configuredProviderIds.slice().sort().join(', ')}); specify ${label}.provider`,
    );
  }
  const provider = getProvider(providerId, registry);
  if (auth?.type === 'oauth' && typeof provider.writeItem !== 'function') {
    throw new Error(
      `Secret provider "${providerId}" is read-only and cannot be used with auth.type "oauth" in bindings.${id} (provider lacks writeItem support)`,
    );
  }
  const ttlSeconds = positiveIntOr(raw.ttlSeconds, 600, `${label}.ttlSeconds`);
  assertPlainObjectValue(raw.ref, `${label}.ref`);
  const secret = provider.validateSecretConfig(
    raw.ref,
    normalizedProviders[providerId],
    `${label}.ref`,
    auth ? { auth: Object.freeze({ ...auth }) } : {},
  );
  return { providerId, ttlSeconds, secret };
}

// ADR-0015 §3: shape only. The daemon never applies overlays; `sap setup` materialises them into bindings.<id>.policy.
function validatePluginOverlays(rawOverlays, bindingMap, label) {
  if (rawOverlays === undefined) return null;
  assertPlainObjectValue(rawOverlays, `${label}.overlays`);
  const out = Object.create(null);
  for (const [installedId, ov] of Object.entries(rawOverlays)) {
    const ovLabel = `${label}.overlays.${installedId}`;
    if (!Object.hasOwn(bindingMap, installedId)) throw new Error(`${ovLabel} is not a binding of ${label}.bindings`);
    assertPlainObjectValue(ov, ovLabel);
    assertNoUnknownKeys(ov, ALLOWED_OVERLAY_KEYS, ovLabel);
    validatePolicyRules({ allow: ov.allow ?? [], deny: ov.deny }, ovLabel);
    if (!(ov.allow?.length > 0) && !(ov.deny?.length > 0)) throw new Error(`${ovLabel} must contain at least one allow or deny rule`);
    assertPlainObjectValue(ov.basis, `${ovLabel}.basis`);
    assertNoUnknownKeys(ov.basis, ALLOWED_OVERLAY_BASIS_KEYS, `${ovLabel}.basis`);
    for (const k of ALLOWED_OVERLAY_BASIS_KEYS) {
      if (typeof ov.basis[k] !== 'string' || !ov.basis[k]) throw new Error(`${ovLabel}.basis.${k} must be a non-empty string`);
    }
    out[installedId] = Object.freeze(JSON.parse(JSON.stringify(ov)));
  }
  return Object.freeze(out);
}

function validatePluginsRecord(rawPlugins, bindingIds) {
  if (rawPlugins === undefined) return Object.freeze(Object.create(null));
  assertPlainObjectValue(rawPlugins, 'hosts.json plugins');
  const owner = new Map();
  const plugins = Object.create(null);
  for (const [pluginId, entry] of Object.entries(rawPlugins)) {
    assertBindingId(pluginId, 'plugin id');
    const label = `plugins.${pluginId}`;
    assertPlainObjectValue(entry, label);
    assertNoUnknownKeys(entry, ALLOWED_PLUGIN_KEYS, label);
    assertPlainObjectValue(entry.bindings, `${label}.bindings`);
    const map = Object.create(null);
    for (const [installedId, sourceId] of Object.entries(entry.bindings)) {
      assertBindingId(installedId, `${label}.bindings key`);
      assertBindingId(sourceId, `${label}.bindings.${installedId}`);
      if (!bindingIds.has(installedId)) {
        throw new Error(`${label}.bindings.${installedId} references a binding that does not exist`);
      }
      if (owner.has(installedId)) {
        throw new Error(`bindings.${installedId} is claimed by both plugins.${owner.get(installedId)} and ${label}`);
      }
      owner.set(installedId, pluginId);
      map[installedId] = sourceId;
    }
    const overlays = validatePluginOverlays(entry.overlays, map, label);
    plugins[pluginId] = Object.freeze({ bindings: Object.freeze(map), ...(overlays ? { overlays } : {}) });
  }
  return Object.freeze(plugins);
}

function validateTlsConfig(rawTls) {
  if (rawTls === undefined) return { extraCaFiles: [] };
  if (!rawTls || typeof rawTls !== 'object' || Array.isArray(rawTls)) {
    throw new Error('hosts.json tls must be a JSON object');
  }
  assertNoUnknownKeys(rawTls, new Set(['extraCaFiles']), 'hosts.json tls');
  const files = rawTls.extraCaFiles ?? [];
  if (!Array.isArray(files)) throw new Error('hosts.json tls.extraCaFiles must be an array of absolute file paths');
  const seen = new Set();
  for (const f of files) {
    if (typeof f !== 'string' || !path.isAbsolute(f) || CONTROL_RE.test(f)) {
      throw new Error('hosts.json tls.extraCaFiles entries must be absolute file paths');
    }
    if (seen.has(f)) throw new Error(`hosts.json tls.extraCaFiles lists ${f} twice`);
    seen.add(f);
  }
  return { extraCaFiles: [...files] };
}

/**
 * Reads PEM files that supply missing intermediate CAs (servers that send only their leaf certificate).
 * Files get the same ownership/mode checks as hosts.json; every certificate must be a CA certificate.
 */
export function loadExtraCaCertificates(files, { hardened = false, verifyPermissions = true, expectedRootUid = 0 } = {}) {
  const pems = [];
  for (const file of files) {
    let raw;
    if (hardened && verifyPermissions) raw = verifyHardenedConfigFile(file, { expectedRootUid }).rawBytes;
    else {
      if (verifyPermissions) verifyPrivateFile(file);
      raw = fs.readFileSync(file);
    }
    const blocks = raw.toString('utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
    if (!blocks) throw new Error(`tls.extraCaFiles: no PEM certificate found in ${file}`);
    for (const pem of blocks) {
      let cert;
      try {
        cert = new crypto.X509Certificate(pem);
      } catch {
        throw new Error(`tls.extraCaFiles: invalid certificate in ${file}`);
      }
      if (!cert.ca) throw new Error(`tls.extraCaFiles: ${file} contains a non-CA certificate (${cert.subject.replace(/\n/g, ', ')})`);
      pems.push(pem);
    }
  }
  return pems;
}

/** Adds the PEMs to this process's default TLS trust store (global fetch included). */
export function applyExtraCaCertificates(pems) {
  if (pems.length === 0) return;
  if (typeof tls.setDefaultCACertificates !== 'function') {
    throw new Error('tls.extraCaFiles requires a Node.js version with tls.setDefaultCACertificates (>= 22.19 or >= 24.5)');
  }
  tls.setDefaultCACertificates([...tls.getCACertificates('default'), ...pems]);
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

  if (!rawConfig.bindings || typeof rawConfig.bindings !== 'object' || Array.isArray(rawConfig.bindings)) {
    throw new Error('hosts.json requires bindings object');
  }
  if (rawConfig.secrets !== undefined) assertPlainObjectValue(rawConfig.secrets, 'hosts.json secrets');
  const rawSecrets = rawConfig.secrets ?? {};

  const bindings = Object.create(null);
  for (const [id, b] of Object.entries(rawConfig.bindings)) {
    const def = validateBindingDefinition(id, b);
    if (!Object.hasOwn(rawSecrets, id)) {
      const err = new Error(
        `bindings.${id} has no secret mapping; add ${SECRET_MAPPING_SHAPE} (or run: sap setup <fragment>)`,
      );
      err.code = 'secret_mapping_missing';
      throw err;
    }
    const { ttlSeconds, secret } = validateSecretMapping(id, rawSecrets[id], normalizedProviders, {
      providers: registry,
      auth: def.auth,
    });
    bindings[id] = {
      id,
      origin: def.origin,
      secret,
      secretTtlSeconds: ttlSeconds,
      maxRequestBodyBytes: def.maxRequestBodyBytes,
      maxResponseBodyBytes: def.maxResponseBodyBytes,
      auth: def.auth,
      policy: def.policy,
      ...(def.csrf ? { csrf: def.csrf } : {}),
    };
  }

  attachCsrfOriginGuards(bindings);

  const warnings = [];
  for (const [id, rawMapping] of Object.entries(rawSecrets)) {
    if (Object.hasOwn(bindings, id)) continue;
    validateSecretMapping(id, rawMapping, normalizedProviders, { providers: registry });
    warnings.push({
      code: 'secret_mapping_orphaned',
      bindingId: id,
      message: `secrets.${id} has no matching binding and is ignored`,
    });
  }

  const plugins = validatePluginsRecord(rawConfig.plugins, new Set(Object.keys(bindings)));
  const tlsConfig = validateTlsConfig(rawConfig.tls);
  return { providers: normalizedProviders, bindings, notifications, plugins, tls: tlsConfig, warnings };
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
  const state = validateHostsConfig(JSON.parse(rawBytes.toString('utf8')), { providers });
  state.tls.extraCaPems = loadExtraCaCertificates(state.tls.extraCaFiles, { hardened, verifyPermissions, expectedRootUid });
  return { ...state, configHash };
}