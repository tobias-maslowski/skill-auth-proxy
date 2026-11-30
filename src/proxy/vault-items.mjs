import crypto from 'node:crypto';
import { formUrlEncodeComponent } from '../shared/runtime.mjs';
import { getRequiredOriginsForBinding } from './oauth.mjs';
import { VaultError } from './vault-error.mjs';

export const MAX_COOKIE_LOGIN_RESPONSE_BYTES = 64 * 1024;
export const NEGATIVE_CACHE_MS = 30_000;
export const EVICT_401_WINDOW_MS = 60_000;
export const MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN = 16;

export function parseCanonicalHttpsOrigin(raw, { allowPath = false } = {}) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let u;
  try { u = new URL(trimmed); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname || u.hostname.endsWith('.') || u.username || u.password) return null;
  if (!allowPath && (u.pathname !== '/' || u.search || u.hash)) return null;
  return u.origin;
}

export function verifyVaultItemOrigin(vaultItem, expectedOrigin) {
  if (
    !vaultItem ||
    typeof vaultItem !== 'object' ||
    !Array.isArray(vaultItem.explicitOriginValues) ||
    !Array.isArray(vaultItem.fallbackUrls)
  ) {
    return { ok: false, reason: 'Malformed vault item metadata' };
  }

  const { explicitOriginValues, fallbackUrls } = vaultItem;

  if (explicitOriginValues.length > 1) {
    return { ok: false, reason: 'Multiple sap_allowed_origin fields found on vault item' };
  }
  if (explicitOriginValues.length === 1) {
    if (typeof explicitOriginValues[0] !== 'string') {
      return { ok: false, reason: 'sap_allowed_origin field is invalid' };
    }
    const raw = explicitOriginValues[0].trim();
    if (!raw) return { ok: false, reason: 'sap_allowed_origin field is present but empty' };
    const tokens = raw.split(/[\s,]+/).filter(Boolean);
    const canonical = [];
    for (const tok of tokens) {
      const parsed = parseCanonicalHttpsOrigin(tok, { allowPath: false });
      if (!parsed) return { ok: false, reason: `sap_allowed_origin contains invalid or non-https origin: ${tok}` };
      canonical.push(parsed);
    }
    if (!canonical.includes(expectedOrigin)) {
      return { ok: false, reason: `sap_allowed_origin does not match binding origin ${expectedOrigin}` };
    }
    return { ok: true, source: 'sap_allowed_origin' };
  }

  if (!fallbackUrls.some((href) => typeof href === 'string' && parseCanonicalHttpsOrigin(href, { allowPath: true }) === expectedOrigin)) {
    return { ok: false, reason: `Vault item URLs do not match binding origin ${expectedOrigin}` };
  }
  return { ok: true, source: 'urls' };
}

export function verifyBindingOrigins(vaultItem, binding, provider) {
  const requiredOrigins = getRequiredOriginsForBinding(binding);
  let source = null;
  for (const reqOrigin of requiredOrigins) {
    const check = verifyVaultItemOrigin(vaultItem, reqOrigin);
    if (!check.ok) {
      const remediation =
        provider?.originRemediation?.(binding, requiredOrigins) ||
        `Configure allowed origin "${requiredOrigins.join(', ')}" on the ${binding.secret.provider} vault item.`;
      throw new VaultError('origin_mismatch', check.reason, 403, remediation);
    }
    if (!source) source = check.source;
  }
  return source;
}

function findMatchingFields(vaultItem, fieldName) {
  const fields = Array.isArray(vaultItem?.fields) ? vaultItem.fields : [];
  const matches = fields.filter((f) => f && (f.label === fieldName || f.id === fieldName));
  if (matches.length > 1) {
    throw new VaultError('ambiguous_field', `Multiple fields match "${fieldName}" in vault item`, 502);
  }
  return matches[0] ?? null;
}

export function extractFieldValue(vaultItem, fieldName) {
  const match = findMatchingFields(vaultItem, fieldName);
  const value = typeof match?.value === 'string' ? match.value : '';
  if (!value || value === '[concealed]') {
    throw new VaultError('secret_missing', `Field "${fieldName}" is missing or concealed in vault item`, 502);
  }
  return value;
}

export function extractOptionalOAuthTokenField(vaultItem, fieldName, bindingId, originSource) {
  const match = findMatchingFields(vaultItem, fieldName);
  if (!match) return null;
  const value = typeof match.value === 'string' ? match.value : '';
  if (value === '[concealed]') {
    const err = new VaultError('secret_missing', `Field "${fieldName}" is concealed in vault item`, 502);
    err.originSource = originSource;
    throw err;
  }
  if (!value.trim()) return null;
  return value;
}

export function assertSecretLength(secret, label) {
  if (Buffer.byteLength(secret, 'utf8') < 8) {
    throw new VaultError('secret_too_short', `Secret "${label}" must be >= 8 bytes`, 502);
  }
}

export function parseStoredOAuthBundle(rawJsonStr, bindingId, originSource = null) {
  let parsed;
  try {
    parsed = JSON.parse(rawJsonStr);
  } catch {
    const err = new VaultError(
      'oauth_corrupt_token_state',
      `Stored OAuth token state for binding "${bindingId}" is malformed JSON`,
      502,
      `Run: sap login ${bindingId}`,
    );
    if (originSource) err.originSource = originSource;
    throw err;
  }
  const validTokenType = typeof parsed?.token_type === 'string' && parsed.token_type.trim().toLowerCase() === 'bearer';
  const validAccess = typeof parsed?.access_token === 'string' && Buffer.byteLength(parsed.access_token, 'utf8') >= 8;
  const validExpires =
    parsed?.expires_at === null || (typeof parsed?.expires_at === 'number' && Number.isFinite(parsed.expires_at));
  const validIssued =
    parsed?.issued_at === undefined ||
    parsed?.issued_at === null ||
    (typeof parsed?.issued_at === 'number' && Number.isFinite(parsed.issued_at));
  const validRefresh =
    parsed?.refresh_token === undefined ||
    parsed?.refresh_token === null ||
    (typeof parsed?.refresh_token === 'string' && Buffer.byteLength(parsed.refresh_token, 'utf8') >= 8);

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.v !== 1 || !validTokenType || !validAccess || !validExpires || !validIssued || !validRefresh) {
    const err = new VaultError(
      'oauth_corrupt_token_state',
      `Stored OAuth token state for binding "${bindingId}" is invalid`,
      502,
      `Run: sap login ${bindingId}`,
    );
    if (originSource) err.originSource = originSource;
    throw err;
  }

  return {
    v: 1,
    access_token: parsed.access_token,
    refresh_token: parsed.refresh_token ?? null,
    token_type: 'Bearer',
    expires_at: parsed.expires_at,
    issued_at: parsed.issued_at ?? 0,
    scope: typeof parsed.scope === 'string' ? parsed.scope : null,
    cfg: typeof parsed.cfg === 'string' ? parsed.cfg : null,
  };
}

function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

/**
 * Fingerprint of the issuing OAuth parameters a stored token bundle was obtained under (ADR-0009 §4).
 * Binding origin and tokenField are excluded so bindings sharing one token slot stay compatible;
 * origin use is already pinned by the item's sap_allowed_origin.
 */
export function oauthConfigFingerprint(binding) {
  const a = binding.auth;
  const issuing = {
    clientId: a.clientId,
    authorizationUrl: a.authorizationUrl,
    tokenUrl: a.tokenUrl,
    deviceAuthorizationUrl: a.deviceAuthorizationUrl,
    issuer: a.issuer,
    scopes: a.scopes,
    clientSecretField: a.clientSecretField,
    tokenEndpointAuthMethod: a.tokenEndpointAuthMethod,
  };
  return crypto.createHash('sha256').update(canonicalJson(issuing)).digest('hex');
}

/** Stamps the issuing-config fingerprint of the binding that obtained (logged in / refreshed) the tokens. */
export function stampOAuthBundle(bundle, binding) {
  return { ...bundle, cfg: oauthConfigFingerprint(binding) };
}

/** Persists an already-stamped bundle; the stamp travels with the bundle so a flush via another binding cannot relabel it. */
export function serializeOAuthBundle(bundle) {
  if (typeof bundle?.cfg !== 'string') throw new Error('OAuth bundle must be stamped with its issuing config before persisting');
  return JSON.stringify(bundle);
}

/** Tokens obtained under a different origin/auth config must not be used or refreshed; a fresh `sap login` is required. */
export function assertOAuthBundleMatchesConfig(bundle, binding, originSource = null) {
  if (bundle.cfg === oauthConfigFingerprint(binding)) return;
  const err = new VaultError(
    'auth_required',
    `OAuth configuration for binding "${binding.id}" changed since the last sap login`,
    401,
    `Run: sap login ${binding.id}`,
  );
  if (originSource) err.originSource = originSource;
  throw err;
}

function computeLeewayMs(bundle) {
  if (bundle.expires_at === null) return 0;
  return Math.min(60_000, Math.max(0, Math.floor((bundle.expires_at - (bundle.issued_at || 0)) / 2)));
}

export function isTokenDueForRefresh(bundle, nowMs) {
  if (bundle.expires_at === null) return false;
  return nowMs >= bundle.expires_at - computeLeewayMs(bundle);
}

export function computePositiveCacheExpiry(bundle, secretTtlSeconds, nowMs) {
  const ttlExpiry = nowMs + secretTtlSeconds * 1000;
  if (bundle.expires_at === null) return ttlExpiry;
  return Math.min(ttlExpiry, bundle.expires_at - computeLeewayMs(bundle));
}

export function buildOAuthSecretsList(binding, bundle, clientSecret) {
  const secrets = [];
  if (bundle?.access_token) secrets.push(bundle.access_token);
  if (bundle?.refresh_token) secrets.push(bundle.refresh_token);
  if (clientSecret) {
    secrets.push(clientSecret);
    secrets.push(
      Buffer.from(`${formUrlEncodeComponent(binding.auth.clientId)}:${formUrlEncodeComponent(clientSecret)}`, 'utf8').toString('base64'),
    );
    secrets.push(Buffer.from(`${binding.auth.clientId}:${clientSecret}`, 'utf8').toString('base64'));
  }
  return secrets;
}

export function buildOAuthCred(binding, bundle, clientSecret, originSource) {
  return {
    headerName: 'authorization',
    headerValue: `Bearer ${bundle.access_token}`,
    accessToken: bundle.access_token,
    canRefresh: Boolean(bundle.refresh_token),
    secrets: buildOAuthSecretsList(binding, bundle, clientSecret),
    originSource,
  };
}

export function extractBindingCredentials(vaultItem, binding, provider) {
  const originSource = verifyBindingOrigins(vaultItem, binding, provider);
  if (binding.auth.type === 'bearer') {
    const token = extractFieldValue(vaultItem, binding.auth.field);
    assertSecretLength(token, binding.auth.field);
    return { headerName: 'authorization', headerValue: `Bearer ${token}`, secrets: [token], originSource };
  }
  if (binding.auth.type === 'basic') {
    const user = extractFieldValue(vaultItem, binding.auth.usernameField);
    const pass = extractFieldValue(vaultItem, binding.auth.passwordField);
    assertSecretLength(pass, binding.auth.passwordField);
    const composite = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
    return { headerName: 'authorization', headerValue: `Basic ${composite}`, secrets: [pass, composite], originSource };
  }
  const val = extractFieldValue(vaultItem, binding.auth.field);
  assertSecretLength(val, binding.auth.field);
  return {
    headerName: binding.auth.headerName.toLowerCase(),
    headerValue: `${binding.auth.prefix ?? ''}${val}`,
    secrets: [val],
    originSource,
  };
}

export async function readCappedBody(res, maxBytes, controller) {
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
        throw new VaultError(
          'cookie_login_response_too_large',
          `Declarative cookie login response exceeds ${maxBytes} bytes`,
          502,
          'Verify login.url points to the session endpoint.',
        );
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    reader.releaseLock();
  }
  return total === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, total);
}
