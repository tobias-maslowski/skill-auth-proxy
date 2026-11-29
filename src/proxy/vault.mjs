import { formUrlEncodeComponent } from '../shared/runtime.mjs';
import {
  createCookieJar,
  extractLoginResponseTokens,
  extractRawSetCookieSecrets,
} from './cookies.mjs';
import { buildRedactionPatterns, scrubString } from './forward.mjs';
import {
  buildClientAuthHeadersAndParams,
  fetchOAuthJsonEndpoint,
  getRequiredOriginsForBinding,
  parseAndValidateTokenResponse,
  sanitizeOAuthDisplayText,
} from './oauth.mjs';
import { PROVIDERS, getProvider } from './providers/index.mjs';
import { VaultError } from './vault-error.mjs';

export { VaultError };

const FETCH_TIMEOUT_MS = 45_000;
const COOKIE_LOGIN_TIMEOUT_MS = 15_000;
const MAX_COOKIE_LOGIN_RESPONSE_BYTES = 64 * 1024;
const NEGATIVE_CACHE_MS = 30_000;
const EVICT_401_WINDOW_MS = 60_000;
const MAX_RETIRED_SECRETS = 128;
const MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN = 16;
const DEFAULT_RETIRED_TTL_SECONDS = 600;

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

function verifyBindingOrigins(vaultItem, binding, provider) {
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

function extractFieldValue(vaultItem, fieldName) {
  const match = findMatchingFields(vaultItem, fieldName);
  const value = typeof match?.value === 'string' ? match.value : '';
  if (!value || value === '[concealed]') {
    throw new VaultError('secret_missing', `Field "${fieldName}" is missing or concealed in vault item`, 502);
  }
  return value;
}

function extractOptionalOAuthTokenField(vaultItem, fieldName, bindingId, originSource) {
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

function assertSecretLength(secret, label) {
  if (Buffer.byteLength(secret, 'utf8') < 8) {
    throw new VaultError('secret_too_short', `Secret "${label}" must be >= 8 bytes`, 502);
  }
}

function parseStoredOAuthBundle(rawJsonStr, bindingId, originSource = null) {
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
  };
}

function computeLeewayMs(bundle) {
  if (bundle.expires_at === null) return 0;
  return Math.min(60_000, Math.max(0, Math.floor((bundle.expires_at - (bundle.issued_at || 0)) / 2)));
}

function isTokenDueForRefresh(bundle, nowMs) {
  if (bundle.expires_at === null) return false;
  return nowMs >= bundle.expires_at - computeLeewayMs(bundle);
}

function computePositiveCacheExpiry(bundle, secretTtlSeconds, nowMs) {
  const ttlExpiry = nowMs + secretTtlSeconds * 1000;
  if (bundle.expires_at === null) return ttlExpiry;
  return Math.min(ttlExpiry, bundle.expires_at - computeLeewayMs(bundle));
}

function buildOAuthSecretsList(binding, bundle, clientSecret) {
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

function buildOAuthCred(binding, bundle, clientSecret, originSource) {
  return {
    headerName: 'authorization',
    headerValue: `Bearer ${bundle.access_token}`,
    accessToken: bundle.access_token,
    canRefresh: Boolean(bundle.refresh_token),
    secrets: buildOAuthSecretsList(binding, bundle, clientSecret),
    originSource,
  };
}

function extractBindingCredentials(vaultItem, binding, provider) {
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

async function readCappedBody(res, maxBytes, controller) {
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

export function createVaultResolver({
  providers = PROVIDERS,
  executors = {},
  strictRoot = false,
  timeoutMs = FETCH_TIMEOUT_MS,
  cookieLoginTimeoutMs = COOKIE_LOGIN_TIMEOUT_MS,
  now = () => Date.now(),
  onBeforeInteractiveFetch = null,
  fetchImpl = fetch,
  state = null,
  audit = null,
} = {}) {
  let auditFn = audit;
  const emitAudit = (entry) => {
    if (typeof auditFn === 'function') auditFn(entry);
  };
  const positiveCache = new Map();
  const negativeCache = new Map();
  const authLocks = new Map();
  const rawItemLocks = new Map();
  const oauthRefreshLocks = new Map();
  const cookieSessionLocks = new Map();
  const unpersistedRotatedTokens = new Map();
  const retiredSecrets = new Map();
  const knownBindingsBySlot = new Map();
  const last401Evict = new Map();
  const lastOAuth401Retry = new Map();
  const lastCookie401Retry = new Map();
  let pendingLocks = 0;

  function retireSecrets(secrets, ttlSeconds = DEFAULT_RETIRED_TTL_SECONDS) {
    if (!Array.isArray(secrets)) return;
    const expiresAt = now() + Math.max(60, ttlSeconds) * 1000;
    for (const s of secrets) {
      if (typeof s !== 'string' || Buffer.byteLength(s, 'utf8') < 8) continue;
      retiredSecrets.delete(s);
      retiredSecrets.set(s, expiresAt);
      while (retiredSecrets.size > MAX_RETIRED_SECRETS) {
        const oldest = retiredSecrets.keys().next().value;
        retiredSecrets.delete(oldest);
      }
    }
  }

  const cookieJar = createCookieJar({
    now,
    onRetireSecret: (secrets) => retireSecrets(secrets),
  });

  function evictPositiveCache(bindingId, ttlOrOpts = DEFAULT_RETIRED_TTL_SECONDS) {
    const isOpts = ttlOrOpts && typeof ttlOrOpts === 'object';
    const ttlSeconds = isOpts ? (ttlOrOpts.ttlSeconds ?? DEFAULT_RETIRED_TTL_SECONDS) : ttlOrOpts;
    const expectedAccessToken = isOpts ? ttlOrOpts.expectedAccessToken : undefined;
    const entry = positiveCache.get(bindingId);
    if (entry) {
      if (expectedAccessToken !== undefined && entry.value?.accessToken !== expectedAccessToken) {
        return false;
      }
      retireSecrets(entry.value?.secrets, ttlSeconds);
      positiveCache.delete(bindingId);
      return true;
    }
    return false;
  }

  function getValidatedLockKeys(binding) {
    const providerId = binding?.secret?.provider;
    const provider = getProvider(providerId, providers);
    if (!provider) {
      throw new VaultError('unknown_provider', `Unknown secret provider: ${providerId}`, 502);
    }
    let rawKeys;
    try {
      rawKeys = provider.getLockKeys(binding.secret);
    } catch (err) {
      throw err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502);
    }
    if (
      !rawKeys ||
      typeof rawKeys.itemKey !== 'string' ||
      !rawKeys.itemKey ||
      (rawKeys.authKey !== null && (typeof rawKeys.authKey !== 'string' || !rawKeys.authKey))
    ) {
      throw new VaultError('vault_error', `Provider "${providerId}" returned invalid lock keys`, 502);
    }
    const itemKey = `${providerId}\0${rawKeys.itemKey}`;
    const authKey = rawKeys.authKey === null ? null : `${providerId}\0${rawKeys.authKey}`;
    const tokenSlotKey = binding.auth?.type === 'oauth' ? `${itemKey}\0${binding.auth.tokenField}` : null;
    return { provider, providerId, itemKey, authKey, tokenSlotKey };
  }

  function registerSlotBinding(tokenSlotKey, bindingId) {
    if (!tokenSlotKey) return;
    let set = knownBindingsBySlot.get(tokenSlotKey);
    if (!set) {
      set = new Set();
      knownBindingsBySlot.set(tokenSlotKey, set);
    }
    set.add(bindingId);
  }

  function invalidateSlotCaches(tokenSlotKey, ttlSeconds = DEFAULT_RETIRED_TTL_SECONDS) {
    const seenIds = new Set(knownBindingsBySlot.get(tokenSlotKey) ?? []);
    if (state?.bindings) {
      for (const b of Object.values(state.bindings)) {
        if (b.auth?.type !== 'oauth') continue;
        try {
          const keys = getValidatedLockKeys(b);
          if (keys.tokenSlotKey === tokenSlotKey) seenIds.add(b.id);
        } catch {}
      }
    }
    for (const id of seenIds) {
      evictPositiveCache(id, ttlSeconds);
      negativeCache.delete(id);
    }
  }

  // Tier-2 inner lock: acquires authLocks only around a single provider fetchItem or writeItem call.
  function runProviderOp(binding, { notify = true } = {}, opFn) {
    let keys;
    try {
      keys = getValidatedLockKeys(binding);
    } catch (err) {
      return Promise.reject(err);
    }
    const { provider, providerId, authKey } = keys;
    const prevAuth = authKey !== null ? (authLocks.get(authKey) ?? Promise.resolve()) : Promise.resolve();
    const executor = executors && Object.hasOwn(executors, providerId) ? executors[providerId] : undefined;

    pendingLocks++;
    const p = prevAuth
      .catch(() => {})
      .then(() => {
        const controller = new AbortController();
        let timer;
        const timeoutPromise = new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new VaultError('vault_timeout', `Secret provider "${providerId}" timed out after ${timeoutMs}ms`, 502));
          }, timeoutMs);
          timer.unref?.();
        });
        if (notify && provider.mayPromptUser && typeof onBeforeInteractiveFetch === 'function') {
          Promise.resolve()
            .then(() => onBeforeInteractiveFetch({ bindingId: binding.id, origin: binding.origin, providerId }))
            .catch(() => {});
        }
        const opPromise = Promise.resolve().then(() =>
          opFn({ provider, providerId, executor, signal: controller.signal, strictRoot }),
        );
        opPromise.catch(() => {});
        return Promise.race([opPromise, timeoutPromise]).finally(() => {
          clearTimeout(timer);
        });
      })
      .finally(() => {
        pendingLocks--;
        if (authKey !== null && authLocks.get(authKey) === chain) authLocks.delete(authKey);
      });

    const chain = p.catch(() => {});
    if (authKey !== null) authLocks.set(authKey, chain);
    return p;
  }

  // Tier-1 outer lock: serializes OAuth refresh/write operations per vault item without holding authLocks.
  function withOAuthRefreshLock(itemKey, fn) {
    const prev = oauthRefreshLocks.get(itemKey) ?? Promise.resolve();
    pendingLocks++;
    const p = prev
      .catch(() => {})
      .then(() => fn())
      .finally(() => {
        pendingLocks--;
        if (oauthRefreshLocks.get(itemKey) === chain) oauthRefreshLocks.delete(itemKey);
      });
    const chain = p.catch(() => {});
    oauthRefreshLocks.set(itemKey, chain);
    return p;
  }

  function fetchRawItem(binding, { notify = true } = {}) {
    let keys;
    try {
      keys = getValidatedLockKeys(binding);
    } catch (err) {
      return Promise.reject(err);
    }
    const { itemKey } = keys;
    if (rawItemLocks.has(itemKey)) return rawItemLocks.get(itemKey);

    const p = runProviderOp(binding, { notify }, ({ provider, executor, signal }) =>
      provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
    ).finally(() => {
      rawItemLocks.delete(itemKey);
    });

    rawItemLocks.set(itemKey, p);
    return p;
  }

  async function flushUnpersistedEntry(binding, tokenSlotKey, provider, pending, { notify = true } = {}) {
    try {
      await runProviderOp(binding, { notify }, ({ executor, signal }) =>
        provider.writeItem(
          binding.secret,
          { fields: { [binding.auth.tokenField]: JSON.stringify(pending.bundle) } },
          {
            verifyBeforeWrite: (item) => verifyBindingOrigins(item, binding, provider),
            executor,
            signal,
            strictRoot,
          },
        ),
      );
      unpersistedRotatedTokens.delete(tokenSlotKey);
      invalidateSlotCaches(tokenSlotKey, binding.secretTtlSeconds);
    } catch (err) {
      if (err instanceof VaultError && err.code === 'origin_mismatch') {
        throw err;
      }
      throw new VaultError(
        'vault_write_failed',
        `Failed to persist rotated OAuth tokens for "${binding.id}": ${err.message}`,
        502,
        `Unlock secret provider and run: sap unlock ${binding.id}`,
      );
    }
  }

  async function resolveOAuthCredentials(binding, { force = false, notify = true, forceRefreshAccessToken = null } = {}) {
    const t = now();
    const cacheKey = binding.id;
    const keys = getValidatedLockKeys(binding);
    const { provider, itemKey, tokenSlotKey } = keys;
    registerSlotBinding(tokenSlotKey, binding.id);

    if (force) {
      negativeCache.delete(cacheKey);
      evictPositiveCache(cacheKey, binding.secretTtlSeconds);
    } else if (!forceRefreshAccessToken) {
      const cached = positiveCache.get(cacheKey);
      if (cached && t < cached.expiresAt) return cached.value;
      if (cached) evictPositiveCache(cacheKey, binding.secretTtlSeconds);

      const neg = negativeCache.get(cacheKey);
      if (neg && t < neg.expiresAt) throw neg.error;
      if (neg) negativeCache.delete(cacheKey);
    }

    try {
      return await withOAuthRefreshLock(itemKey, async () => {
        if (!force) {
          const cached = positiveCache.get(cacheKey);
          if (cached && now() < cached.expiresAt) {
            if (!forceRefreshAccessToken || cached.value.accessToken !== forceRefreshAccessToken) {
              return cached.value;
            }
          }
        }

        const pending = unpersistedRotatedTokens.get(tokenSlotKey);
        if (pending) {
          await flushUnpersistedEntry(binding, tokenSlotKey, provider, pending, { notify });
        }

        const vaultItem = await runProviderOp(binding, { notify }, ({ executor, signal }) =>
          provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
        );

        const originSource = verifyBindingOrigins(vaultItem, binding, provider);

        let clientSecret = null;
        if (binding.auth.clientSecretField) {
          clientSecret = extractFieldValue(vaultItem, binding.auth.clientSecretField);
          assertSecretLength(clientSecret, binding.auth.clientSecretField);
        }

        const rawTokenJson = extractOptionalOAuthTokenField(vaultItem, binding.auth.tokenField, binding.id, originSource);
        if (!rawTokenJson) {
          const err = new VaultError(
            'auth_required',
            `OAuth authentication required for binding "${binding.id}"`,
            401,
            `Run: sap login ${binding.id}`,
          );
          err.originSource = originSource;
          throw err;
        }

        const bundle = parseStoredOAuthBundle(rawTokenJson, binding.id, originSource);
        const curNow = now();
        const needsRefresh =
          isTokenDueForRefresh(bundle, curNow) ||
          (forceRefreshAccessToken !== null && bundle.access_token === forceRefreshAccessToken);

        if (!needsRefresh) {
          const cred = buildOAuthCred(binding, bundle, clientSecret, originSource);
          negativeCache.delete(cacheKey);
          positiveCache.set(cacheKey, {
            value: cred,
            expiresAt: computePositiveCacheExpiry(bundle, binding.secretTtlSeconds, curNow),
          });
          return cred;
        }

        if (!bundle.refresh_token) {
          throw new VaultError(
            'auth_required',
            `OAuth token for binding "${binding.id}" expired and no refresh_token is available`,
            401,
            `Run: sap login ${binding.id}`,
          );
        }

        const { headers, params } = buildClientAuthHeadersAndParams({
          clientId: binding.auth.clientId,
          clientSecret,
          tokenEndpointAuthMethod: binding.auth.tokenEndpointAuthMethod,
        });
        const formParams = [
          ['grant_type', 'refresh_token'],
          ['refresh_token', bundle.refresh_token],
          ...params,
        ];
        const res = await fetchOAuthJsonEndpoint(binding.auth.tokenUrl, {
          formParams,
          headers,
          fetchImpl,
          secretsToScrub: buildOAuthSecretsList(binding, bundle, clientSecret),
        });

        if (res.status !== 200) {
          const errCode = typeof res.data.error === 'string' ? res.data.error : '';
          if ((res.status === 400 || res.status === 401) && (errCode === 'invalid_grant' || errCode === 'unauthorized_client')) {
            throw new VaultError(
              'auth_required',
              `OAuth refresh rejected (${errCode}) for binding "${binding.id}"`,
              401,
              `Run: sap login ${binding.id}`,
            );
          }
          const detail = sanitizeOAuthDisplayText(res.scrub(res.data.error_description || errCode || `HTTP ${res.status}`), 256);
          throw new VaultError('oauth_refresh_failed', `OAuth token refresh failed: ${detail}`, 502, `Run: sap login ${binding.id}`);
        }

        const nextBundle = parseAndValidateTokenResponse(res.data, {
          previousRefreshToken: bundle.refresh_token,
          nowMs: now(),
        });

        retireSecrets(
          [
            bundle.access_token,
            ...(bundle.refresh_token && bundle.refresh_token !== nextBundle.refresh_token ? [bundle.refresh_token] : []),
          ],
          binding.secretTtlSeconds,
        );

        const nextCred = buildOAuthCred(binding, nextBundle, clientSecret, originSource);
        unpersistedRotatedTokens.set(tokenSlotKey, {
          bundle: nextBundle,
          bindingId: binding.id,
          tokenField: binding.auth.tokenField,
          secrets: nextCred.secrets,
        });

        try {
          await runProviderOp(binding, { notify }, ({ executor, signal }) =>
            provider.writeItem(
              binding.secret,
              { fields: { [binding.auth.tokenField]: JSON.stringify(nextBundle) } },
              {
                verifyBeforeWrite: (item) => verifyBindingOrigins(item, binding, provider),
                executor,
                signal,
                strictRoot,
              },
            ),
          );
          unpersistedRotatedTokens.delete(tokenSlotKey);
        } catch (err) {
          if (err instanceof VaultError && err.code === 'origin_mismatch') {
            throw err;
          }
          throw new VaultError(
            'vault_write_failed',
            `Failed to persist rotated OAuth tokens for "${binding.id}": ${err.message}`,
            502,
            `Unlock secret provider and run: sap unlock ${binding.id}`,
          );
        }

        invalidateSlotCaches(tokenSlotKey, binding.secretTtlSeconds);
        positiveCache.set(cacheKey, {
          value: nextCred,
          expiresAt: computePositiveCacheExpiry(nextBundle, binding.secretTtlSeconds, now()),
        });
        emitAudit({
          bindingId: binding.id,
          origin: binding.origin,
          method: 'POST',
          pathname: '/__oauth/refresh',
          queryKeys: [],
          status: 200,
          decision: 'allow',
          oauth: { event: 'refresh', grantType: 'refresh_token' },
        });
        return nextCred;
      });
    } catch (err) {
      const vErr = err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502);
      negativeCache.set(cacheKey, { error: vErr, expiresAt: now() + NEGATIVE_CACHE_MS });
      throw vErr;
    }
  }

  // Tier-1 outer lock for declarative cookie login per bindingId (never holds authLocks during HTTP I/O).
  function withCookieSessionLock(bindingId, fn) {
    const prev = cookieSessionLocks.get(bindingId) ?? Promise.resolve();
    pendingLocks++;
    const p = prev
      .catch(() => {})
      .then(() => fn())
      .finally(() => {
        pendingLocks--;
        if (cookieSessionLocks.get(bindingId) === chain) cookieSessionLocks.delete(bindingId);
      });
    const chain = p.catch(() => {});
    cookieSessionLocks.set(bindingId, chain);
    return p;
  }

  function buildCookieCred(binding) {
    const meta = cookieJar.getPartitionMeta(binding.id, binding.origin);
    return {
      type: 'cookie',
      headerName: null,
      headerValue: null,
      cookieJar,
      secrets: cookieJar.getPartitionSecrets(binding.id, binding.origin),
      originSource: meta?.originSource ?? null,
      cookieCount: meta?.cookieCount ?? 0,
    };
  }

  function extractCookieLoginFields(vaultItem, binding) {
    const resolvedFields = Object.create(null);
    const vaultSecrets = [];
    let hasStrongField = false;
    for (const [payloadKey, vaultField] of Object.entries(binding.auth.login.fields)) {
      const val = extractFieldValue(vaultItem, vaultField);
      resolvedFields[payloadKey] = val;
      if (Buffer.byteLength(val, 'utf8') >= 8) {
        hasStrongField = true;
        vaultSecrets.push(val);
      }
    }
    if (!hasStrongField) {
      throw new VaultError(
        'secret_too_short',
        `At least one login field for binding "${binding.id}" must be >= 8 bytes`,
        502,
      );
    }
    return { resolvedFields, vaultSecrets };
  }

  async function resolveCookieCredentials(binding, { force = false, notify = true } = {}) {
    const t = now();
    const cacheKey = binding.id;
    const login = binding.auth.login;

    if (force) {
      negativeCache.delete(cacheKey);
    } else {
      if (cookieJar.hasValidSession(binding.id, binding.origin, login.requiredCookies)) {
        return buildCookieCred(binding);
      }
      const neg = negativeCache.get(cacheKey);
      if (neg && t < neg.expiresAt) throw neg.error;
      if (neg) negativeCache.delete(cacheKey);
    }

    try {
      return await withCookieSessionLock(binding.id, async () => {
        if (force) {
          cookieJar.evictPartition(binding.id, binding.origin);
        } else if (cookieJar.hasValidSession(binding.id, binding.origin, login.requiredCookies)) {
          return buildCookieCred(binding);
        }

        const keys = getValidatedLockKeys(binding);
        const { provider } = keys;

        // Tier-2 inner lock: authLocks held ONLY around provider.fetchItem().
        const vaultItem = await runProviderOp(binding, { notify }, ({ executor, signal }) =>
          provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
        );
        const originSource = verifyBindingOrigins(vaultItem, binding, provider);
        const { resolvedFields, vaultSecrets } = extractCookieLoginFields(vaultItem, binding);

        const headers = { ...login.headers };
        let body;
        if (login.format === 'form') {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          const params = new URLSearchParams();
          for (const [k, v] of Object.entries(login.extraParams)) {
            params.append(k, String(v));
          }
          for (const [k, v] of Object.entries(resolvedFields)) {
            params.append(k, v);
          }
          body = params.toString();
          if (Buffer.byteLength(body, 'utf8') >= 8) vaultSecrets.push(body);
        } else {
          headers['content-type'] = 'application/json; charset=utf-8';
          const payload = {};
          for (const [k, v] of Object.entries(login.extraParams)) payload[k] = v;
          for (const [k, v] of Object.entries(resolvedFields)) payload[k] = v;
          body = JSON.stringify(payload);
        }

        const controller = new AbortController();
        let timedOut = false;
        const timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, cookieLoginTimeoutMs);
        timer.unref?.();

        let res;
        let bodyBuf = Buffer.alloc(0);
        let rawSetCookies = [];
        let rawSetCookieSecrets = [];
        try {
          res = await fetchImpl(login.url, {
            method: 'POST',
            headers,
            body,
            redirect: 'manual',
            signal: controller.signal,
          });
          rawSetCookies = typeof res.headers?.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
          rawSetCookieSecrets = extractRawSetCookieSecrets(rawSetCookies);

          if (!login.successStatuses.includes(res.status)) {
            await res.body?.cancel?.().catch(() => {});
            retireSecrets(
              [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
              binding.secretTtlSeconds,
            );
            const code = res.status === 401 || res.status === 403 ? 'cookie_login_rejected' : 'cookie_login_failed';
            const scrubPats = buildRedactionPatterns([...vaultSecrets, ...rawSetCookieSecrets]);
            const msg = scrubString(`Declarative cookie login failed with HTTP ${res.status}`, scrubPats.strings);
            throw new VaultError(code, msg, 502, 'Verify vault credentials and login configuration in hosts.json');
          }

          bodyBuf = await readCappedBody(res, MAX_COOKIE_LOGIN_RESPONSE_BYTES, controller);
        } catch (err) {
          retireSecrets(
            [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
            binding.secretTtlSeconds,
          );
          if (err instanceof VaultError) throw err;
          if (timedOut) {
            throw new VaultError(
              'cookie_login_timeout',
              `Declarative cookie login timed out after ${cookieLoginTimeoutMs}ms`,
              504,
              'Verify login.url reachability and retry.',
            );
          }
          const scrubPats = buildRedactionPatterns([...vaultSecrets, ...rawSetCookieSecrets]);
          const safeMsg = scrubString(err?.message || 'Declarative cookie login failed', scrubPats.strings);
          throw new VaultError('cookie_login_failed', safeMsg, 502, 'Verify login.url and upstream availability.');
        } finally {
          clearTimeout(timer);
        }

        const sessionCreatedAt = now();
        const sessionExpiresAt = sessionCreatedAt + binding.secretTtlSeconds * 1000;
        cookieJar.initSession(binding.id, binding.origin, {
          sessionExpiresAt,
          originSource,
          vaultSecrets,
        });
        cookieJar.ingestSetCookies(binding.id, binding.origin, rawSetCookies, {
          reqPathname: new URL(login.url).pathname,
        });

        // Retire any raw Set-Cookie secrets that were rejected by attribute validation so they stay scrubbed (capped).
        if (rawSetCookieSecrets.length > 0) {
          const activePartSecrets = new Set(cookieJar.getPartitionSecrets(binding.id, binding.origin));
          const unstored = rawSetCookieSecrets
            .filter((s) => !activePartSecrets.has(s))
            .slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN);
          if (unstored.length > 0) retireSecrets(unstored, binding.secretTtlSeconds);
        }

        const cappedRawSetCookieSecrets = rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN);
        const meta = cookieJar.getPartitionMeta(binding.id, binding.origin);
        if (!meta || meta.cookieCount === 0) {
          cookieJar.evictPartition(binding.id, binding.origin);
          retireSecrets([...vaultSecrets, ...cappedRawSetCookieSecrets], binding.secretTtlSeconds);
          throw new VaultError(
            'cookie_login_no_cookies',
            `Declarative cookie login for "${binding.id}" returned no valid Secure cookies`,
            502,
            'Verify the login endpoint sets Secure session cookies.',
          );
        }

        for (const reqCookie of login.requiredCookies) {
          if (!meta.hasNonEmptyCookie(reqCookie)) {
            cookieJar.evictPartition(binding.id, binding.origin);
            retireSecrets([...vaultSecrets, ...cappedRawSetCookieSecrets], binding.secretTtlSeconds);
            throw new VaultError(
              'cookie_login_missing_cookie',
              `Declarative cookie login for "${binding.id}" did not set required cookie "${reqCookie}"`,
              502,
              'Verify vault credentials and login.requiredCookies in hosts.json.',
            );
          }
        }

        if (!meta.hasStrongCookie()) {
          cookieJar.evictPartition(binding.id, binding.origin);
          retireSecrets([...vaultSecrets, ...cappedRawSetCookieSecrets], binding.secretTtlSeconds);
          throw new VaultError(
            'cookie_login_weak_cookie',
            'Declarative cookie login did not yield any session cookie >= 8 bytes',
            502,
            'Verify login credentials and endpoint response (soft-fail 200 detected).',
          );
        }

        const loginTokens = extractLoginResponseTokens(bodyBuf);
        if (loginTokens.length > 0) {
          cookieJar.addLoginTokens(binding.id, binding.origin, loginTokens);
        }
        bodyBuf = null;

        negativeCache.delete(cacheKey);
        emitAudit({
          bindingId: binding.id,
          origin: binding.origin,
          method: 'POST',
          pathname: '/__cookie/login',
          queryKeys: [],
          status: res.status,
          decision: 'allow',
          cookie: { event: 'login', status: res.status, cookieCount: meta.cookieCount },
        });
        return buildCookieCred(binding);
      });
    } catch (err) {
      const vErr = err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502);
      negativeCache.set(cacheKey, { error: vErr, expiresAt: now() + NEGATIVE_CACHE_MS });
      throw vErr;
    }
  }

  // Strictly non-mutating cookie binding verification for POST /__verify (sap doctor --vault; 0 login POSTs).
  async function verifyCookieBinding(binding) {
    const keys = getValidatedLockKeys(binding);
    const { provider } = keys;
    const vaultItem = await runProviderOp(binding, { notify: false }, ({ executor, signal }) =>
      provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
    );
    const originSource = verifyBindingOrigins(vaultItem, binding, provider);
    extractCookieLoginFields(vaultItem, binding);
    return { ok: true, originSource };
  }

  async function resolveCredentials(binding, { force = false, notify = true, forceRefreshAccessToken = null } = {}) {
    if (binding?.auth?.type === 'oauth') {
      return resolveOAuthCredentials(binding, { force, notify, forceRefreshAccessToken });
    }
    if (binding?.auth?.type === 'cookie') {
      return resolveCookieCredentials(binding, { force, notify });
    }
    const t = now();
    const cacheKey = binding.id;
    if (force) {
      negativeCache.delete(cacheKey);
      evictPositiveCache(cacheKey, binding.secretTtlSeconds);
    } else {
      const cached = positiveCache.get(cacheKey);
      if (cached && t < cached.expiresAt) return cached.value;
      if (cached) evictPositiveCache(cacheKey, binding.secretTtlSeconds);

      const neg = negativeCache.get(cacheKey);
      if (neg && t < neg.expiresAt) throw neg.error;
      if (neg) negativeCache.delete(cacheKey);
    }

    const provider = getProvider(binding?.secret?.provider, providers);
    try {
      const vaultItem = await fetchRawItem(binding, { notify });
      const cred = extractBindingCredentials(vaultItem, binding, provider);
      positiveCache.set(cacheKey, { value: cred, expiresAt: now() + binding.secretTtlSeconds * 1000 });
      return cred;
    } catch (err) {
      const vErr = err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502);
      negativeCache.set(cacheKey, { error: vErr, expiresAt: now() + NEGATIVE_CACHE_MS });
      throw vErr;
    }
  }

  // Live pre-flight check for sap login (bypasses negativeCache so remediated items work immediately).
  async function preflightOAuthBinding(binding) {
    const keys = getValidatedLockKeys(binding);
    const { provider, tokenSlotKey } = keys;
    registerSlotBinding(tokenSlotKey, binding.id);

    const vaultItem = await runProviderOp(binding, { notify: false }, ({ executor, signal }) =>
      provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
    );
    const originSource = verifyBindingOrigins(vaultItem, binding, provider);

    if (vaultItem.writeSafety && !vaultItem.writeSafety.ok) {
      throw new VaultError(
        vaultItem.writeSafety.code || 'op_unsafe_item_template',
        vaultItem.writeSafety.reason || 'Vault item cannot be safely edited',
        502,
        'Use a dedicated 1Password API Credential or Password item without passkeys or file attachments.',
      );
    }

    let clientSecret = null;
    if (binding.auth.clientSecretField) {
      clientSecret = extractFieldValue(vaultItem, binding.auth.clientSecretField);
      assertSecretLength(clientSecret, binding.auth.clientSecretField);
    }

    const secrets = buildOAuthSecretsList(binding, null, clientSecret);
    return { vaultItem, originSource, clientSecret, secrets };
  }

  // Strictly non-mutating OAuth verification for POST /__verify (sap doctor --vault).
  async function verifyOAuthBinding(binding) {
    const preflight = await preflightOAuthBinding(binding);
    const { vaultItem, originSource } = preflight;
    const rawTokenJson = extractOptionalOAuthTokenField(vaultItem, binding.auth.tokenField, binding.id, originSource);
    if (!rawTokenJson) {
      const err = new VaultError(
        'auth_required',
        `OAuth authentication required for binding "${binding.id}"`,
        401,
        `Run: sap login ${binding.id}`,
      );
      err.originSource = originSource;
      throw err;
    }

    const bundle = parseStoredOAuthBundle(rawTokenJson, binding.id, originSource);
    if (!isTokenDueForRefresh(bundle, now())) {
      return { ok: true, originSource, oauthStatus: 'authenticated' };
    }
    if (bundle.refresh_token) {
      return { ok: true, originSource, oauthStatus: 'refreshable' };
    }
    const err = new VaultError(
      'auth_required',
      `OAuth token for binding "${binding.id}" expired and no refresh_token is available`,
      401,
      `Run: sap login ${binding.id}`,
    );
    err.originSource = originSource;
    throw err;
  }

  // Persist freshly obtained OAuth tokens from sap login under the outer item lock.
  async function storeOAuthTokens(binding, bundle) {
    const keys = getValidatedLockKeys(binding);
    const { provider, itemKey, tokenSlotKey } = keys;
    registerSlotBinding(tokenSlotKey, binding.id);

    return withOAuthRefreshLock(itemKey, async () => {
      const pending = unpersistedRotatedTokens.get(tokenSlotKey);
      if (pending) {
        retireSecrets(pending.secrets, binding.secretTtlSeconds);
        unpersistedRotatedTokens.delete(tokenSlotKey);
      }

      let originSource = null;
      let clientSecret = null;
      let wasAuthenticated = false;

      await runProviderOp(binding, { notify: false }, ({ executor, signal }) =>
        provider.writeItem(
          binding.secret,
          { fields: { [binding.auth.tokenField]: JSON.stringify(bundle) } },
          {
            verifyBeforeWrite: (item) => {
              originSource = verifyBindingOrigins(item, binding, provider);
              if (binding.auth.clientSecretField) {
                clientSecret = extractFieldValue(item, binding.auth.clientSecretField);
                assertSecretLength(clientSecret, binding.auth.clientSecretField);
              }
              const existingRaw = extractOptionalOAuthTokenField(item, binding.auth.tokenField, binding.id, originSource);
              if (existingRaw) {
                try {
                  const prevBundle = parseStoredOAuthBundle(existingRaw, binding.id, originSource);
                  wasAuthenticated = true;
                  retireSecrets([prevBundle.access_token, prevBundle.refresh_token], binding.secretTtlSeconds);
                } catch {}
              }
            },
            executor,
            signal,
            strictRoot,
          },
        ),
      );

      invalidateSlotCaches(tokenSlotKey, binding.secretTtlSeconds);
      const cred = buildOAuthCred(binding, bundle, clientSecret, originSource);
      positiveCache.set(binding.id, {
        value: cred,
        expiresAt: computePositiveCacheExpiry(bundle, binding.secretTtlSeconds, now()),
      });

      return { originSource, wasAuthenticated };
    });
  }

  function evictOn401(bindingId) {
    const t = now();
    const last = last401Evict.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    evictPositiveCache(bindingId);
    last401Evict.set(bindingId, t);
    return true;
  }

  function claimOAuth401Retry(bindingId) {
    const t = now();
    const last = lastOAuth401Retry.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    lastOAuth401Retry.set(bindingId, t);
    return true;
  }

  function evictCookiePartition(bindingId, origin) {
    return cookieJar.evictPartition(bindingId, origin);
  }

  function claimCookie401Retry(bindingId) {
    const t = now();
    const last = lastCookie401Retry.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    lastCookie401Retry.set(bindingId, t);
    return true;
  }

  function getAllActiveSecrets() {
    const t = now();
    const out = [];
    for (const [k, entry] of positiveCache.entries()) {
      if (t >= entry.expiresAt) {
        retireSecrets(entry.value?.secrets);
        positiveCache.delete(k);
      } else {
        out.push(...entry.value.secrets);
      }
    }
    for (const entry of unpersistedRotatedTokens.values()) {
      out.push(...entry.secrets);
    }
    out.push(...cookieJar.getAllActiveSecrets());
    for (const [secretStr, expiresAt] of retiredSecrets.entries()) {
      if (t >= expiresAt) retiredSecrets.delete(secretStr);
      else out.push(secretStr);
    }
    return out;
  }

  function evictExpired() {
    const t = now();
    for (const [k, e] of positiveCache.entries()) {
      if (t >= e.expiresAt) {
        retireSecrets(e.value?.secrets);
        positiveCache.delete(k);
      }
    }
    cookieJar.evictExpired();
    for (const [k, e] of negativeCache.entries()) if (t >= e.expiresAt) negativeCache.delete(k);
    for (const [s, expiresAt] of retiredSecrets.entries()) if (t >= expiresAt) retiredSecrets.delete(s);
  }

  return {
    resolveCredentials,
    preflightOAuthBinding,
    verifyOAuthBinding,
    verifyCookieBinding,
    storeOAuthTokens,
    retireSecrets,
    evictPositiveCache,
    evictCookiePartition,
    evictOn401,
    claimOAuth401Retry,
    claimCookie401Retry,
    getAllActiveSecrets,
    evictExpired,
    setAuditIfUnset: (fn) => {
      if (!auditFn && typeof fn === 'function') auditFn = fn;
    },
    getPendingCount: () => pendingLocks,
    getUnpersistedCount: () => unpersistedRotatedTokens.size,
    getUnpersistedBindingIds: () => Array.from(new Set(Array.from(unpersistedRotatedTokens.values()).map((e) => e.bindingId))),
  };
}
