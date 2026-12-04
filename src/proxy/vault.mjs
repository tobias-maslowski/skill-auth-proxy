import crypto from 'node:crypto';
import { createCookieJar } from './cookies.mjs';
import { getProvider, PROVIDERS } from './providers/index.mjs';
import { VaultError } from './vault-error.mjs';
import { createCookieCredentialFlow } from './vault-cookies.mjs';
import {
  EVICT_401_WINDOW_MS,
  NEGATIVE_CACHE_MS,
  extractBindingCredentials,
  parseCanonicalHttpsOrigin,
  verifyVaultItemOrigin,
} from './vault-items.mjs';
import { createOAuthCredentialFlow } from './vault-oauth.mjs';
import { createReadinessPeek } from './vault-readiness.mjs';

export { VaultError, parseCanonicalHttpsOrigin, verifyVaultItemOrigin };

const FETCH_TIMEOUT_MS = 45_000;
const COOKIE_LOGIN_TIMEOUT_MS = 15_000;
const MAX_RETIRED_SECRETS = 128;
const DEFAULT_RETIRED_TTL_SECONDS = 600;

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
  // Tracks credentials removed from positiveCache solely by natural TTL expiry so in-flight CSRF fetches
  // are not rejected as "session changed" while still failing closed on explicit eviction or replacement.
  const ttlExpiredCreds = new Map();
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
  const rejectedOAuthTokens = new Map();
  // ADR-0010: bindingId -> last auth_required VaultError; in-memory only, never persisted.
  const loginRequired = new Map();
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
      ttlExpiredCreds.delete(bindingId);
      return true;
    }
    const expiredRef = ttlExpiredCreds.get(bindingId)?.deref();
    if (expiredRef && (expectedAccessToken === undefined || expiredRef.accessToken === expectedAccessToken)) {
      ttlExpiredCreds.delete(bindingId);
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
      loginRequired.delete(id);
      rejectedOAuthTokens.delete(id);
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

  const ctx = {
    now,
    fetchImpl,
    strictRoot,
    cookieLoginTimeoutMs,
    emitAudit,
    cookieJar,
    positiveCache,
    negativeCache,
    loginRequired,
    unpersistedRotatedTokens,
    lastOAuth401Retry,
    lastCookie401Retry,
    rejectedOAuthTokens,
    retireSecrets,
    evictPositiveCache,
    getValidatedLockKeys,
    registerSlotBinding,
    invalidateSlotCaches,
    runProviderOp,
    withOAuthRefreshLock,
    withCookieSessionLock,
  };
  const {
    resolveOAuthCredentials,
    preflightOAuthBinding,
    verifyOAuthBinding,
    storeOAuthTokens,
    claimOAuth401Retry,
    markOAuthAccessTokenRejected,
  } = createOAuthCredentialFlow(ctx);
  const {
    resolveCookieCredentials,
    verifyCookieBinding,
    evictCookiePartition,
    hasReplacementCookieSession,
    claimCookie401Retry,
  } = createCookieCredentialFlow(ctx);
  const { peekReadiness } = createReadinessPeek(ctx);

  async function resolveCredentials(
    binding,
    { force = false, notify = true, forceRefreshAccessToken = null, failedCookieGeneration = undefined } = {},
  ) {
    if (binding?.auth?.type === 'oauth') {
      return resolveOAuthCredentials(binding, { force, notify, forceRefreshAccessToken });
    }
    if (binding?.auth?.type === 'cookie') {
      return resolveCookieCredentials(binding, { force, notify, failedGeneration: failedCookieGeneration });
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

  // In-memory only (keyed HMAC, never logged or persisted): identifies credential material without storing it.
  const credFingerprintKey = crypto.randomBytes(32);
  function credentialFingerprint(cred) {
    if (!cred || !Array.isArray(cred.secrets)) return null;
    return crypto.createHmac('sha256', credFingerprintKey).update(JSON.stringify(cred.secrets)).digest('base64url');
  }

  /**
   * Evicts a static credential after an upstream 401. With `expectedCredential` (the credential that was sent),
   * eviction happens only if the cached credential is still that one, and the at-most-once-per-60s cooldown is
   * scoped to that credential's identity: a delayed 401 for an old credential never evicts a newer one, and a
   * newer credential's own first 401 evicts it even inside the old credential's cooldown.
   */
  function evictOn401(bindingId, { expectedCredential = null } = {}) {
    const t = now();
    for (const [k, at] of last401Evict) {
      if (t - at >= EVICT_401_WINDOW_MS) last401Evict.delete(k);
    }
    const fp = credentialFingerprint(expectedCredential);
    const key = fp === null ? bindingId : `${bindingId}\0${fp}`;
    const last = last401Evict.get(key);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    if (fp !== null) {
      const entry = positiveCache.get(bindingId);
      const current = entry ? entry.value : ttlExpiredCreds.get(bindingId)?.deref();
      if (!current || credentialFingerprint(current) !== fp) return false;
    }
    evictPositiveCache(bindingId);
    last401Evict.set(key, t);
    return true;
  }

  function getAllActiveSecrets() {
    const t = now();
    const out = [];
    for (const [k, entry] of positiveCache.entries()) {
      if (t >= entry.expiresAt) {
        retireSecrets(entry.value?.secrets);
        if (entry.value && typeof entry.value === 'object') ttlExpiredCreds.set(k, new WeakRef(entry.value));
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
        if (e.value && typeof e.value === 'object') ttlExpiredCreds.set(k, new WeakRef(e.value));
        positiveCache.delete(k);
      }
    }
    for (const [k, ref] of ttlExpiredCreds.entries()) {
      if (ref.deref() === undefined) ttlExpiredCreds.delete(k);
    }
    cookieJar.evictExpired();
    for (const [k, e] of negativeCache.entries()) if (t >= e.expiresAt) negativeCache.delete(k);
    for (const [s, expiresAt] of retiredSecrets.entries()) if (t >= expiresAt) retiredSecrets.delete(s);
  }

  function isCurrentCredential(binding, cred) {
    if (!binding || !cred) return false;
    if (cred.type === 'cookie') {
      const meta = cookieJar.getPartitionMeta(binding.id, binding.origin);
      return meta !== null && (cred.generation === undefined || meta.generation === cred.generation);
    }
    const entry = positiveCache.get(binding.id);
    if (entry) return entry.value === cred;
    const expiredRef = ttlExpiredCreds.get(binding.id)?.deref();
    return Boolean(expiredRef && expiredRef === cred);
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
    hasReplacementCookieSession,
    evictOn401,
    claimOAuth401Retry,
    markOAuthAccessTokenRejected,
    claimCookie401Retry,
    isCurrentCredential,
    getAllActiveSecrets,
    evictExpired,
    peekReadiness,
    setAuditIfUnset: (fn) => {
      if (!auditFn && typeof fn === 'function') auditFn = fn;
    },
    getPendingCount: () => pendingLocks,
    getUnpersistedCount: () => unpersistedRotatedTokens.size,
    getUnpersistedBindingIds: () => Array.from(new Set(Array.from(unpersistedRotatedTokens.values()).map((e) => e.bindingId))),
  };
}
