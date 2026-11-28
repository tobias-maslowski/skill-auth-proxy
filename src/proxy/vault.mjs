import { PROVIDERS, getProvider } from './providers/index.mjs';
import { VaultError } from './vault-error.mjs';

export { VaultError };

const FETCH_TIMEOUT_MS = 45_000;
const NEGATIVE_CACHE_MS = 30_000;
const EVICT_401_WINDOW_MS = 60_000;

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

function extractFieldValue(vaultItem, fieldName) {
  const fields = Array.isArray(vaultItem?.fields) ? vaultItem.fields : [];
  const matches = fields.filter((f) => f && (f.label === fieldName || f.id === fieldName));
  if (matches.length > 1) {
    throw new VaultError('ambiguous_field', `Multiple fields match "${fieldName}" in vault item`, 502);
  }
  const value = typeof matches[0]?.value === 'string' ? matches[0].value : '';
  if (!value || value === '[concealed]') {
    throw new VaultError('secret_missing', `Field "${fieldName}" is missing or concealed in vault item`, 502);
  }
  return value;
}

function extractBindingCredentials(vaultItem, binding, provider) {
  const originCheck = verifyVaultItemOrigin(vaultItem, binding.origin);
  if (!originCheck.ok) {
    const remediation =
      provider?.originRemediation?.(binding) ||
      `Configure allowed origin "${binding.origin}" on the ${binding.secret.provider} vault item.`;
    throw new VaultError('origin_mismatch', originCheck.reason, 403, remediation);
  }
  const assertLen = (s, lbl) => {
    if (Buffer.byteLength(s, 'utf8') < 8) {
      throw new VaultError('secret_too_short', `Secret "${lbl}" must be >= 8 bytes`, 502);
    }
  };
  if (binding.auth.type === 'bearer') {
    const token = extractFieldValue(vaultItem, binding.auth.field);
    assertLen(token, binding.auth.field);
    return { headerName: 'authorization', headerValue: `Bearer ${token}`, secrets: [token], originSource: originCheck.source };
  }
  if (binding.auth.type === 'basic') {
    const user = extractFieldValue(vaultItem, binding.auth.usernameField);
    const pass = extractFieldValue(vaultItem, binding.auth.passwordField);
    assertLen(pass, binding.auth.passwordField);
    const composite = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
    return { headerName: 'authorization', headerValue: `Basic ${composite}`, secrets: [pass, composite], originSource: originCheck.source };
  }
  const val = extractFieldValue(vaultItem, binding.auth.field);
  assertLen(val, binding.auth.field);
  return {
    headerName: binding.auth.headerName.toLowerCase(),
    headerValue: `${binding.auth.prefix ?? ''}${val}`,
    secrets: [val],
    originSource: originCheck.source,
  };
}

export function createVaultResolver({
  providers = PROVIDERS,
  executors = {},
  strictRoot = false,
  timeoutMs = FETCH_TIMEOUT_MS,
  now = () => Date.now(),
  onBeforeInteractiveFetch = null,
} = {}) {
  const positiveCache = new Map();
  const negativeCache = new Map();
  const authLocks = new Map();
  const rawItemLocks = new Map();
  const last401Evict = new Map();
  let pendingLocks = 0;

  function fetchRawItem(binding, { notify = true } = {}) {
    const providerId = binding?.secret?.provider;
    const provider = getProvider(providerId, providers);
    if (!provider) {
      return Promise.reject(new VaultError('unknown_provider', `Unknown secret provider: ${providerId}`, 502));
    }

    let rawKeys;
    try {
      rawKeys = provider.getLockKeys(binding.secret);
    } catch (err) {
      return Promise.reject(err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502));
    }
    if (
      !rawKeys ||
      typeof rawKeys.itemKey !== 'string' ||
      !rawKeys.itemKey ||
      (rawKeys.authKey !== null && (typeof rawKeys.authKey !== 'string' || !rawKeys.authKey))
    ) {
      return Promise.reject(new VaultError('vault_error', `Provider "${providerId}" returned invalid lock keys`, 502));
    }

    const itemKey = `${providerId}\0${rawKeys.itemKey}`;
    const authKey = rawKeys.authKey === null ? null : `${providerId}\0${rawKeys.authKey}`;

    if (rawItemLocks.has(itemKey)) return rawItemLocks.get(itemKey);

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
        const fetchPromise = Promise.resolve().then(() =>
          provider.fetchItem(binding.secret, { executor, signal: controller.signal, strictRoot }),
        );
        // Prevent unhandled rejection if timeoutPromise settles first
        fetchPromise.catch(() => {});
        return Promise.race([fetchPromise, timeoutPromise]).finally(() => {
          clearTimeout(timer);
        });
      })
      .finally(() => {
        pendingLocks--;
        rawItemLocks.delete(itemKey);
        if (authKey !== null && authLocks.get(authKey) === chain) authLocks.delete(authKey);
      });

    const chain = p.catch(() => {});
    if (authKey !== null) authLocks.set(authKey, chain);
    rawItemLocks.set(itemKey, p);
    return p;
  }

  async function resolveCredentials(binding, { force = false, notify = true } = {}) {
    const t = now();
    const cacheKey = binding.id;
    if (force) {
      negativeCache.delete(cacheKey);
      positiveCache.delete(cacheKey);
    } else {
      const cached = positiveCache.get(cacheKey);
      if (cached && t < cached.expiresAt) return cached.value;
      if (cached) positiveCache.delete(cacheKey);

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

  function evictOn401(bindingId) {
    const t = now();
    const last = last401Evict.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    positiveCache.delete(bindingId);
    last401Evict.set(bindingId, t);
    return true;
  }

  function getAllActiveSecrets() {
    const t = now();
    const out = [];
    for (const [k, entry] of positiveCache.entries()) {
      if (t >= entry.expiresAt) positiveCache.delete(k);
      else out.push(...entry.value.secrets);
    }
    return out;
  }

  function evictExpired() {
    const t = now();
    for (const [k, e] of positiveCache.entries()) if (t >= e.expiresAt) positiveCache.delete(k);
    for (const [k, e] of negativeCache.entries()) if (t >= e.expiresAt) negativeCache.delete(k);
  }

  return { resolveCredentials, evictOn401, getAllActiveSecrets, evictExpired, getPendingCount: () => pendingLocks };
}
