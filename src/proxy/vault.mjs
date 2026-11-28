import { execFile } from 'node:child_process';
import { buildCleanEnv, resolveSystemBinary } from '../shared/runtime.mjs';

const OP_TIMEOUT_MS = 45_000;
const NEGATIVE_CACHE_MS = 30_000;
const EVICT_401_WINDOW_MS = 60_000;

export function parseCanonicalHttpsOrigin(raw, { allowPath = false } = {}) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let u;
  try { u = new URL(trimmed); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname || u.hostname.endsWith('.')) return null;
  if (!allowPath && (u.username || u.password || u.pathname !== '/' || u.search || u.hash)) return null;
  return u.origin;
}

export function verifyVaultItemOrigin(item, expectedOrigin) {
  const fields = Array.isArray(item?.fields) ? item.fields : [];
  const originFields = fields.filter((f) => f && f.label === 'sap_allowed_origin');

  if (originFields.length > 1) {
    return { ok: false, reason: 'Multiple sap_allowed_origin fields found on 1Password item' };
  }
  if (originFields.length === 1) {
    const raw = typeof originFields[0].value === 'string' ? originFields[0].value.trim() : '';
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

  const urls = Array.isArray(item?.urls) ? item.urls : [];
  if (!urls.some((u) => parseCanonicalHttpsOrigin(u?.href, { allowPath: true }) === expectedOrigin)) {
    return { ok: false, reason: `1Password item urls[] do not match binding origin ${expectedOrigin}` };
  }
  return { ok: true, source: 'urls' };
}

export class VaultError extends Error {
  constructor(code, message, status = 502, remediation = 'Check 1Password item and run: sap doctor') {
    super(message);
    this.code = code;
    this.status = status;
    this.remediation = remediation;
  }
}

function extractFieldValue(item, fieldName) {
  const fields = Array.isArray(item?.fields) ? item.fields : [];
  const match = fields.find((f) => f && (f.label === fieldName || f.id === fieldName));
  const value = typeof match?.value === 'string' ? match.value : '';
  if (!value || value === '[concealed]') {
    throw new VaultError('secret_missing', `Field "${fieldName}" is missing or concealed in 1Password item`, 502);
  }
  return value;
}

function extractBindingCredentials(item, binding) {
  const originCheck = verifyVaultItemOrigin(item, binding.origin);
  if (!originCheck.ok) {
    throw new VaultError(
      'origin_mismatch',
      originCheck.reason,
      403,
      `Set custom field sap_allowed_origin="${binding.origin}" on the 1Password item.`,
    );
  }
  const assertLen = (s, lbl) => {
    if (Buffer.byteLength(s, 'utf8') < 8) throw new VaultError('secret_too_short', `Secret "${lbl}" must be >= 8 bytes`, 502);
  };
  if (binding.auth.type === 'bearer') {
    const token = extractFieldValue(item, binding.auth.field);
    assertLen(token, binding.auth.field);
    return { headerName: 'authorization', headerValue: `Bearer ${token}`, secrets: [token] };
  }
  if (binding.auth.type === 'basic') {
    const user = extractFieldValue(item, binding.auth.usernameField);
    const pass = extractFieldValue(item, binding.auth.passwordField);
    assertLen(pass, binding.auth.passwordField);
    const composite = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
    return { headerName: 'authorization', headerValue: `Basic ${composite}`, secrets: [pass, composite] };
  }
  const val = extractFieldValue(item, binding.auth.field);
  assertLen(val, binding.auth.field);
  return {
    headerName: binding.auth.headerName.toLowerCase(),
    headerValue: `${binding.auth.prefix ?? ''}${val}`,
    secrets: [val],
  };
}

function defaultOpExecutor(args) {
  return new Promise((resolve, reject) => {
    let opBin;
    try { opBin = resolveSystemBinary('op'); } catch (err) {
      return reject(new VaultError('op_not_found', err.message, 502, 'Install 1Password CLI (op) in /opt/homebrew/bin or /usr/local/bin.'));
    }
    execFile(opBin, args, { env: buildCleanEnv(), timeout: OP_TIMEOUT_MS, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const msg = (stderr || err.message || 'op failed').trim().slice(0, 200);
        return reject(new VaultError('op_failed', `1Password CLI failed: ${msg}`, 502, 'Unlock 1Password Desktop App and run: sap unlock'));
      }
      try { resolve(JSON.parse(stdout)); } catch { reject(new VaultError('op_invalid_json', '1Password CLI returned invalid JSON', 502)); }
    });
  });
}

export function createVaultResolver({ opExecutor = defaultOpExecutor, now = () => Date.now() } = {}) {
  const positiveCache = new Map();
  const negativeCache = new Map();
  const accountLocks = new Map();
  const rawItemLocks = new Map();
  const last401Evict = new Map();
  let pendingLocks = 0;

  function fetchRawItem(binding) {
    const itemKey = `${binding.account}\0${binding.vault}\0${binding.itemId}`;
    if (rawItemLocks.has(itemKey)) return rawItemLocks.get(itemKey);

    const prevAccount = accountLocks.get(binding.account) ?? Promise.resolve();
    pendingLocks++;
    const p = prevAccount
      .catch(() => {})
      .then(() =>
        opExecutor(
          ['item', 'get', binding.itemId, '--vault', binding.vault, '--account', binding.account, '--format', 'json', '--reveal'],
          binding,
        ),
      )
      .finally(() => {
        pendingLocks--;
        rawItemLocks.delete(itemKey);
        if (accountLocks.get(binding.account) === chain) accountLocks.delete(binding.account);
      });

    const chain = p.catch(() => {});
    accountLocks.set(binding.account, chain);
    rawItemLocks.set(itemKey, p);
    return p;
  }

  async function resolveCredentials(binding, { force = false } = {}) {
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

    try {
      const item = await fetchRawItem(binding);
      const cred = extractBindingCredentials(item, binding);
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
