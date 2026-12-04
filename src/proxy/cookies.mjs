import { CONTROL_RE } from '../shared/runtime.mjs';

export const MAX_SET_COOKIE_BYTES = 4096;
export const MAX_COOKIES_PER_BINDING = 32;
export const MAX_COOKIE_HEADER_BYTES = 8192;
export const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;

// Allow HTAB (\x09) as RFC 6265 OWS before trimming, while rejecting all other C0/C1/format/surrogate controls.
const RAW_COOKIE_CONTROL_RE = /[\x00-\x08\x0A-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
const MAX_AGE_RE = /^-?\d{1,12}$/;
const LOGIN_TOKEN_KEY_RE = /(?:token|secret|session|sid|jwt|key|auth|csrf)/i;
const MAX_LOGIN_TOKENS = 16;
const MAX_JSON_WALK_DEPTH = 8;
const MAX_JSON_WALK_KEYS = 256;

const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
const trimOws = (s) => s.replace(/^[\x20\x09]+|[\x20\x09]+$/g, '');

export function pathMatches(reqPathname, cookiePath) {
  if (typeof reqPathname !== 'string' || typeof cookiePath !== 'string' || !cookiePath) return false;
  if (reqPathname === cookiePath || cookiePath === '/') return true;
  if (!reqPathname.startsWith(cookiePath)) return false;
  return cookiePath.endsWith('/') || reqPathname[cookiePath.length] === '/';
}

export function computeDefaultPath(reqPathname) {
  if (typeof reqPathname !== 'string' || !reqPathname.startsWith('/')) return '/';
  const lastSlash = reqPathname.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  return reqPathname.slice(0, lastSlash);
}

function normalizeCookiePath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/')) return null;
  if (rawPath.includes('\\') || rawPath.includes('//') || CONTROL_RE.test(rawPath)) return null;
  const segs = rawPath.split('/');
  if (segs.some((s) => s === '.' || s === '..')) return null;
  if (rawPath.length > 1 && rawPath.endsWith('/')) return rawPath.slice(0, -1);
  return rawPath;
}

/**
 * Pre-filter candidate secret extraction from raw Set-Cookie headers.
 * Runs before attribute validation so rejected cookies (e.g. missing Secure)
 * and cookies on failed logins / unfollowed 3xx responses are still scrubbed.
 */
export function extractRawSetCookieSecrets(setCookieHeaders) {
  if (!Array.isArray(setCookieHeaders) || setCookieHeaders.length === 0) return [];
  const out = new Set();
  for (const raw of setCookieHeaders) {
    if (typeof raw !== 'string' || !raw) continue;
    const semiIdx = raw.indexOf(';');
    const nameValue = semiIdx === -1 ? raw : raw.slice(0, semiIdx);
    const eqIdx = nameValue.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = trimOws(nameValue.slice(0, eqIdx));
    const value = trimOws(nameValue.slice(eqIdx + 1));
    if (Buffer.byteLength(value, 'utf8') >= 8) {
      out.add(value);
      if (name) out.add(`${name}=${value}`);
    }
  }
  return Array.from(out);
}

/**
 * Walk a login-response JSON body (bounded to depth 8 / 256 keys) and collect
 * string values >= 8 bytes under token-like keys (max 16) for response scrubbing.
 */
export function extractLoginResponseTokens(bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0) return [];
  let parsed;
  try {
    parsed = JSON.parse(Buffer.isBuffer(bodyBuf) ? bodyBuf.toString('utf8') : String(bodyBuf));
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const tokens = new Set();
  const queue = [{ node: parsed, depth: 0 }];
  let keysVisited = 0;

  while (queue.length > 0 && keysVisited < MAX_JSON_WALK_KEYS && tokens.size < MAX_LOGIN_TOKENS) {
    const { node, depth } = queue.shift();
    if (depth >= MAX_JSON_WALK_DEPTH || !node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (const item of node) {
        if (keysVisited >= MAX_JSON_WALK_KEYS) break;
        keysVisited++;
        if (item && typeof item === 'object') {
          queue.push({ node: item, depth: depth + 1 });
        }
      }
      continue;
    }
    for (const [k, v] of Object.entries(node)) {
      if (keysVisited >= MAX_JSON_WALK_KEYS || tokens.size >= MAX_LOGIN_TOKENS) break;
      keysVisited++;
      if (typeof v === 'string') {
        if (LOGIN_TOKEN_KEY_RE.test(k) && Buffer.byteLength(v, 'utf8') >= 8) {
          tokens.add(v);
        }
      } else if (v && typeof v === 'object') {
        queue.push({ node: v, depth: depth + 1 });
      }
    }
  }

  return Array.from(tokens);
}

function cookieSecretsForEntry(entry) {
  if (!entry || typeof entry.value !== 'string' || Buffer.byteLength(entry.value, 'utf8') < 8) return [];
  return [entry.value, `${entry.name}=${entry.value}`];
}

export function createCookieJar({ now = () => Date.now(), onRetireSecret = null } = {}) {
  const partitions = new Map();

  const partKey = (bindingId, origin) => `${bindingId}\0${origin}`;
  let nextGeneration = 1;

  function retire(secrets) {
    if (!Array.isArray(secrets) || secrets.length === 0) return;
    const eligible = secrets.filter((s) => typeof s === 'string' && Buffer.byteLength(s, 'utf8') >= 8);
    if (eligible.length > 0 && typeof onRetireSecret === 'function') {
      onRetireSecret(eligible);
    }
  }

  function collectPartitionSecrets(partition) {
    const out = new Set();
    for (const c of partition.cookies.values()) {
      for (const s of cookieSecretsForEntry(c)) out.add(s);
    }
    for (const s of partition.loginTokens) {
      if (Buffer.byteLength(s, 'utf8') >= 8) out.add(s);
    }
    for (const s of partition.vaultSecrets) {
      if (Buffer.byteLength(s, 'utf8') >= 8) out.add(s);
    }
    return Array.from(out);
  }

  function purgeExpiredInPartition(partition, t) {
    const expiredSecrets = [];
    for (const [k, c] of partition.cookies.entries()) {
      if (t >= c.expiresAt) {
        expiredSecrets.push(...cookieSecretsForEntry(c));
        partition.cookies.delete(k);
      }
    }
    if (expiredSecrets.length > 0) retire(expiredSecrets);
  }

  function evictPartition(bindingId, origin, { includePending = false } = {}) {
    const key = partKey(bindingId, origin);
    const existing = partitions.get(key);
    if (!existing || (!includePending && existing.pending)) return false;
    retire(collectPartitionSecrets(existing));
    partitions.delete(key);
    return true;
  }

  function initSession(
    bindingId,
    origin,
    { sessionExpiresAt, originSource = null, vaultSecrets = [], loginTokens = [], pending = false } = {},
  ) {
    evictPartition(bindingId, origin, { includePending: true });
    const key = partKey(bindingId, origin);
    const partition = {
      bindingId,
      origin,
      sessionExpiresAt: Number.isFinite(sessionExpiresAt) ? sessionExpiresAt : now() + 600_000,
      originSource,
      cookies: new Map(),
      loginTokens: new Set(loginTokens.filter((s) => typeof s === 'string' && Buffer.byteLength(s, 'utf8') >= 8)),
      vaultSecrets: new Set(vaultSecrets.filter((s) => typeof s === 'string' && Buffer.byteLength(s, 'utf8') >= 8)),
      nextSeq: 1,
      generation: nextGeneration++,
      pending: Boolean(pending),
    };
    partitions.set(key, partition);
    return partition;
  }

  // A pending partition (multi-step login in flight) is never reported as a valid session.
  function setSessionPending(bindingId, origin, pending) {
    const partition = partitions.get(partKey(bindingId, origin));
    if (partition) partition.pending = Boolean(pending);
  }

  function addLoginTokens(bindingId, origin, tokens) {
    const partition = partitions.get(partKey(bindingId, origin));
    if (!partition || !Array.isArray(tokens)) return;
    for (const tok of tokens) {
      if (typeof tok === 'string' && Buffer.byteLength(tok, 'utf8') >= 8) {
        partition.loginTokens.add(tok);
      }
    }
  }

  function ingestSetCookies(
    bindingId,
    origin,
    setCookieHeaders,
    { reqPathname = '/', sessionExpiresAt, includePending = false } = {},
  ) {
    if (!Array.isArray(setCookieHeaders) || setCookieHeaders.length === 0) {
      return { accepted: 0, rejected: 0, deleted: 0 };
    }
    const key = partKey(bindingId, origin);
    let partition = partitions.get(key);
    if (!partition) {
      if (sessionExpiresAt === undefined) {
        return { accepted: 0, rejected: setCookieHeaders.length, deleted: 0 };
      }
      partition = initSession(bindingId, origin, { sessionExpiresAt });
    } else if (partition.pending && !includePending) {
      return { accepted: 0, rejected: setCookieHeaders.length, deleted: 0 };
    }

    let originHostname;
    try {
      originHostname = asciiLower(new URL(origin).hostname);
    } catch {
      return { accepted: 0, rejected: setCookieHeaders.length, deleted: 0 };
    }

    const t = now();
    let accepted = 0;
    let rejected = 0;
    let deleted = 0;

    for (const raw of setCookieHeaders) {
      if (typeof raw !== 'string' || !raw) {
        rejected++;
        continue;
      }
      if (Buffer.byteLength(raw, 'utf8') > MAX_SET_COOKIE_BYTES || RAW_COOKIE_CONTROL_RE.test(raw)) {
        rejected++;
        continue;
      }

      const parts = raw.split(';');
      const nameValue = parts[0];
      const eqIdx = nameValue.indexOf('=');
      if (eqIdx <= 0) {
        rejected++;
        continue;
      }

      const name = trimOws(nameValue.slice(0, eqIdx));
      const value = trimOws(nameValue.slice(eqIdx + 1));
      if (
        !COOKIE_NAME_RE.test(name) ||
        CONTROL_RE.test(name) ||
        CONTROL_RE.test(value) ||
        value.includes(';') ||
        Buffer.byteLength(value, 'utf8') > MAX_SET_COOKIE_BYTES
      ) {
        rejected++;
        continue;
      }

      let hasSecure = false;
      let domainCount = 0;
      let pathCount = 0;
      let maxAgeCount = 0;
      let expiresCount = 0;
      let domainVal = '';
      let pathVal = '';
      let maxAgeVal = '';
      let expiresVal = '';
      let attrInvalid = false;

      for (let i = 1; i < parts.length; i++) {
        const attrRaw = trimOws(parts[i]);
        if (!attrRaw) continue;
        const aEq = attrRaw.indexOf('=');
        const attrName = asciiLower(trimOws(aEq === -1 ? attrRaw : attrRaw.slice(0, aEq)));
        const attrVal = aEq === -1 ? '' : trimOws(attrRaw.slice(aEq + 1));

        if (attrName === 'secure') {
          hasSecure = true;
        } else if (attrName === 'domain') {
          domainCount++;
          domainVal = attrVal;
        } else if (attrName === 'path') {
          pathCount++;
          pathVal = attrVal;
        } else if (attrName === 'max-age') {
          maxAgeCount++;
          maxAgeVal = attrVal;
        } else if (attrName === 'expires') {
          expiresCount++;
          expiresVal = attrVal;
        }
      }

      if (attrInvalid || domainCount > 1 || pathCount > 1 || maxAgeCount > 1 || expiresCount > 1) {
        rejected++;
        continue;
      }

      // Unconditional Secure requirement (covers __Host- and __Secure- as well).
      if (!hasSecure) {
        rejected++;
        continue;
      }

      const lowerName = asciiLower(name);
      const isHostPrefix = lowerName.startsWith('__host-');

      if (isHostPrefix) {
        if (domainCount > 0 || pathCount === 0 || pathVal !== '/') {
          rejected++;
          continue;
        }
      } else if (domainCount > 0) {
        if (!domainVal || domainVal.startsWith('.') || asciiLower(domainVal) !== originHostname) {
          rejected++;
          continue;
        }
      }

      let cookiePath;
      if (pathCount > 0 && pathVal !== '') {
        cookiePath = normalizeCookiePath(pathVal);
        if (cookiePath === null) {
          rejected++;
          continue;
        }
      } else {
        cookiePath = computeDefaultPath(reqPathname);
      }

      let shouldDelete = false;
      let cookieExpiryMs = null;

      if (maxAgeCount > 0) {
        if (!MAX_AGE_RE.test(maxAgeVal)) {
          rejected++;
          continue;
        }
        const deltaSec = Number(maxAgeVal);
        if (deltaSec <= 0) {
          shouldDelete = true;
        } else {
          cookieExpiryMs = t + deltaSec * 1000;
        }
      } else if (expiresCount > 0) {
        const ts = Date.parse(expiresVal);
        if (Number.isNaN(ts)) {
          rejected++;
          continue;
        }
        if (ts <= t) {
          shouldDelete = true;
        } else {
          cookieExpiryMs = ts;
        }
      }

      const cookieKey = `${name}\0${cookiePath}`;
      if (shouldDelete) {
        const existing = partition.cookies.get(cookieKey);
        if (existing) {
          retire(cookieSecretsForEntry(existing));
          partition.cookies.delete(cookieKey);
          deleted++;
        }
        continue;
      }

      const expiresAt = Math.min(partition.sessionExpiresAt, cookieExpiryMs ?? partition.sessionExpiresAt);
      const existing = partition.cookies.get(cookieKey);
      if (existing) {
        if (existing.value !== value) {
          retire(cookieSecretsForEntry(existing));
        }
        partition.cookies.set(cookieKey, {
          name,
          value,
          path: cookiePath,
          expiresAt,
          createdSeq: existing.createdSeq,
        });
      } else {
        if (partition.cookies.size >= MAX_COOKIES_PER_BINDING) {
          purgeExpiredInPartition(partition, t);
        }
        while (partition.cookies.size >= MAX_COOKIES_PER_BINDING) {
          let oldestKey = null;
          let oldestSeq = Number.POSITIVE_INFINITY;
          for (const [k, c] of partition.cookies.entries()) {
            if (c.createdSeq < oldestSeq) {
              oldestSeq = c.createdSeq;
              oldestKey = k;
            }
          }
          if (oldestKey === null) break;
          const evicted = partition.cookies.get(oldestKey);
          retire(cookieSecretsForEntry(evicted));
          partition.cookies.delete(oldestKey);
        }
        partition.cookies.set(cookieKey, {
          name,
          value,
          path: cookiePath,
          expiresAt,
          createdSeq: partition.nextSeq++,
        });
      }
      accepted++;
    }

    return { accepted, rejected, deleted };
  }

  function hasValidSession(bindingId, origin, requiredCookies = []) {
    const key = partKey(bindingId, origin);
    const partition = partitions.get(key);
    if (!partition || partition.pending) return false;
    const t = now();
    if (t >= partition.sessionExpiresAt) {
      evictPartition(bindingId, origin);
      return false;
    }
    purgeExpiredInPartition(partition, t);
    if (partition.cookies.size === 0) return false;
    for (const reqName of requiredCookies) {
      let found = false;
      for (const c of partition.cookies.values()) {
        if (c.name === reqName && c.value.length > 0) {
          found = true;
          break;
        }
      }
      if (!found) return false;
    }
    return true;
  }

  function getCookieHeader(bindingId, origin, reqPathname, { includePending = false } = {}) {
    const key = partKey(bindingId, origin);
    const partition = partitions.get(key);
    if (!partition || (!includePending && partition.pending)) return null;
    const t = now();
    if (t >= partition.sessionExpiresAt) {
      evictPartition(bindingId, origin, { includePending: true });
      return null;
    }
    purgeExpiredInPartition(partition, t);
    const matching = [];
    for (const c of partition.cookies.values()) {
      if (pathMatches(reqPathname, c.path)) matching.push(c);
    }
    if (matching.length === 0) return null;
    matching.sort((a, b) => (b.path.length - a.path.length) || (a.createdSeq - b.createdSeq));
    const header = matching.map((c) => `${c.name}=${c.value}`).join('; ');
    if (Buffer.byteLength(header, 'utf8') > MAX_COOKIE_HEADER_BYTES) {
      throw Object.assign(
        new Error(`Serialized Cookie header exceeds ${MAX_COOKIE_HEADER_BYTES} bytes`),
        { status: 502, code: 'cookie_header_too_large' },
      );
    }
    return header;
  }

  function getPartitionSecrets(bindingId, origin) {
    const partition = partitions.get(partKey(bindingId, origin));
    if (!partition) return [];
    const t = now();
    if (t >= partition.sessionExpiresAt) {
      evictPartition(bindingId, origin, { includePending: true });
      return [];
    }
    purgeExpiredInPartition(partition, t);
    return collectPartitionSecrets(partition);
  }

  function getAllActiveSecrets() {
    const t = now();
    const out = new Set();
    for (const [key, partition] of partitions.entries()) {
      if (t >= partition.sessionExpiresAt) {
        retire(collectPartitionSecrets(partition));
        partitions.delete(key);
        continue;
      }
      purgeExpiredInPartition(partition, t);
      for (const s of collectPartitionSecrets(partition)) out.add(s);
    }
    return Array.from(out);
  }

  function getPartitionMeta(bindingId, origin, { includePending = false } = {}) {
    const partition = partitions.get(partKey(bindingId, origin));
    if (!partition || (!includePending && partition.pending)) return null;
    const t = now();
    if (t >= partition.sessionExpiresAt) {
      evictPartition(bindingId, origin, { includePending: true });
      return null;
    }
    purgeExpiredInPartition(partition, t);
    return {
      cookieCount: partition.cookies.size,
      originSource: partition.originSource,
      sessionExpiresAt: partition.sessionExpiresAt,
      generation: partition.generation,
      hasNonEmptyCookie(name) {
        for (const c of partition.cookies.values()) {
          if (c.name === name && c.value.length > 0) return true;
        }
        return false;
      },
      hasStrongCookie() {
        for (const c of partition.cookies.values()) {
          if (Buffer.byteLength(c.value, 'utf8') >= 8) return true;
        }
        return false;
      },
    };
  }

  // With reqPathname, returns the value of the first `name` cookie that getCookieHeader() would send for that path.
  function getCookieValue(bindingId, origin, name, reqPathname = null, { includePending = false } = {}) {
    const partition = partitions.get(partKey(bindingId, origin));
    if (!partition || (!includePending && partition.pending)) return null;
    const t = now();
    if (t >= partition.sessionExpiresAt) {
      evictPartition(bindingId, origin, { includePending: true });
      return null;
    }
    purgeExpiredInPartition(partition, t);
    let best = null;
    for (const c of partition.cookies.values()) {
      if (c.name !== name) continue;
      if (reqPathname !== null) {
        if (!pathMatches(reqPathname, c.path)) continue;
        if (!best || c.path.length > best.path.length || (c.path.length === best.path.length && c.createdSeq < best.createdSeq)) best = c;
      } else if (c.value.length > 0 && (!best || c.createdSeq > best.createdSeq)) {
        best = c;
      }
    }
    return best && best.value.length > 0 ? best.value : null;
  }

  function evictExpired() {
    const t = now();
    for (const [key, partition] of partitions.entries()) {
      if (t >= partition.sessionExpiresAt) {
        retire(collectPartitionSecrets(partition));
        partitions.delete(key);
      } else {
        purgeExpiredInPartition(partition, t);
      }
    }
  }

  return {
    initSession,
    setSessionPending,
    addLoginTokens,
    ingestSetCookies,
    hasValidSession,
    getCookieHeader,
    getPartitionSecrets,
    getAllActiveSecrets,
    getPartitionMeta,
    getCookieValue,
    evictPartition,
    evictExpired,
  };
}
