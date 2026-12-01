import {
  extractLoginResponseTokens,
  extractRawSetCookieSecrets,
} from './cookies.mjs';
import { buildRedactionPatterns, scrubString } from './forward.mjs';
import { VaultError } from './vault-error.mjs';
import {
  EVICT_401_WINDOW_MS,
  MAX_COOKIE_LOGIN_RESPONSE_BYTES,
  MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN,
  NEGATIVE_CACHE_MS,
  extractFieldValue,
  readCappedBody,
  verifyBindingOrigins,
} from './vault-items.mjs';

// ctx carries the resolver's shared state and primitives by reference (Maps are never copied).
export function createCookieCredentialFlow(ctx) {
  const {
    now,
    fetchImpl,
    strictRoot,
    cookieLoginTimeoutMs,
    emitAudit,
    cookieJar,
    negativeCache,
    lastCookie401Retry,
    retireSecrets,
    getValidatedLockKeys,
    runProviderOp,
    withCookieSessionLock,
  } = ctx;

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

  // A healthy session newer than the one that received a 401 (e.g. a concurrent re-login) is reused, never evicted.
  function hasReplacementSession(binding, failedGeneration) {
    if (failedGeneration === undefined || failedGeneration === null) return false;
    const meta = cookieJar.getPartitionMeta(binding.id, binding.origin);
    return (
      meta !== null &&
      meta.generation !== failedGeneration &&
      cookieJar.hasValidSession(binding.id, binding.origin, binding.auth.login.requiredCookies)
    );
  }

  /**
   * `failedGeneration`: the partition generation that received the 401. With `force`, re-login happens only while
   * the current session is still that one (checked again inside the session lock); a replacement is reused.
   */
  async function resolveCookieCredentials(binding, { force = false, notify = true, failedGeneration = undefined } = {}) {
    const t = now();
    const cacheKey = binding.id;
    const login = binding.auth.login;

    if (force && hasReplacementSession(binding, failedGeneration)) return buildCookieCred(binding);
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
        if (force && hasReplacementSession(binding, failedGeneration)) {
          return buildCookieCred(binding);
        } else if (force) {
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

  function evictCookiePartition(bindingId, origin, { expectedGeneration } = {}) {
    if (expectedGeneration !== undefined) {
      const meta = cookieJar.getPartitionMeta(bindingId, origin);
      if (!meta || meta.generation !== expectedGeneration) return false;
    }
    return cookieJar.evictPartition(bindingId, origin);
  }

  function claimCookie401Retry(bindingId) {
    const t = now();
    const last = lastCookie401Retry.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    lastCookie401Retry.set(bindingId, t);
    return true;
  }

  return {
    resolveCookieCredentials,
    verifyCookieBinding,
    evictCookiePartition,
    hasReplacementCookieSession: hasReplacementSession,
    claimCookie401Retry,
  };
}
