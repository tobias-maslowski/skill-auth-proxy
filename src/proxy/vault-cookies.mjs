import {
  extractLoginResponseTokens,
  extractRawSetCookieSecrets,
} from './cookies.mjs';
import { buildRedactionPatterns, scrubString } from './forward.mjs';
import { VaultError } from './vault-error.mjs';
import { TotpSeedError, parseTotpSeed, totpCode } from './totp.mjs';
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
      generation: meta?.generation ?? null,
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

  // Reads a `then` step's vault fields and TOTP seeds; seeds and strong values join the scrubbed secrets.
  function readLoginStepInputs(vaultItem, step, vaultSecrets) {
    const fields = Object.create(null);
    for (const [payloadKey, vaultField] of Object.entries(step.fields)) {
      const val = extractFieldValue(vaultItem, vaultField);
      fields[payloadKey] = val;
      if (Buffer.byteLength(val, 'utf8') >= 8) vaultSecrets.push(val);
    }
    const seeds = Object.create(null);
    for (const [payloadKey, vaultField] of Object.entries(step.totp ?? {})) {
      const raw = extractFieldValue(vaultItem, vaultField);
      try {
        seeds[payloadKey] = parseTotpSeed(raw);
      } catch (err) {
        if (!(err instanceof TotpSeedError)) throw err;
        throw new VaultError('totp_seed_invalid', `Field "${vaultField}" is not a valid TOTP seed: ${err.message}`, 502);
      }
      vaultSecrets.push(raw);
      // Also scrub the bare base32 secret (both raw param and canonical form), which differ from an otpauth URI or spaced input.
      const bare = /^otpauth:\/\//i.test(raw.trim()) ? new URL(raw.trim()).searchParams.get('secret') : raw;
      if (bare && bare !== raw) vaultSecrets.push(bare);
      const canonical = bare.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
      if (canonical !== raw && canonical !== bare) vaultSecrets.push(canonical);
    }
    return { fields, seeds };
  }

  function locationMatches(location, step) {
    if (!location) return false;
    try {
      const target = new URL(location, step.url);
      return target.origin === new URL(step.url).origin && target.pathname === step.successLocation;
    } catch {
      return false;
    }
  }

  // One login request (the initial POST or a `then` step). Throws a scrubbed VaultError on failure.
  async function performLoginRequest(step, resolvedFields, vaultSecrets, cookieHeader, ttlSeconds, stepLabel = '') {
    const headers = { ...step.headers };
    if (cookieHeader) headers.cookie = cookieHeader;
    let body;
    if (step.method === 'POST') {
      if (step.format === 'form') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        const params = new URLSearchParams();
        for (const [k, v] of Object.entries(step.extraParams)) params.append(k, String(v));
        for (const [k, v] of Object.entries(resolvedFields)) params.append(k, v);
        body = params.toString();
        if (Buffer.byteLength(body, 'utf8') >= 8) vaultSecrets.push(body);
      } else {
        headers['content-type'] = 'application/json; charset=utf-8';
        const payload = {};
        for (const [k, v] of Object.entries(step.extraParams)) payload[k] = v;
        for (const [k, v] of Object.entries(resolvedFields)) payload[k] = v;
        body = JSON.stringify(payload);
      }
    }

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, cookieLoginTimeoutMs);
    timer.unref?.();

    let rawSetCookieSecrets = [];
    try {
      const res = await fetchImpl(step.url, {
        method: step.method,
        headers,
        body,
        redirect: 'manual',
        signal: controller.signal,
      });
      const rawSetCookies = typeof res.headers?.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      rawSetCookieSecrets = extractRawSetCookieSecrets(rawSetCookies);

      if (!step.successStatuses.includes(res.status)) {
        await res.body?.cancel?.().catch(() => {});
        retireSecrets(
          [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
          ttlSeconds,
        );
        const code = res.status === 401 || res.status === 403 ? 'cookie_login_rejected' : 'cookie_login_failed';
        const scrubPats = buildRedactionPatterns([...vaultSecrets, ...rawSetCookieSecrets]);
        const msg = scrubString(`Declarative cookie login${stepLabel} failed with HTTP ${res.status}`, scrubPats.strings);
        throw new VaultError(code, msg, 502, 'Verify vault credentials and login configuration in hosts.json');
      }

      if (step.successLocation !== undefined && !locationMatches(res.headers?.get?.('location'), step)) {
        await res.body?.cancel?.().catch(() => {});
        retireSecrets(
          [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
          ttlSeconds,
        );
        throw new VaultError(
          'cookie_login_rejected',
          `Declarative cookie login${stepLabel} was not accepted (unexpected redirect target)`,
          502,
          'Verify the second-factor code or login configuration in hosts.json.',
        );
      }

      const bodyBuf = await readCappedBody(res, MAX_COOKIE_LOGIN_RESPONSE_BYTES, controller);
      return { res, rawSetCookies, rawSetCookieSecrets, bodyBuf };
    } catch (err) {
      retireSecrets(
        [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
        ttlSeconds,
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
          cookieJar.evictPartition(binding.id, binding.origin, { includePending: true });
        } else if (cookieJar.hasValidSession(binding.id, binding.origin, login.requiredCookies)) {
          return buildCookieCred(binding);
        }
        if (!force) {
          // Callers queued behind a failed login must not each resubmit credentials or a one-time PIN.
          const neg = negativeCache.get(cacheKey);
          if (neg && now() < neg.expiresAt) throw neg.error;
        }

        const keys = getValidatedLockKeys(binding);
        const { provider } = keys;

        // Tier-2 inner lock: authLocks held ONLY around provider.fetchItem().
        const vaultItem = await runProviderOp(binding, { notify }, ({ executor, signal }) =>
          provider.fetchItem(binding.secret, { executor, signal, strictRoot }),
        );
        const originSource = verifyBindingOrigins(vaultItem, binding, provider);
        const { resolvedFields, vaultSecrets } = extractCookieLoginFields(vaultItem, binding);

        // Read every step's vault inputs (and TOTP seeds) up front so all secrets are scrubbed and bad seeds fail before any POST.
        const stepInputs = (login.then ?? []).map((step) => readLoginStepInputs(vaultItem, step, vaultSecrets));
        const initialSeeds = readLoginStepInputs(vaultItem, { fields: {}, totp: login.totp }, vaultSecrets).seeds;
        for (const [k, seed] of Object.entries(initialSeeds)) resolvedFields[k] = totpCode(seed, now());
        const first = await performLoginRequest(login, resolvedFields, vaultSecrets, null, binding.secretTtlSeconds);
        const res = first.res;
        let rawSetCookieSecrets = first.rawSetCookieSecrets;
        const responseBodies = [first.bodyBuf];
        // Register tokens as soon as each response arrives so a later failure keeps them scrubbed.
        const registerResponseTokens = (buf) => {
          for (const tok of extractLoginResponseTokens(buf)) vaultSecrets.push(tok);
        };
        registerResponseTokens(first.bodyBuf);

        const sessionCreatedAt = now();
        const sessionExpiresAt = sessionCreatedAt + binding.secretTtlSeconds * 1000;
        cookieJar.initSession(binding.id, binding.origin, {
          sessionExpiresAt,
          originSource,
          vaultSecrets,
          pending: true,
        });
        cookieJar.ingestSetCookies(binding.id, binding.origin, first.rawSetCookies, {
          reqPathname: new URL(login.url).pathname,
          includePending: true,
        });

        // Follow-up steps (e.g. a second-factor PIN) run on the same session; any failure drops the whole session.
        for (const [i, step] of (login.then ?? []).entries()) {
          try {
            const stepFields = { ...stepInputs[i].fields };
            for (const [k, seed] of Object.entries(stepInputs[i].seeds)) stepFields[k] = totpCode(seed, now());
            const stepPath = new URL(step.url).pathname;
            const cookieHeader = cookieJar.getCookieHeader(binding.id, binding.origin, stepPath, { includePending: true });
            const out = await performLoginRequest(step, stepFields, vaultSecrets, cookieHeader, binding.secretTtlSeconds, ` (then[${i}])`);
            cookieJar.ingestSetCookies(binding.id, binding.origin, out.rawSetCookies, {
              reqPathname: stepPath,
              includePending: true,
            });
            rawSetCookieSecrets = rawSetCookieSecrets.concat(
              out.rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN),
            );
            responseBodies.push(out.bodyBuf);
            registerResponseTokens(out.bodyBuf);
          } catch (err) {
            cookieJar.evictPartition(binding.id, binding.origin, { includePending: true });
            retireSecrets(
              [...vaultSecrets, ...rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN)],
              binding.secretTtlSeconds,
            );
            throw err;
          }
        }

        // Checks below read the partition directly; it is published only after they pass.
        // Retire any raw Set-Cookie secrets that were rejected by attribute validation so they stay scrubbed (capped).
        if (rawSetCookieSecrets.length > 0) {
          const activePartSecrets = new Set(cookieJar.getPartitionSecrets(binding.id, binding.origin));
          const unstored = rawSetCookieSecrets
            .filter((s) => !activePartSecrets.has(s))
            .slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN);
          if (unstored.length > 0) retireSecrets(unstored, binding.secretTtlSeconds);
        }

        const cappedRawSetCookieSecrets = rawSetCookieSecrets.slice(0, MAX_RETIRED_RAW_SET_COOKIES_PER_LOGIN);
        const meta = cookieJar.getPartitionMeta(binding.id, binding.origin, { includePending: true });
        if (!meta || meta.cookieCount === 0) {
          cookieJar.evictPartition(binding.id, binding.origin, { includePending: true });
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
            cookieJar.evictPartition(binding.id, binding.origin, { includePending: true });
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
          cookieJar.evictPartition(binding.id, binding.origin, { includePending: true });
          retireSecrets([...vaultSecrets, ...cappedRawSetCookieSecrets], binding.secretTtlSeconds);
          throw new VaultError(
            'cookie_login_weak_cookie',
            'Declarative cookie login did not yield any session cookie >= 8 bytes',
            502,
            'Verify login credentials and endpoint response (soft-fail 200 detected).',
          );
        }

        cookieJar.setSessionPending(binding.id, binding.origin, false);
        const loginTokens = responseBodies.flatMap((buf) => extractLoginResponseTokens(buf));
        if (loginTokens.length > 0) {
          cookieJar.addLoginTokens(binding.id, binding.origin, loginTokens);
        }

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
    for (const step of [binding.auth.login, ...(binding.auth.login.then ?? [])]) readLoginStepInputs(vaultItem, step, []);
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
