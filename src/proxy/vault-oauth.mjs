import {
  buildClientAuthHeadersAndParams,
  fetchOAuthJsonEndpoint,
  parseAndValidateTokenResponse,
  sanitizeOAuthDisplayText,
} from './oauth.mjs';
import { VaultError } from './vault-error.mjs';
import {
  EVICT_401_WINDOW_MS,
  NEGATIVE_CACHE_MS,
  assertOAuthBundleMatchesConfig,
  assertSecretLength,
  buildOAuthCred,
  buildOAuthSecretsList,
  computePositiveCacheExpiry,
  extractFieldValue,
  extractOptionalOAuthTokenField,
  isTokenDueForRefresh,
  parseStoredOAuthBundle,
  serializeOAuthBundle,
  stampOAuthBundle,
  verifyBindingOrigins,
} from './vault-items.mjs';

// ctx carries the resolver's shared state and primitives by reference (Maps are never copied).
export function createOAuthCredentialFlow(ctx) {
  const {
    now,
    fetchImpl,
    strictRoot,
    emitAudit,
    positiveCache,
    negativeCache,
    loginRequired,
    unpersistedRotatedTokens,
    lastOAuth401Retry,
    rejectedOAuthTokens,
    retireSecrets,
    evictPositiveCache,
    getValidatedLockKeys,
    registerSlotBinding,
    invalidateSlotCaches,
    runProviderOp,
    withOAuthRefreshLock,
  } = ctx;

  async function flushUnpersistedEntry(binding, tokenSlotKey, provider, pending, { notify = true } = {}) {
    try {
      await runProviderOp(binding, { notify }, ({ executor, signal }) =>
        provider.writeItem(
          binding.secret,
          { fields: { [binding.auth.tokenField]: serializeOAuthBundle(pending.bundle) } },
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
      loginRequired.delete(cacheKey);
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
      const resolved = await withOAuthRefreshLock(itemKey, async () => {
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
        assertOAuthBundleMatchesConfig(bundle, binding, originSource);
        const curNow = now();
        const rejectedToken = rejectedOAuthTokens.get(cacheKey) ?? null;
        if (rejectedToken !== null && bundle.access_token !== rejectedToken) {
          rejectedOAuthTokens.delete(cacheKey);
        }
        const effectiveForceRefresh = forceRefreshAccessToken ?? rejectedToken;
        const needsRefresh =
          isTokenDueForRefresh(bundle, curNow) ||
          (effectiveForceRefresh !== null && bundle.access_token === effectiveForceRefresh);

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

        const nextBundle = stampOAuthBundle(
          parseAndValidateTokenResponse(res.data, { previousRefreshToken: bundle.refresh_token, nowMs: now() }),
          binding,
        );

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
              { fields: { [binding.auth.tokenField]: serializeOAuthBundle(nextBundle) } },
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
      loginRequired.delete(cacheKey);
      return resolved;
    } catch (err) {
      const vErr = err instanceof VaultError ? err : new VaultError('vault_error', err.message, 502);
      negativeCache.set(cacheKey, { error: vErr, expiresAt: now() + NEGATIVE_CACHE_MS });
      if (vErr.code === 'auth_required') loginRequired.set(cacheKey, vErr);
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
    assertOAuthBundleMatchesConfig(bundle, binding, originSource);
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
  async function storeOAuthTokens(binding, freshBundle) {
    const bundle = stampOAuthBundle(freshBundle, binding);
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
          { fields: { [binding.auth.tokenField]: serializeOAuthBundle(bundle) } },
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

  function claimOAuth401Retry(bindingId) {
    const t = now();
    const last = lastOAuth401Retry.get(bindingId);
    if (last !== undefined && t - last < EVICT_401_WINDOW_MS) return false;
    lastOAuth401Retry.set(bindingId, t);
    return true;
  }

  function markOAuthAccessTokenRejected(bindingId, accessToken) {
    if (typeof bindingId !== 'string' || typeof accessToken !== 'string' || !accessToken) return;
    rejectedOAuthTokens.set(bindingId, accessToken);
  }

  return {
    resolveOAuthCredentials,
    preflightOAuthBinding,
    verifyOAuthBinding,
    storeOAuthTokens,
    claimOAuth401Retry,
    markOAuthAccessTokenRejected,
  };
}
