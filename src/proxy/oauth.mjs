import crypto from 'node:crypto';
import { formUrlEncodeComponent } from '../shared/runtime.mjs';
import { extractMimeEssence, sanitizeDisplayText } from './confirm.mjs';
import { buildRedactionPatterns, scrubString } from './forward.mjs';
import { assertCanonicalHttpsEndpointUrl, assertCanonicalIssuerUrl } from './router.mjs';
import { VaultError } from './vault-error.mjs';

export const OAUTH_ENDPOINT_TIMEOUT_MS = 15_000;
export const MAX_OAUTH_RESPONSE_BYTES = 64 * 1024;
export const MAX_PENDING_OAUTH_SESSIONS = 4;
export const PKCE_SESSION_TTL_MS = 120_000;
export const MAX_DEVICE_EXPIRES_IN_SECONDS = 900;
export const MIN_DEVICE_INTERVAL_SECONDS = 5;
export const MAX_DEVICE_INTERVAL_SECONDS = 60;
export const MAX_DEVICE_SLOW_DOWN_INTERVAL_SECONDS = 120;

const DUPLICATE_CHECK_PARAMS = ['code', 'state', 'iss', 'error', 'error_description'];
const ANSI_OSC_RE = /\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)/g;
const ANSI_CSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]/g;
const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

export class OAuthError extends VaultError {}

export { formUrlEncodeComponent };

/**
 * Strip ANSI escape sequences and control characters from untrusted display text (e.g. user_code).
 */
export function sanitizeOAuthDisplayText(raw, maxLen = 128) {
  const stripped = String(raw ?? '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '');
  return sanitizeDisplayText(stripped, maxLen);
}

/**
 * Constant-time equality verification for per-daemon login.token proof-of-filesystem strings.
 */
export function verifyLoginToken(expectedTokenBuf, providedToken) {
  if (
    !Buffer.isBuffer(expectedTokenBuf) ||
    expectedTokenBuf.length === 0 ||
    typeof providedToken !== 'string' ||
    providedToken.length === 0
  ) {
    return false;
  }
  const providedBuf = Buffer.from(providedToken, 'utf8');
  if (providedBuf.length !== expectedTokenBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedTokenBuf);
}

/**
 * Return all unique canonical https:// origins required to be authorized in vault metadata for a binding.
 */
export function getRequiredOriginsForBinding(binding) {
  if (binding?.auth?.type !== 'oauth') return [binding.origin];
  const origins = [binding.origin, new URL(binding.auth.tokenUrl).origin];
  if (binding.auth.deviceAuthorizationUrl) {
    origins.push(new URL(binding.auth.deviceAuthorizationUrl).origin);
  }
  return Array.from(new Set(origins));
}

/**
 * Construct token/device endpoint client authentication headers and form parameters per RFC 6749 §2.3.1.
 */
export function buildClientAuthHeadersAndParams({ clientId, clientSecret = null, tokenEndpointAuthMethod = 'none' }) {
  const headers = Object.create(null);
  const params = [];
  if (tokenEndpointAuthMethod === 'client_secret_basic') {
    const encoded = `${formUrlEncodeComponent(clientId)}:${formUrlEncodeComponent(clientSecret ?? '')}`;
    headers.authorization = `Basic ${Buffer.from(encoded, 'utf8').toString('base64')}`;
  } else if (tokenEndpointAuthMethod === 'client_secret_post') {
    params.push(['client_id', clientId], ['client_secret', clientSecret ?? '']);
  } else {
    params.push(['client_id', clientId]);
  }
  return { headers, params };
}

/**
 * Validate and normalize an OAuth 2.0/2.1 token response into the versioned vault envelope.
 */
export function parseAndValidateTokenResponse(data, { previousRefreshToken = null, nowMs = Date.now() } = {}) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new OAuthError('oauth_invalid_token_response', 'OAuth token endpoint returned malformed payload', 502);
  }
  if (typeof data.access_token !== 'string' || Buffer.byteLength(data.access_token, 'utf8') < 8) {
    throw new OAuthError('oauth_invalid_token_response', 'OAuth token response missing valid access_token (>= 8 bytes)', 502);
  }
  if (typeof data.token_type !== 'string' || data.token_type.trim().toLowerCase() !== 'bearer') {
    throw new OAuthError(
      'oauth_unsupported_token_type',
      `Unsupported OAuth token_type: ${sanitizeOAuthDisplayText(data.token_type, 32)}`,
      502,
    );
  }

  let expiresAt = null;
  if (data.expires_in !== undefined && data.expires_in !== null) {
    if (
      typeof data.expires_in !== 'number' ||
      !Number.isFinite(data.expires_in) ||
      data.expires_in <= 0 ||
      data.expires_in > 315_360_000
    ) {
      throw new OAuthError('oauth_invalid_token_response', 'OAuth token response contained invalid expires_in', 502);
    }
    expiresAt = nowMs + Math.round(data.expires_in * 1000);
  }

  let refreshToken = previousRefreshToken ?? null;
  if (data.refresh_token !== undefined && data.refresh_token !== null) {
    if (typeof data.refresh_token !== 'string' || Buffer.byteLength(data.refresh_token, 'utf8') < 8) {
      throw new OAuthError('oauth_invalid_token_response', 'OAuth token response contained invalid refresh_token (< 8 bytes)', 502);
    }
    refreshToken = data.refresh_token;
  }

  return {
    v: 1,
    access_token: data.access_token,
    refresh_token: refreshToken,
    token_type: 'Bearer',
    expires_at: expiresAt,
    issued_at: nowMs,
    scope: typeof data.scope === 'string' ? data.scope : null,
  };
}

/**
 * POST form-urlencoded to an OAuth JSON endpoint with redirect:manual, 15s timeout, 64 KiB cap, and scrubbing.
 */
export async function fetchOAuthJsonEndpoint(
  url,
  {
    formParams = [],
    headers = {},
    fetchImpl = fetch,
    timeoutMs = OAUTH_ENDPOINT_TIMEOUT_MS,
    maxBytes = MAX_OAUTH_RESPONSE_BYTES,
    secretsToScrub = [],
  } = {},
) {
  const { strings: scrubPatterns } = buildRedactionPatterns(secretsToScrub);
  const scrub = (s) => scrubString(String(s ?? ''), scrubPatterns);
  const body = new URLSearchParams(formParams).toString();

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  timer.unref?.();

  let res;
  try {
    res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        ...headers,
      },
      body,
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    if (timedOut) {
      throw new OAuthError('oauth_endpoint_timeout', `OAuth endpoint timed out after ${timeoutMs}ms`, 504);
    }
    const rawCauseCode = err?.cause?.code || err?.cause?.errors?.[0]?.code;
    const baseMsg = scrub(err?.message || 'OAuth endpoint request failed');
    const msg = rawCauseCode ? `${baseMsg} (${scrub(rawCauseCode)})` : baseMsg;
    throw new OAuthError('oauth_endpoint_error', msg, 502);
  }

  try {
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {});
      throw new OAuthError('oauth_redirect_denied', `OAuth endpoint attempted disallowed ${res.status} redirect`, 502);
    }

    let rawBuf = Buffer.alloc(0);
    if (res.body) {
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
            throw new OAuthError('oauth_response_too_large', `OAuth endpoint response exceeds ${maxBytes} bytes`, 502);
          }
          chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
        }
      } finally {
        reader.releaseLock();
      }
      rawBuf = total === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, total);
    }

    const mime = extractMimeEssence(res.headers.get('content-type'));
    if (mime !== 'application/json') {
      throw new OAuthError('oauth_invalid_json', `OAuth endpoint returned unsupported content-type: ${mime || 'missing'}`, 502);
    }

    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(rawBuf);
    } catch {
      throw new OAuthError('oauth_invalid_json', 'OAuth endpoint returned invalid UTF-8 payload', 502);
    }

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new OAuthError('oauth_invalid_json', 'OAuth endpoint returned invalid JSON payload', 502);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new OAuthError('oauth_invalid_json', 'OAuth endpoint must return a JSON object', 502);
    }

    return { status: res.status, data: parsed, scrub };
  } catch (err) {
    if (err instanceof OAuthError) throw err;
    if (timedOut) {
      throw new OAuthError('oauth_endpoint_timeout', `OAuth endpoint timed out after ${timeoutMs}ms`, 504);
    }
    throw new OAuthError('oauth_endpoint_error', scrub(err?.message || 'OAuth endpoint response failed'), 502);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Create the daemon-side OAuth 2.1 PKCE and Device Grant session coordinator.
 */
export function createOAuthManager({
  state,
  vaultResolver,
  fetchImpl = fetch,
  now = () => Date.now(),
  audit = null,
  onReauthenticated = null,
}) {
  const pendingSessions = new Map();

  function cleanupExpiredSessions() {
    const t = now();
    for (const [sid, session] of pendingSessions.entries()) {
      if (t >= session.expiresAt) pendingSessions.delete(sid);
    }
  }

  function evictBindingSessions(bindingId) {
    for (const [sid, session] of pendingSessions.entries()) {
      if (session.bindingId === bindingId) pendingSessions.delete(sid);
    }
  }

  function requireOAuthBinding(bindingId) {
    if (typeof bindingId !== 'string' || !bindingId || !Object.hasOwn(state.bindings, bindingId)) {
      throw new OAuthError('unknown_binding', `Binding "${String(bindingId ?? '')}" not found`, 404, 'Check configured bindings with: sap doctor');
    }
    const binding = state.bindings[bindingId];
    if (binding.auth?.type !== 'oauth') {
      throw new OAuthError('oauth_not_configured', `Binding "${bindingId}" does not use auth.type "oauth"`, 400);
    }
    return binding;
  }

  function assertSessionCapacity(bindingId) {
    cleanupExpiredSessions();
    evictBindingSessions(bindingId);
    if (pendingSessions.size >= MAX_PENDING_OAUTH_SESSIONS) {
      throw new OAuthError('oauth_too_many_sessions', `Too many pending OAuth login sessions (limit ${MAX_PENDING_OAUTH_SESSIONS})`, 429);
    }
  }

  function finalizeLogin(binding, bundle, stored, flow, grantType) {
    if (stored.wasAuthenticated && typeof onReauthenticated === 'function') {
      Promise.resolve()
        .then(() => onReauthenticated({ bindingId: binding.id, origin: binding.origin, flow }))
        .catch(() => {});
    }
    if (typeof audit === 'function') {
      audit({
        bindingId: binding.id,
        origin: binding.origin,
        method: 'POST',
        pathname: flow === 'pkce' ? '/__oauth/pkce/complete' : '/__oauth/device/poll',
        queryKeys: [],
        status: 200,
        decision: 'allow',
        oauth: { event: 'login', flow, grantType },
      });
    }
    return {
      ok: true,
      bindingId: binding.id,
      origin: binding.origin,
      provider: binding.secret.provider,
      originSource: stored.originSource,
      flow,
      expiresAt: bundle.expires_at,
      hasRefreshToken: Boolean(bundle.refresh_token),
    };
  }

  async function initFlow({ bindingId, mode = 'auto', headless = false }) {
    const binding = requireOAuthBinding(bindingId);
    if (mode !== 'auto' && mode !== 'pkce' && mode !== 'device') {
      throw new OAuthError('invalid_request', `Unsupported OAuth login mode: ${String(mode)}`, 400);
    }

    let flow;
    if (mode === 'pkce') {
      if (!binding.auth.authorizationUrl) {
        throw new OAuthError('oauth_pkce_not_configured', `Binding "${binding.id}" does not configure authorizationUrl for PKCE`, 400);
      }
      flow = 'pkce';
    } else if (mode === 'device') {
      if (!binding.auth.deviceAuthorizationUrl) {
        throw new OAuthError('oauth_device_grant_not_configured', `Binding "${binding.id}" does not configure deviceAuthorizationUrl`, 400);
      }
      flow = 'device';
    } else if (!binding.auth.authorizationUrl) {
      flow = 'device';
    } else if (headless === true && binding.auth.deviceAuthorizationUrl) {
      flow = 'device';
    } else {
      flow = 'pkce';
    }

    // Live preflight bypasses negativeCache so remediated items work immediately.
    const preflight = await vaultResolver.preflightOAuthBinding(binding);

    if (flow === 'pkce') {
      return {
        ok: true,
        flow: 'pkce',
        bindingId: binding.id,
        origin: binding.origin,
        callbackPort: binding.auth.callbackPort,
        callbackPath: binding.auth.callbackPath,
      };
    }

    const { headers, params } = buildClientAuthHeadersAndParams({
      clientId: binding.auth.clientId,
      clientSecret: preflight.clientSecret,
      tokenEndpointAuthMethod: binding.auth.tokenEndpointAuthMethod,
    });
    if (binding.auth.scopes.length > 0) {
      params.push(['scope', binding.auth.scopes.join(' ')]);
    }

    const res = await fetchOAuthJsonEndpoint(binding.auth.deviceAuthorizationUrl, {
      formParams: params,
      headers,
      fetchImpl,
      secretsToScrub: preflight.secrets,
    });
    if (res.status !== 200) {
      const detail = sanitizeOAuthDisplayText(res.scrub(res.data.error_description || res.data.error || `HTTP ${res.status}`), 256);
      throw new OAuthError('oauth_device_authorization_failed', `Device authorization failed: ${detail}`, 502);
    }

    const { data } = res;
    if (typeof data.device_code !== 'string' || !data.device_code || Buffer.byteLength(data.device_code, 'utf8') > 4096) {
      throw new OAuthError('oauth_invalid_response', 'Device authorization response missing valid device_code', 502);
    }
    if (typeof data.user_code !== 'string' || !data.user_code || data.user_code.length > 128) {
      throw new OAuthError('oauth_invalid_response', 'Device authorization response missing valid user_code', 502);
    }
    const userCode = sanitizeOAuthDisplayText(data.user_code, 128);
    if (!userCode) {
      throw new OAuthError('oauth_invalid_response', 'Device authorization response contained empty user_code after sanitization', 502);
    }

    let verificationUri;
    try {
      verificationUri = assertCanonicalHttpsEndpointUrl(data.verification_uri, 'verification_uri');
    } catch (err) {
      throw new OAuthError('oauth_invalid_response', err.message, 502);
    }

    let verificationUriComplete = null;
    if (typeof data.verification_uri_complete === 'string' && data.verification_uri_complete) {
      try {
        const candidate = assertCanonicalHttpsEndpointUrl(data.verification_uri_complete, 'verification_uri_complete');
        if (new URL(candidate).origin === new URL(verificationUri).origin) {
          verificationUriComplete = candidate;
        }
      } catch {
        verificationUriComplete = null;
      }
    }

    const expiresIn = typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 0
      ? Math.max(1, Math.min(Math.floor(data.expires_in), MAX_DEVICE_EXPIRES_IN_SECONDS))
      : 600;
    const interval = typeof data.interval === 'number' && Number.isFinite(data.interval)
      ? Math.max(MIN_DEVICE_INTERVAL_SECONDS, Math.min(MAX_DEVICE_INTERVAL_SECONDS, Math.floor(data.interval)))
      : MIN_DEVICE_INTERVAL_SECONDS;

    assertSessionCapacity(binding.id);
    const sessionId = crypto.randomBytes(16).toString('hex');
    const t = now();
    pendingSessions.set(sessionId, {
      sessionId,
      flow: 'device',
      bindingId: binding.id,
      deviceCode: data.device_code,
      interval,
      inFlight: false,
      nextPollAt: t + interval * 1000,
      expiresAt: t + expiresIn * 1000,
    });

    return {
      ok: true,
      flow: 'device',
      sessionId,
      bindingId: binding.id,
      origin: binding.origin,
      verificationUri,
      verificationUriComplete,
      userCode,
      expiresIn,
      interval,
    };
  }

  async function startPkce({ bindingId, port }) {
    const binding = requireOAuthBinding(bindingId);
    if (!binding.auth.authorizationUrl) {
      throw new OAuthError('oauth_pkce_not_configured', `Binding "${binding.id}" does not configure authorizationUrl for PKCE`, 400);
    }
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      throw new OAuthError('invalid_callback_port', `Callback port must be an integer between 1024 and 65535`, 400);
    }
    if (binding.auth.callbackPort !== 0 && port !== binding.auth.callbackPort) {
      throw new OAuthError('invalid_callback_port', `Callback port ${port} does not match configured callbackPort ${binding.auth.callbackPort}`, 400);
    }

    assertSessionCapacity(binding.id);
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stateToken = crypto.randomBytes(32).toString('base64url');
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    const redirectUri = `http://127.0.0.1:${port}${binding.auth.callbackPath}`;

    const authU = new URL(binding.auth.authorizationUrl);
    authU.searchParams.set('response_type', 'code');
    authU.searchParams.set('client_id', binding.auth.clientId);
    authU.searchParams.set('redirect_uri', redirectUri);
    authU.searchParams.set('state', stateToken);
    authU.searchParams.set('code_challenge', codeChallenge);
    authU.searchParams.set('code_challenge_method', 'S256');
    if (binding.auth.scopes.length > 0) {
      authU.searchParams.set('scope', binding.auth.scopes.join(' '));
    }

    pendingSessions.set(sessionId, {
      sessionId,
      flow: 'pkce',
      bindingId: binding.id,
      state: stateToken,
      codeVerifier,
      redirectUri,
      expiresAt: now() + PKCE_SESSION_TTL_MS,
    });

    return {
      ok: true,
      sessionId,
      state: stateToken,
      authorizationUrl: authU.toString(),
      redirectUri,
      expiresIn: 120,
    };
  }

  async function completePkce({ sessionId, callbackQuery }) {
    if (typeof sessionId !== 'string' || !sessionId || typeof callbackQuery !== 'string') {
      throw new OAuthError('invalid_request', 'sessionId and callbackQuery strings are required', 400);
    }
    const session = pendingSessions.get(sessionId);
    if (!session || session.flow !== 'pkce') {
      throw new OAuthError('oauth_session_not_found', 'OAuth PKCE session not found or already consumed', 404);
    }
    // Synchronously delete before any await to guarantee single-use consumption.
    pendingSessions.delete(sessionId);
    if (now() >= session.expiresAt) {
      throw new OAuthError('oauth_login_timeout', 'OAuth PKCE session expired', 408);
    }

    const binding = requireOAuthBinding(session.bindingId);
    const params = new URLSearchParams(callbackQuery);
    for (const k of DUPLICATE_CHECK_PARAMS) {
      if (params.getAll(k).length > 1) {
        throw new OAuthError('oauth_duplicate_parameter', `Duplicate OAuth callback parameter: ${k}`, 400);
      }
    }

    const providedState = params.get('state');
    const a = Buffer.from(providedState ?? '', 'utf8');
    const b = Buffer.from(session.state, 'utf8');
    if (providedState === null || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new OAuthError('oauth_state_mismatch', 'OAuth state parameter missing or invalid', 400);
    }

    const iss = params.get('iss');
    if (binding.auth.issuer) {
      if (iss === null) {
        throw new OAuthError('oauth_missing_issuer', 'OAuth callback missing required iss parameter (RFC 9207)', 400);
      }
      if (iss !== binding.auth.issuer) {
        throw new OAuthError('oauth_issuer_mismatch', 'OAuth callback iss parameter does not match configured issuer', 400);
      }
    } else if (iss !== null) {
      let issUrl;
      try {
        assertCanonicalIssuerUrl(iss, 'iss');
        issUrl = new URL(iss);
      } catch {
        throw new OAuthError('oauth_unexpected_issuer', 'OAuth callback contained malformed iss parameter', 400);
      }
      if (issUrl.origin !== new URL(binding.auth.authorizationUrl).origin) {
        throw new OAuthError('oauth_unexpected_issuer', 'OAuth callback iss origin does not match authorizationUrl origin', 400);
      }
    }

    const errParam = params.get('error');
    if (errParam !== null) {
      if (errParam === 'access_denied') {
        throw new OAuthError('oauth_authorization_denied', 'OAuth authorization was denied by the user', 403);
      }
      throw new OAuthError('oauth_upstream_error', `OAuth authorization error: ${sanitizeOAuthDisplayText(errParam, 64)}`, 502);
    }

    const code = params.get('code');
    if (!code) {
      throw new OAuthError('oauth_missing_code', 'OAuth callback missing authorization code', 400);
    }

    const preflight = await vaultResolver.preflightOAuthBinding(binding);
    const { headers, params: authParams } = buildClientAuthHeadersAndParams({
      clientId: binding.auth.clientId,
      clientSecret: preflight.clientSecret,
      tokenEndpointAuthMethod: binding.auth.tokenEndpointAuthMethod,
    });
    const formParams = [
      ['grant_type', 'authorization_code'],
      ['code', code],
      ['redirect_uri', session.redirectUri],
      ['code_verifier', session.codeVerifier],
      ...authParams,
    ];

    const res = await fetchOAuthJsonEndpoint(binding.auth.tokenUrl, {
      formParams,
      headers,
      fetchImpl,
      secretsToScrub: [...preflight.secrets, session.codeVerifier, code],
    });
    if (res.status !== 200) {
      const detail = sanitizeOAuthDisplayText(res.scrub(res.data.error_description || res.data.error || `HTTP ${res.status}`), 256);
      throw new OAuthError('oauth_token_exchange_failed', `OAuth token exchange failed: ${detail}`, 502);
    }

    const bundle = parseAndValidateTokenResponse(res.data, { nowMs: now() });
    const stored = await vaultResolver.storeOAuthTokens(binding, bundle);
    return finalizeLogin(binding, bundle, stored, 'pkce', 'authorization_code');
  }

  async function pollDevice({ sessionId }) {
    if (typeof sessionId !== 'string' || !sessionId) {
      throw new OAuthError('invalid_request', 'sessionId string is required', 400);
    }
    const session = pendingSessions.get(sessionId);
    if (!session || session.flow !== 'device') {
      throw new OAuthError('oauth_session_not_found', 'OAuth device session not found or already consumed', 404);
    }

    const t = now();
    if (t >= session.expiresAt) {
      pendingSessions.delete(sessionId);
      throw new OAuthError('oauth_device_code_expired', 'Device authorization code expired; re-run sap login', 408);
    }
    if (session.inFlight) {
      return {
        ok: true,
        status: 'pending',
        interval: session.interval,
        retryAfterMs: session.interval * 1000,
      };
    }
    if (t < session.nextPollAt) {
      return {
        ok: true,
        status: 'pending',
        interval: session.interval,
        retryAfterMs: session.nextPollAt - t,
      };
    }

    // Reserve next poll slot and mark inFlight before await to prevent overlapping polls.
    session.inFlight = true;
    session.nextPollAt = t + session.interval * 1000;
    try {
      const binding = requireOAuthBinding(session.bindingId);
      const preflight = await vaultResolver.preflightOAuthBinding(binding);
      const { headers, params: authParams } = buildClientAuthHeadersAndParams({
        clientId: binding.auth.clientId,
        clientSecret: preflight.clientSecret,
        tokenEndpointAuthMethod: binding.auth.tokenEndpointAuthMethod,
      });
      const formParams = [
        ['grant_type', DEVICE_GRANT_TYPE],
        ['device_code', session.deviceCode],
        ...authParams,
      ];

      const res = await fetchOAuthJsonEndpoint(binding.auth.tokenUrl, {
        formParams,
        headers,
        fetchImpl,
        secretsToScrub: [...preflight.secrets, session.deviceCode],
      });

      if (res.status !== 200) {
        const errCode = typeof res.data.error === 'string' ? res.data.error : '';
        if (errCode === 'authorization_pending') {
          session.nextPollAt = now() + session.interval * 1000;
          return {
            ok: true,
            status: 'pending',
            interval: session.interval,
            retryAfterMs: session.interval * 1000,
          };
        }
        if (errCode === 'slow_down') {
          session.interval = Math.min(session.interval + 5, MAX_DEVICE_SLOW_DOWN_INTERVAL_SECONDS);
          session.nextPollAt = now() + session.interval * 1000;
          return {
            ok: true,
            status: 'pending',
            interval: session.interval,
            retryAfterMs: session.interval * 1000,
          };
        }
        pendingSessions.delete(sessionId);
        if (errCode === 'access_denied') {
          throw new OAuthError('oauth_authorization_denied', 'Device authorization was denied by the user', 403);
        }
        if (errCode === 'expired_token') {
          throw new OAuthError('oauth_device_code_expired', 'Device authorization code expired; re-run sap login', 408);
        }
        const detail = sanitizeOAuthDisplayText(res.scrub(res.data.error_description || errCode || `HTTP ${res.status}`), 256);
        throw new OAuthError('oauth_token_exchange_failed', `Device token polling failed: ${detail}`, 502);
      }

      pendingSessions.delete(sessionId);
      const bundle = parseAndValidateTokenResponse(res.data, { nowMs: now() });
      const stored = await vaultResolver.storeOAuthTokens(binding, bundle);
      return {
        status: 'authenticated',
        ...finalizeLogin(binding, bundle, stored, 'device', DEVICE_GRANT_TYPE),
      };
    } finally {
      session.inFlight = false;
    }
  }

  function cancelSession({ sessionId }) {
    if (typeof sessionId === 'string' && sessionId) {
      pendingSessions.delete(sessionId);
    }
    return { ok: true };
  }

  return {
    initFlow,
    startPkce,
    completePkce,
    pollDevice,
    cancelSession,
    getPendingCount: () => {
      cleanupExpiredSessions();
      return pendingSessions.size;
    },
    evictExpired: cleanupExpiredSessions,
    shutdown: () => pendingSessions.clear(),
  };
}
