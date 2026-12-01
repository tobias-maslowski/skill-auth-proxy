import { getRequiredOriginsForBinding, OAuthError, verifyLoginToken } from './oauth.mjs';
import { VaultError } from './vault.mjs';
import { resolveBinding } from './router.mjs';
import { assertCanonicalHttpsOrigin, BINDING_ID_RE } from './url-guards.mjs';
import { readRequestBody } from './forward.mjs';
import { sendJson, sendProxyError } from './http-response.mjs';

const READY_PUBLIC_REASONS = Object.freeze({
  auth_required: 'OAuth authentication required for binding "{id}"',
  origin_mismatch: 'The vault item for binding "{id}" is not bound to this origin',
  op_failed: 'The 1Password CLI failed while reading the vault item for binding "{id}"',
  op_not_found: 'The 1Password CLI was not found',
  op_invalid_json: 'The 1Password CLI returned an invalid item for binding "{id}"',
  vault_timeout: 'The secret provider timed out for binding "{id}"',
  secret_missing: 'A required field is missing from the vault item for binding "{id}"',
  secret_too_short: 'A secret in the vault item for binding "{id}" is too short',
  ambiguous_field: 'The vault item for binding "{id}" has duplicate fields',
  unknown_provider: 'Binding "{id}" uses an unknown secret provider',
  cookie_login_failed: 'The cookie login for binding "{id}" failed',
  cookie_login_rejected: 'The cookie login for binding "{id}" was rejected by the upstream',
  cookie_login_timeout: 'The cookie login for binding "{id}" timed out',
  cookie_login_no_cookies: 'The cookie login for binding "{id}" returned no session cookies',
  cookie_login_missing_cookie: 'The cookie login for binding "{id}" did not set a required cookie',
  cookie_login_weak_cookie: 'The cookie login for binding "{id}" returned no strong session cookie',
  cookie_login_response_too_large: 'The cookie login response for binding "{id}" was too large',
  oauth_refresh_failed: 'The OAuth token refresh for binding "{id}" failed',
  oauth_corrupt_token_state: 'The stored OAuth token state for binding "{id}" is corrupt',
  vault_error: 'The secret provider failed for binding "{id}"',
});

// ctx: { state, vaultResolver, mgr, oauthManager, version, protocolVersion, isHardened, startedAt,
//        getInFlightRequests(), getBoundLoginToken() }.
// The mutable daemon counters are read through getters so they are never copied.
export function createControlRoutes(ctx) {
  const { state, vaultResolver, mgr, oauthManager, version, protocolVersion, isHardened, startedAt } = ctx;

  async function parseBindingsControlBody(req, res) {
    const raw = await readRequestBody(req, 64 * 1024);
    let requested = Object.keys(state.bindings);
    if (raw.length > 0) {
      let parsed;
      try {
        parsed = JSON.parse(raw.toString('utf8'));
      } catch {
        sendProxyError(res, 400, 'invalid_json', 'Body must be valid JSON', 'Pass {"bindings": ["id"]}');
        return null;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        sendProxyError(res, 400, 'invalid_json', 'Body must be a JSON object', 'Pass {"bindings": ["id"]}');
        return null;
      }
      if (parsed.bindings !== undefined) {
        if (!Array.isArray(parsed.bindings) || parsed.bindings.some((x) => typeof x !== 'string')) {
          sendProxyError(res, 400, 'invalid_json', '"bindings" must be an array of binding ID strings', 'Pass {"bindings": ["id"]}');
          return null;
        }
        if (parsed.bindings.length > 0) requested = Array.from(new Set(parsed.bindings));
      }
    }
    return requested;
  }

  function handleHealth(req, res) {
    return sendJson(res, 200, {
      ok: true,
      pid: process.pid,
      version,
      protocolVersion,
      hardened: isHardened,
      configHash: state.configHash ?? null,
      busy:
        ctx.getInFlightRequests() > 1 ||
        vaultResolver.getPendingCount() > 0 ||
        mgr.getPendingCount() > 0 ||
        oauthManager.getPendingCount() > 0,
      unpersistedOAuthCount: vaultResolver.getUnpersistedCount?.() ?? 0,
      uptimeMs: Date.now() - startedAt,
      bindings: Object.values(state.bindings).map((b) => ({
        id: b.id,
        origin: b.origin,
        provider: b.secret.provider,
        authType: b.auth.type,
      })),
    });
  }

  async function handleOAuth(req, res, url) {
    const raw = await readRequestBody(req, 16 * 1024);
    let parsed = {};
    if (raw.length > 0) {
      try {
        parsed = JSON.parse(raw.toString('utf8'));
      } catch {
        return sendProxyError(res, 400, 'invalid_json', 'Body must be valid JSON', 'Pass valid JSON.');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return sendProxyError(res, 400, 'invalid_json', 'Body must be a JSON object', 'Pass a JSON object.');
      }
    }
    const providedToken = Object.hasOwn(parsed, 'loginToken') ? parsed.loginToken : undefined;
    if (!verifyLoginToken(ctx.getBoundLoginToken(), providedToken)) {
      return sendProxyError(
        res,
        403,
        'oauth_login_token_invalid',
        'Missing or invalid daemon login token',
        'Run sap login from an interactive terminal with access to login.token.',
      );
    }
    const own = (k) => (Object.hasOwn(parsed, k) ? parsed[k] : undefined);
    try {
      if (url === '/__oauth/init') {
        return sendJson(res, 200, await oauthManager.initFlow({
          bindingId: own('bindingId'),
          mode: own('mode'),
          headless: own('headless'),
        }));
      }
      if (url === '/__oauth/pkce/start') {
        return sendJson(res, 200, await oauthManager.startPkce({
          bindingId: own('bindingId'),
          port: own('port'),
        }));
      }
      if (url === '/__oauth/pkce/complete') {
        return sendJson(res, 200, await oauthManager.completePkce({
          sessionId: own('sessionId'),
          callbackQuery: own('callbackQuery'),
        }));
      }
      if (url === '/__oauth/device/poll') {
        return sendJson(res, 200, await oauthManager.pollDevice({
          sessionId: own('sessionId'),
        }));
      }
      if (url === '/__oauth/cancel') {
        return sendJson(res, 200, oauthManager.cancelSession({
          sessionId: own('sessionId'),
        }));
      }
      return sendProxyError(res, 404, 'not_found', `Unknown OAuth endpoint: ${url}`);
    } catch (err) {
      const status = err instanceof VaultError || err instanceof OAuthError ? err.status : 502;
      const code = err instanceof VaultError || err instanceof OAuthError ? err.code : 'oauth_error';
      return sendProxyError(res, status, code, err.message, err.remediation || '');
    }
  }

  async function handleUnlock(req, res) {
    const requested = await parseBindingsControlBody(req, res);
    if (!requested) return;
    const results = Object.create(null);
    let allOk = true;
    for (const id of requested) {
      if (!Object.hasOwn(state.bindings, id)) {
        results[id] = { ok: false, error: 'unknown_binding', reason: `Binding "${id}" not found` };
        allOk = false;
        continue;
      }
      const b = state.bindings[id];
      try {
        const cred = await vaultResolver.resolveCredentials(b, { force: true });
        results[id] = {
          ok: true,
          provider: b.secret.provider,
          originSource: cred.originSource ?? null,
          ...(b.auth.type === 'cookie' ? { cookieCount: cred.cookieCount ?? 0 } : {}),
        };
      } catch (err) {
        results[id] = {
          ok: false,
          provider: b.secret.provider,
          error: err.code || 'vault_error',
          reason: err.message,
          ...(err.remediation ? { remediation: err.remediation } : {}),
        };
        allOk = false;
      }
    }
    return sendJson(res, allOk ? 200 : 502, { ok: allOk, results }, allOk ? {} : { 'x-skill-proxy-error': '1' });
  }

  async function handleVerify(req, res) {
    const requested = await parseBindingsControlBody(req, res);
    if (!requested) return;
    const results = Object.create(null);
    let allOk = true;
    for (const id of requested) {
      if (!Object.hasOwn(state.bindings, id)) {
        results[id] = { ok: false, error: 'unknown_binding', reason: `Binding "${id}" not found` };
        allOk = false;
        continue;
      }
      const b = state.bindings[id];
      try {
        if (b.auth.type === 'oauth') {
          const verified = await vaultResolver.verifyOAuthBinding(b);
          const entry = {
            ok: true,
            provider: b.secret.provider,
            originSource: verified.originSource ?? null,
            oauthStatus: verified.oauthStatus,
          };
          if (verified.originSource === 'urls') {
            entry.warning = `Origin matched via fallback URLs; set explicit sap_allowed_origin="${getRequiredOriginsForBinding(b).join(', ')}" custom field for stricter pinning.`;
          }
          results[id] = entry;
        } else if (b.auth.type === 'cookie') {
          const verified = await vaultResolver.verifyCookieBinding(b);
          const entry = {
            ok: true,
            provider: b.secret.provider,
            originSource: verified.originSource ?? null,
          };
          if (verified.originSource === 'urls') {
            entry.warning = `Origin matched via fallback URLs; set explicit sap_allowed_origin="${b.origin}" custom field for stricter pinning.`;
          }
          results[id] = entry;
        } else {
          const cred = await vaultResolver.resolveCredentials(b, { force: true, notify: false });
          const entry = { ok: true, provider: b.secret.provider, originSource: cred.originSource ?? null };
          if (cred.originSource === 'urls') {
            entry.warning = `Origin matched via fallback URLs; set explicit sap_allowed_origin="${b.origin}" custom field for stricter pinning.`;
          }
          results[id] = entry;
        }
      } catch (err) {
        results[id] = {
          ok: false,
          provider: b.secret.provider,
          ...(err.originSource ? { originSource: err.originSource } : {}),
          error: err.code || 'vault_error',
          reason: err.message,
          remediation: err.remediation || 'Run: sap unlock',
        };
        allOk = false;
      }
    }
    return sendJson(res, allOk ? 200 : 502, { ok: allOk, results }, allOk ? {} : { 'x-skill-proxy-error': '1' });
  }

  // ADR-0010: cache-only readiness pre-flight. Never reads the vault, prompts, or touches the network.
  function parseReadyQuery(url) {
    const qIdx = url.indexOf('?');
    const raw = qIdx === -1 ? '' : url.slice(qIdx + 1);
    if (!raw) return { error: 'Missing required "origin" parameter' };
    const params = Object.create(null);
    for (const pair of raw.split('&')) {
      const eq = pair.indexOf('=');
      const key = eq === -1 ? pair : pair.slice(0, eq);
      if (key !== 'origin' && key !== 'binding') return { error: 'Unknown query parameter' };
      if (Object.hasOwn(params, key)) return { error: `Duplicate "${key}" parameter` };
      if (eq === -1) return { error: `Parameter "${key}" requires a value` };
      let value;
      try { value = decodeURIComponent(pair.slice(eq + 1)); } catch {
        return { error: `Malformed percent-encoding in "${key}"` };
      }
      if (!value || `${key}=${encodeURIComponent(value)}` !== pair) {
        return { error: `Parameter "${key}" must be non-empty and canonically percent-encoded` };
      }
      params[key] = value;
    }
    if (!Object.hasOwn(params, 'origin')) return { error: 'Missing required "origin" parameter' };
    try {
      assertCanonicalHttpsOrigin(params.origin, 'origin');
    } catch {
      return { error: 'Parameter "origin" must be a canonical https:// origin' };
    }
    if (Object.hasOwn(params, 'binding') && !BINDING_ID_RE.test(params.binding)) {
      return { error: 'Parameter "binding" must be a valid binding ID' };
    }
    return { origin: params.origin, bindingId: params.binding ?? null };
  }

  function handleReady(req, res, url) {
    const remediation = 'Use: sap [-b <bindingId>] ready https://<host>';
    if (Number(req.headers['content-length'] || 0) > 0 || req.headers['transfer-encoding'] !== undefined) {
      return sendProxyError(res, 400, 'invalid_request', 'GET /__ready must not carry a body', remediation);
    }
    const q = parseReadyQuery(url);
    if (q.error) return sendProxyError(res, 400, 'invalid_ready_query', q.error, remediation);
    const routed = resolveBinding(state, q.origin, q.bindingId);
    if (!routed.ok) {
      const extra = routed.candidates ? { candidates: routed.candidates } : {};
      return sendProxyError(res, routed.status, routed.error, routed.reason, routed.remediation, extra);
    }
    const b = routed.binding;
    const peek = vaultResolver.peekReadiness(b);
    if (!peek.ready) {
      const err = peek.error;
      const status = err instanceof VaultError ? err.status : 502;
      const code = err instanceof VaultError ? err.code : 'vault_error';
      // Cached exception text may echo vault field values; /__ready only ever returns fixed text.
      const reason = READY_PUBLIC_REASONS[code] ?? `The last credential resolution for binding "${b.id}" failed (${code})`;
      return sendProxyError(res, status, code, reason.replaceAll('{id}', b.id), err.remediation || 'Run: sap unlock');
    }
    return sendJson(res, 200, { ready: true, bindingId: b.id, origin: b.origin, authType: b.auth.type, state: peek.state });
  }

  // Returns the handler for a control route, or null to fall through to the proxied path.
  // Caller must have already verified the request carries no X-SAP-* headers.
  // Single entry point: control routes are reachable only when no X-SAP-* header is present.
  function matchControlRoute(method, url, headers) {
    if (Object.keys(headers).some((k) => k.toLowerCase().startsWith('x-sap-'))) return null;
    if (method === 'GET' && url === '/__health') return (req, res) => handleHealth(req, res);
    if (method === 'GET' && (url === '/__ready' || url.startsWith('/__ready?'))) return (req, res) => handleReady(req, res, url);
    if (method === 'POST' && url.startsWith('/__oauth/')) return (req, res) => handleOAuth(req, res, url);
    if (method === 'POST' && url === '/__unlock') return (req, res) => handleUnlock(req, res);
    if (method === 'POST' && url === '/__verify') return (req, res) => handleVerify(req, res);
    if (method === 'POST' && url === '/__csrf/probe' && ctx.csrfProbe) return (req, res) => ctx.csrfProbe(req, res);
    return null;
  }

  return { matchControlRoute };
}
