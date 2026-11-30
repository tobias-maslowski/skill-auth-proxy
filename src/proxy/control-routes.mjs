import { getRequiredOriginsForBinding, OAuthError, verifyLoginToken } from './oauth.mjs';
import { VaultError } from './vault.mjs';
import { readRequestBody } from './forward.mjs';
import { sendJson, sendProxyError } from './http-response.mjs';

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

  // Returns the handler for a control route, or null to fall through to the proxied path.
  // Caller must have already verified the request carries no X-SAP-* headers.
  // Single entry point: control routes are reachable only when no X-SAP-* header is present.
  function matchControlRoute(method, url, headers) {
    if (Object.keys(headers).some((k) => k.toLowerCase().startsWith('x-sap-'))) return null;
    if (method === 'GET' && url === '/__health') return (req, res) => handleHealth(req, res);
    if (method === 'POST' && url.startsWith('/__oauth/')) return (req, res) => handleOAuth(req, res, url);
    if (method === 'POST' && url === '/__unlock') return (req, res) => handleUnlock(req, res);
    if (method === 'POST' && url === '/__verify') return (req, res) => handleVerify(req, res);
    return null;
  }

  return { matchControlRoute };
}
