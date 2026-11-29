import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { currentUid, defaultPaths, findUnexpectedEnvKeys, validateSocketPath } from '../shared/runtime.mjs';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../shared/version.mjs';
import { createConfirmationManager, mergeConfirmConfigs } from './confirm.mjs';
import { evaluateGraphqlRequest, GraphqlPolicyError } from './graphql.mjs';
import { createOAuthManager, getRequiredOriginsForBinding, OAuthError, verifyLoginToken } from './oauth.mjs';
import { loadRouterConfig, routeRequest } from './router.mjs';
import { createVaultResolver, VaultError } from './vault.mjs';
import { appendAuditLog, forwardUpstream, readRequestBody } from './forward.mjs';

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

const sendProxyError = (res, status, error, reason, remediation = '', extra = {}) =>
  sendJson(res, status, { error, reason, status, remediation, ...extra }, { 'x-skill-proxy-error': '1' });

export function createProxyServer({
  state,
  vault = null,
  confirmationManager = null,
  confirmImpl,
  notifyImpl,
  strictRoot = false,
  auditLogPath = null,
  fetchImpl = fetch,
  idleTimeoutMs = 15 * 60_000,
  onIdle = null,
  version = SAP_VERSION,
  protocolVersion = SAP_PROTOCOL_VERSION,
}) {
  const audit = (entry) => appendAuditLog(auditLogPath, entry);
  const mgr = confirmationManager ?? createConfirmationManager({ confirmImpl, notifyImpl, strictRoot });
  const vaultResolver = vault ?? createVaultResolver({
    strictRoot,
    fetchImpl,
    state,
    audit,
    onBeforeInteractiveFetch: state.notifications !== false
      ? ({ bindingId, origin, providerId }) =>
        mgr.sendNotification({
          title: 'skill-auth-proxy',
          subtitle: `Unlocking ${bindingId}`,
          message: `Authenticating ${origin} via ${providerId}`,
        })
      : null,
  });
  if (vault && auditLogPath) {
    vaultResolver.setAuditIfUnset?.(audit);
  }
  const oauthManager = createOAuthManager({
    state,
    vaultResolver,
    fetchImpl,
    audit,
    onReauthenticated: state.notifications !== false
      ? ({ bindingId, origin, flow }) =>
        mgr.sendNotification({
          title: 'skill-auth-proxy',
          subtitle: `Re-authenticated ${bindingId}`,
          message: `Updated OAuth credentials for ${origin} (${flow})`,
        })
      : null,
  });
  const startedAt = Date.now();
  let inFlightRequests = 0;
  let boundSocketPath = null;
  let boundSocketInode = null;
  let boundLoginToken = null;
  let boundLoginTokenPath = null;
  let boundLoginTokenInode = null;
  let idleTimer = null;
  let evictTimer = null;

  function resetIdleTimer() {
    if (!idleTimeoutMs || idleTimeoutMs <= 0) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      if (
        inFlightRequests === 0 &&
        vaultResolver.getPendingCount() === 0 &&
        mgr.getPendingCount() === 0 &&
        oauthManager.getPendingCount() === 0
      ) {
        onIdle?.();
      } else {
        resetIdleTimer();
      }
    }, idleTimeoutMs);
    idleTimer.unref();
  }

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

  const server = http.createServer(async (req, res) => {
    inFlightRequests++;
    resetIdleTimer();
    const reqAbort = new AbortController();
    const onResClose = () => {
      if (!res.writableEnded) reqAbort.abort('client_disconnected');
    };
    res.on('close', onResClose);
    let auditMeta = { bindingId: null, origin: null };
    try {
      const method = req.method || 'GET';
      const url = req.url || '';

      const isInternalControl = !Object.keys(req.headers).some((k) => k.toLowerCase().startsWith('x-sap-'));

      if (isInternalControl && method === 'GET' && url === '/__health') {
        return sendJson(res, 200, {
          ok: true,
          pid: process.pid,
          version,
          protocolVersion,
          configHash: state.configHash ?? null,
          busy:
            inFlightRequests > 1 ||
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

      if (isInternalControl && method === 'POST' && url.startsWith('/__oauth/')) {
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
        if (!verifyLoginToken(boundLoginToken, providedToken)) {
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

      if (isInternalControl && method === 'POST' && url === '/__unlock') {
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

      if (isInternalControl && method === 'POST' && url === '/__verify') {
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

      const declaredBody = Number(req.headers['content-length'] || 0) > 0 || req.headers['transfer-encoding'] !== undefined;
      let reqBody = (method === 'GET' || method === 'HEAD') && !declaredBody ? await readRequestBody(req, 1024) : Buffer.alloc(0);
      const routed = routeRequest({ method, url, headers: req.headers, rawHeaders: req.rawHeaders, hasBody: declaredBody || reqBody.length > 0 }, state);
      if (!routed.ok) {
        audit({
          bindingId: routed.bindingId ?? null,
          origin: routed.origin ?? null,
          method,
          pathname: url.split('?')[0],
          status: routed.status,
          decision: 'deny',
          errorCode: routed.error,
        });
        const extra = routed.candidates ? { candidates: routed.candidates } : {};
        return sendProxyError(res, routed.status, routed.error, routed.reason, routed.remediation, extra);
      }

      auditMeta = { bindingId: routed.binding.id, origin: routed.origin };
      if (method !== 'GET' && method !== 'HEAD') reqBody = await readRequestBody(req, routed.binding.maxRequestBodyBytes);

      const baseAudit = {
        bindingId: routed.binding.id,
        origin: routed.origin,
        method,
        pathname: routed.pathname,
        queryKeys: routed.queryKeys,
      };

      let effectiveConfirm = routed.confirm;
      let graphqlMeta = null;
      if (routed.isGraphql) {
        let gqlRes;
        try {
          gqlRes = evaluateGraphqlRequest(reqBody, routed.binding.policy.graphql);
        } catch (err) {
          const status = err instanceof GraphqlPolicyError ? err.status : 400;
          const code = err instanceof GraphqlPolicyError ? err.code : 'graphql_error';
          const remediation = err instanceof GraphqlPolicyError ? err.remediation : 'Check your GraphQL request payload.';
          const gqlAudit = err instanceof GraphqlPolicyError && err.extra?.graphql ? { graphql: err.extra.graphql } : {};
          audit({ ...baseAudit, ...gqlAudit, status, decision: 'deny', errorCode: code });
          return sendProxyError(res, status, code, err.message, remediation);
        }
        reqBody = gqlRes.canonicalBody;
        routed.forwardHeaders['content-type'] = 'application/json; charset=utf-8';
        graphqlMeta = { ...gqlRes.auditInfo, rootFields: gqlRes.rootFields };
        baseAudit.graphql = gqlRes.auditInfo;

        const gqlPolicy = routed.binding.policy.graphql;
        if (gqlRes.operationType === 'mutation' && gqlPolicy.confirmMutations) {
          const gqlConfirm = gqlPolicy.confirmMutations === 'dialog'
            ? {
                mode: 'dialog',
                matchedPatterns: gqlRes.rootFields.map((field) => ({
                  pattern: `graphql-mut\0${routed.pathname}\0${field}`,
                  display: `${routed.pathname}#mutation:${field}`,
                  ttlSeconds: gqlPolicy.confirmTtlSeconds ?? 0,
                })),
                effectiveTtlSeconds: gqlPolicy.confirmTtlSeconds ?? 0,
              }
            : { mode: 'notify', matchedPatterns: [], effectiveTtlSeconds: 0 };
          effectiveConfirm = mergeConfirmConfigs(routed.confirm, gqlConfirm);
        }
      }

      let confirmAudit = {};
      if (effectiveConfirm) {
        if (!res.writableEnded && (res.destroyed || res.closed || req.socket?.destroyed)) {
          reqAbort.abort('client_disconnected');
        }
        const conf = await mgr.confirmRequest(
          {
            bindingId: routed.binding.id,
            origin: routed.origin,
            method,
            pathname: routed.pathname,
            queryKeys: routed.queryKeys,
            bodyBytes: reqBody.length,
            contentType: routed.forwardHeaders['content-type'] ?? null,
            confirm: effectiveConfirm,
            graphql: graphqlMeta,
          },
          { signal: reqAbort.signal },
        );
        confirmAudit = { confirmMode: conf.mode, confirmOutcome: conf.outcome };
        if (!conf.ok) {
          audit({ ...baseAudit, ...confirmAudit, status: conf.status, decision: 'deny', errorCode: conf.code });
          if (!res.writableEnded && !res.destroyed) {
            return sendProxyError(res, conf.status, conf.code, conf.reason, conf.remediation || '');
          }
          return;
        }
      }

      let cred;
      try {
        cred = await vaultResolver.resolveCredentials(routed.binding);
      } catch (err) {
        const status = err instanceof VaultError ? err.status : 502;
        const code = err instanceof VaultError ? err.code : 'vault_error';
        audit({ ...baseAudit, ...confirmAudit, status, decision: 'deny', errorCode: code });
        return sendProxyError(res, status, code, err.message, err.remediation || 'Run: sap unlock');
      }

      const forwardOpts = {
        routed,
        reqBody,
        fetchImpl,
        confirmationManager: mgr,
        onRetireSecrets: (secrets, ttl) => vaultResolver.retireSecrets?.(secrets, ttl),
      };

      let upstream;
      try {
        upstream = await forwardUpstream({ ...forwardOpts, cred, activeSecrets: vaultResolver.getAllActiveSecrets() });
      } catch (err) {
        const status = err.status || 502;
        const code = err.code || 'upstream_error';
        audit({ ...baseAudit, ...confirmAudit, status, decision: status < 500 ? 'deny' : 'error', errorCode: code });
        return sendProxyError(res, status, code, err.message, 'Retry or check upstream availability.');
      }

      if (upstream.status === 401) {
        if (routed.binding.auth.type === 'oauth') {
          vaultResolver.evictPositiveCache?.(routed.binding.id, { expectedAccessToken: cred.accessToken });
          if (cred.canRefresh && vaultResolver.claimOAuth401Retry?.(routed.binding.id)) {
            let refreshed;
            try {
              refreshed = await vaultResolver.resolveCredentials(routed.binding, {
                forceRefreshAccessToken: cred.accessToken,
              });
            } catch (err) {
              const status = err instanceof VaultError ? err.status : 502;
              const code = err instanceof VaultError ? err.code : 'vault_error';
              audit({ ...baseAudit, ...confirmAudit, status, decision: 'deny', errorCode: code });
              return sendProxyError(res, status, code, err.message, err.remediation || `Run: sap login ${routed.binding.id}`);
            }
            if (refreshed && refreshed.accessToken !== cred.accessToken) {
              try {
                upstream = await forwardUpstream({
                  ...forwardOpts,
                  cred: refreshed,
                  activeSecrets: vaultResolver.getAllActiveSecrets(),
                });
              } catch (err) {
                const status = err.status || 502;
                const code = err.code || 'upstream_error';
                audit({ ...baseAudit, ...confirmAudit, status, decision: 'error', errorCode: code });
                return sendProxyError(res, status, code, err.message, 'Retry or check upstream availability.');
              }
              if (upstream.status === 401) {
                vaultResolver.evictPositiveCache?.(routed.binding.id, { expectedAccessToken: refreshed.accessToken });
              }
            }
          }
        } else if (routed.binding.auth.type === 'cookie') {
          vaultResolver.evictCookiePartition?.(routed.binding.id, routed.binding.origin);
          if (vaultResolver.claimCookie401Retry?.(routed.binding.id)) {
            let relogged;
            try {
              relogged = await vaultResolver.resolveCredentials(routed.binding, { force: true });
            } catch (err) {
              const status = err instanceof VaultError ? err.status : 502;
              const code = err instanceof VaultError ? err.code : 'vault_error';
              audit({ ...baseAudit, ...confirmAudit, status, decision: 'deny', errorCode: code });
              return sendProxyError(res, status, code, err.message, err.remediation || 'Run: sap unlock');
            }
            try {
              upstream = await forwardUpstream({
                ...forwardOpts,
                cred: relogged,
                activeSecrets: vaultResolver.getAllActiveSecrets(),
              });
            } catch (err) {
              const status = err.status || 502;
              const code = err.code || 'upstream_error';
              audit({ ...baseAudit, ...confirmAudit, status, decision: 'error', errorCode: code });
              return sendProxyError(res, status, code, err.message, 'Retry or check upstream availability.');
            }
            if (upstream.status === 401) {
              vaultResolver.evictCookiePartition?.(routed.binding.id, routed.binding.origin);
            }
          }
        } else {
          vaultResolver.evictOn401(routed.binding.id);
        }
      }
      audit({
        ...baseAudit,
        pathname: upstream.finalPathname ?? baseAudit.pathname,
        queryKeys: upstream.finalQueryKeys ?? baseAudit.queryKeys,
        ...(upstream.redirectCount > 0 ? { redirectCount: upstream.redirectCount } : {}),
        ...confirmAudit,
        status: upstream.status,
        decision: 'allow',
      });
      res.writeHead(upstream.status, upstream.headers);
      res.end(method === 'HEAD' || upstream.body.length === 0 ? undefined : upstream.body);
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'internal_error';
      audit({ ...auditMeta, method: req.method || 'GET', pathname: (req.url || '').split('?')[0], status, decision: 'deny', errorCode: code });
      if (!res.headersSent) sendProxyError(res, status, code, err.message || 'Internal proxy error', 'Run: sap doctor');
      else res.end();
    } finally {
      res.off('close', onResClose);
      inFlightRequests--;
      resetIdleTimer();
    }
  });

  function listen(sockPath) {
    validateSocketPath(sockPath);
    return new Promise((resolve, reject) => {
      const prevUmask = process.umask(0o177);
      const onError = (err) => { process.umask(prevUmask); reject(err); };
      server.once('error', onError);
      server.listen(sockPath, () => {
        server.off('error', onError);
        process.umask(prevUmask);
        boundSocketPath = sockPath;
        try { boundSocketInode = fs.lstatSync(sockPath).ino; } catch { boundSocketInode = null; }

        try {
          const tokenStr = crypto.randomBytes(32).toString('base64url');
          const tokenPath = path.join(path.dirname(path.resolve(sockPath)), 'login.token');
          const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW;
          const fd = fs.openSync(tokenPath, flags, 0o600);
          try {
            const st = fs.fstatSync(fd);
            if (!st.isFile() || st.uid !== currentUid()) {
              throw new Error(`Invalid login.token ownership or file type: ${tokenPath}`);
            }
            if ((st.mode & 0o777) !== 0o600) fs.fchmodSync(fd, 0o600);
            fs.writeSync(fd, tokenStr + '\n', undefined, 'utf8');
            boundLoginToken = Buffer.from(tokenStr, 'utf8');
            boundLoginTokenPath = tokenPath;
            boundLoginTokenInode = st.ino;
          } finally {
            fs.closeSync(fd);
          }
        } catch (err) {
          server.close(() => reject(err));
          return;
        }

        resetIdleTimer();
        evictTimer = setInterval(() => {
          vaultResolver.evictExpired();
          mgr.evictExpired();
          oauthManager.evictExpired();
        }, 60_000);
        evictTimer.unref();
        resolve({ socketPath: sockPath, inode: boundSocketInode });
      });
    });
  }

  function close() {
    if (idleTimer) clearTimeout(idleTimer);
    if (evictTimer) clearInterval(evictTimer);
    mgr.shutdown();
    oauthManager.shutdown();

    const unpersistedBindings = vaultResolver.getUnpersistedBindingIds?.() ?? [];
    if (unpersistedBindings.length > 0) {
      audit({
        bindingId: unpersistedBindings[0],
        origin: null,
        method: null,
        pathname: '/__shutdown',
        queryKeys: [],
        status: 0,
        decision: 'error',
        errorCode: 'oauth_unpersisted_tokens_on_shutdown',
        oauth: { event: 'shutdown_unpersisted', bindings: unpersistedBindings },
      });
      process.stderr.write(
        `warning: unpersisted rotated OAuth tokens on shutdown for binding(s): ${unpersistedBindings.join(', ')}\n`,
      );
    }

    return new Promise((resolve) => {
      server.close(() => {
        if (boundSocketPath && boundSocketInode !== null) {
          try {
            if (fs.lstatSync(boundSocketPath).ino === boundSocketInode) fs.unlinkSync(boundSocketPath);
          } catch {}
        }
        if (boundLoginTokenPath && boundLoginTokenInode !== null) {
          try {
            if (fs.lstatSync(boundLoginTokenPath).ino === boundLoginTokenInode) fs.unlinkSync(boundLoginTokenPath);
          } catch {}
        }
        boundSocketInode = null;
        boundLoginToken = null;
        boundLoginTokenPath = null;
        boundLoginTokenInode = null;
        resolve();
      });
      server.closeIdleConnections?.();
    });
  }

  return { server, listen, close };
}

export function parseServeArgs(argv) {
  const defaults = defaultPaths();
  let socketPath = defaults.socketPath;
  let configPath = defaults.configPath;
  let auditLogPath = defaults.auditLogPath;
  const seen = new Set();

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === '--socket' || flag === '--config' || flag === '--audit-log') {
      if (seen.has(flag)) throw new Error(`Duplicate argument: ${flag}`);
      const val = argv[i + 1];
      if (typeof val !== 'string' || val.length === 0) throw new Error(`Argument ${flag} requires a non-empty value`);
      seen.add(flag);
      if (flag === '--socket') socketPath = val;
      else if (flag === '--config') configPath = val;
      else auditLogPath = val;
      i++;
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  return { socketPath, configPath, auditLogPath };
}

export async function runProxyDaemon(argv) {
  const unexpected = findUnexpectedEnvKeys(process.env);
  if (unexpected.length > 0) {
    process.stderr.write(JSON.stringify({ error: 'unsafe_environment', reason: `Unexpected environment variables: ${unexpected.join(', ')}` }) + '\n');
    process.exit(78);
  }
  try {
    const { socketPath, configPath, auditLogPath } = parseServeArgs(argv);
    const state = loadRouterConfig(configPath);
    let proxy;
    let shuttingDown = false;
    const shutdown = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      if (!proxy) process.exit(0);
      proxy.close().finally(() => process.exit(0));
    };
    proxy = createProxyServer({ state, auditLogPath, onIdle: shutdown });
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
    await proxy.listen(socketPath);
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: 'startup_failed', reason: err.message }) + '\n');
    process.exit(1);
  }
}
