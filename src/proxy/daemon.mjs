import fs from 'node:fs';
import http from 'node:http';
import { defaultPaths, findUnexpectedEnvKeys, validateSocketPath } from '../shared/runtime.mjs';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../shared/version.mjs';
import { createConfirmationManager, mergeConfirmConfigs } from './confirm.mjs';
import { evaluateGraphqlRequest, GraphqlPolicyError } from './graphql.mjs';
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
  const mgr = confirmationManager ?? createConfirmationManager({ confirmImpl, notifyImpl, strictRoot });
  const vaultResolver = vault ?? createVaultResolver({
    strictRoot,
    onBeforeInteractiveFetch: state.notifications !== false
      ? ({ bindingId, origin, providerId }) =>
        mgr.sendNotification({
          title: 'skill-auth-proxy',
          subtitle: `Unlocking ${bindingId}`,
          message: `Authenticating ${origin} via ${providerId}`,
        })
      : null,
  });
  const startedAt = Date.now();
  let inFlightRequests = 0;
  let boundSocketPath = null;
  let boundSocketInode = null;
  let idleTimer = null;
  let evictTimer = null;

  const audit = (entry) => appendAuditLog(auditLogPath, entry);

  function resetIdleTimer() {
    if (!idleTimeoutMs || idleTimeoutMs <= 0) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      if (inFlightRequests === 0 && vaultResolver.getPendingCount() === 0 && mgr.getPendingCount() === 0) onIdle?.();
      else resetIdleTimer();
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
          busy: inFlightRequests > 1 || vaultResolver.getPendingCount() > 0 || mgr.getPendingCount() > 0,
          uptimeMs: Date.now() - startedAt,
          bindings: Object.values(state.bindings).map((b) => ({
            id: b.id,
            origin: b.origin,
            provider: b.secret.provider,
          })),
        });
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
            results[id] = { ok: true, provider: b.secret.provider, originSource: cred.originSource ?? null };
          } catch (err) {
            results[id] = { ok: false, provider: b.secret.provider, error: err.code || 'vault_error', reason: err.message };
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
            const cred = await vaultResolver.resolveCredentials(b, { force: true, notify: false });
            const entry = { ok: true, provider: b.secret.provider, originSource: cred.originSource ?? null };
            if (cred.originSource === 'urls') {
              entry.warning = `Origin matched via fallback URLs; set explicit sap_allowed_origin="${b.origin}" custom field for stricter pinning.`;
            }
            results[id] = entry;
          } catch (err) {
            results[id] = {
              ok: false,
              provider: b.secret.provider,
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

      let upstream;
      try {
        upstream = await forwardUpstream({ routed, cred, activeSecrets: vaultResolver.getAllActiveSecrets(), reqBody, fetchImpl });
      } catch (err) {
        const status = err.status || 502;
        const code = err.code || 'upstream_error';
        audit({ ...baseAudit, ...confirmAudit, status, decision: 'error', errorCode: code });
        return sendProxyError(res, status, code, err.message, 'Retry or check upstream availability.');
      }

      if (upstream.status === 401) vaultResolver.evictOn401(routed.binding.id);
      audit({ ...baseAudit, ...confirmAudit, status: upstream.status, decision: 'allow' });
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
        resetIdleTimer();
        evictTimer = setInterval(() => {
          vaultResolver.evictExpired();
          mgr.evictExpired();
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
    return new Promise((resolve) => {
      server.close(() => {
        if (boundSocketPath && boundSocketInode !== null) {
          try {
            if (fs.lstatSync(boundSocketPath).ino === boundSocketInode) fs.unlinkSync(boundSocketPath);
          } catch {}
        }
        boundSocketInode = null;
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
