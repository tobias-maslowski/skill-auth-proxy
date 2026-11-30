import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {
  currentUid,
  defaultPaths,
  findUnexpectedEnvKeys,
  probeHealth,
  validateSocketPath,
  verifyTrustedExecutablePath,
  verifyTrustedScriptPath,
} from '../shared/runtime.mjs';
import { acquireLock } from '../cli/ensure-proxy.mjs';
import { SAP_PROTOCOL_VERSION, SAP_VERSION } from '../shared/version.mjs';
import { createConfirmationManager, mergeConfirmConfigs } from './confirm.mjs';
import { evaluateGraphqlRequest, GraphqlPolicyError } from './graphql.mjs';
import { createOAuthManager } from './oauth.mjs';
import { loadRouterConfig, routeRequest } from './router.mjs';
import { createVaultResolver, VaultError } from './vault.mjs';
import { appendAuditLog, forwardUpstream, readRequestBody } from './forward.mjs';
import { createControlRoutes } from './control-routes.mjs';
import { sendProxyError } from './http-response.mjs';

export function createProxyServer({
  state,
  vault = null,
  confirmationManager = null,
  confirmImpl,
  notifyImpl,
  strictRoot = false,
  hardened = false,
  auditLogPath = null,
  fetchImpl = fetch,
  idleTimeoutMs = 15 * 60_000,
  onIdle = null,
  version = SAP_VERSION,
  protocolVersion = SAP_PROTOCOL_VERSION,
}) {
  const isHardened = Boolean(hardened);
  const effectiveIdleTimeoutMs = isHardened ? 0 : idleTimeoutMs;
  const effectiveOnIdle = isHardened ? null : onIdle;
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
    if (!effectiveIdleTimeoutMs || effectiveIdleTimeoutMs <= 0) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      if (
        inFlightRequests === 0 &&
        vaultResolver.getPendingCount() === 0 &&
        mgr.getPendingCount() === 0 &&
        oauthManager.getPendingCount() === 0
      ) {
        effectiveOnIdle?.();
      } else {
        resetIdleTimer();
      }
    }, effectiveIdleTimeoutMs);
    idleTimer.unref();
  }

  const controlRoutes = createControlRoutes({
    state,
    vaultResolver,
    mgr,
    oauthManager,
    version,
    protocolVersion,
    isHardened,
    startedAt,
    getInFlightRequests: () => inFlightRequests,
    getBoundLoginToken: () => boundLoginToken,
  });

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

      const controlHandler = controlRoutes.matchControlRoute(method, url, req.headers);
      if (controlHandler) {
        // Sync handlers (/__health) must finish before `finally` runs in the same turn, so a
        // back-to-back probe does not count them as in-flight; async ones are awaited.
        const result = controlHandler(req, res);
        return result instanceof Promise ? await result : result;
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
                audit({ ...baseAudit, ...confirmAudit, status, decision: status < 500 ? 'deny' : 'error', errorCode: code });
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
              audit({ ...baseAudit, ...confirmAudit, status, decision: status < 500 ? 'deny' : 'error', errorCode: code });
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
  let hardened = false;
  let targetUid = null;
  const seen = new Set();

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === '--hardened') {
      if (seen.has(flag)) throw new Error('Duplicate argument: --hardened');
      seen.add(flag);
      hardened = true;
    } else if (flag === '--target-uid') {
      if (seen.has(flag)) throw new Error('Duplicate argument: --target-uid');
      const val = argv[i + 1];
      if (typeof val !== 'string' || !/^\d+$/.test(val)) {
        throw new Error(`Invalid --target-uid value: ${val}`);
      }
      const parsedUid = Number(val);
      if (!Number.isInteger(parsedUid) || parsedUid < 1 || parsedUid > 2147483647) {
        throw new Error(`--target-uid must be an integer between 1 and 2147483647 (got ${val})`);
      }
      seen.add(flag);
      targetUid = parsedUid;
      i++;
    } else if (flag === '--socket' || flag === '--config' || flag === '--audit-log') {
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
  return { socketPath, configPath, auditLogPath, hardened, targetUid };
}

const MAX_HARDENED_ERR_LOG_BYTES = 1024 * 1024;

function openHardenedErrLog(runtimeDir, uid = currentUid()) {
  const errLogPath = path.join(runtimeDir, 'daemon.err.log');
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(errLogPath, flags, 0o600);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.uid !== uid) {
      throw new Error(`Untrusted daemon.err.log: ${errLogPath}`);
    }
    if ((st.mode & 0o777) !== 0o600) fs.fchmodSync(fd, 0o600);
    if (st.size > MAX_HARDENED_ERR_LOG_BYTES) {
      fs.ftruncateSync(fd, 0);
    }
    return fd;
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    throw err;
  }
}

export async function runProxyDaemon(
  argv,
  { expectedRootUid = 0, currentUidImpl = currentUid, scriptPath = process.argv[1] } = {},
) {
  const unexpected = findUnexpectedEnvKeys(process.env);
  if (unexpected.length > 0) {
    process.stderr.write(JSON.stringify({ error: 'unsafe_environment', reason: `Unexpected environment variables: ${unexpected.join(', ')}` }) + '\n');
    process.exit(78);
  }
  let errLogFd = null;
  const writeDaemonErr = (line) => {
    process.stderr.write(line);
    if (errLogFd !== null) {
      try { fs.writeSync(errLogFd, line, undefined, 'utf8'); } catch {}
    }
  };
  try {
    const { socketPath, configPath, auditLogPath, hardened, targetUid } = parseServeArgs(argv);

    // Multi-user LaunchAgent guard: clean exit 0 without touching target user's files
    if (targetUid !== null && currentUidImpl() !== targetUid) {
      process.exit(0);
    }

    if (hardened) {
      verifyTrustedExecutablePath(process.execPath, { strictRoot: true, expectedRootUid });
      verifyTrustedScriptPath(scriptPath, { strictRoot: true, expectedRootUid });
    }

    // Load & validate config and construct server BEFORE touching socketPath or proxy.lock
    const state = loadRouterConfig(configPath, { hardened, expectedRootUid });
    for (const w of state.warnings ?? []) {
      process.stderr.write(`warning: ${w.code}: ${w.message}\n`);
    }
    let proxy;
    let shuttingDown = false;
    const shutdown = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      const done = () => {
        if (errLogFd !== null) {
          try { fs.closeSync(errLogFd); } catch {}
          errLogFd = null;
        }
        process.exit(0);
      };
      if (!proxy) return done();
      proxy.close().finally(done);
    };
    proxy = createProxyServer({
      state,
      auditLogPath,
      strictRoot: hardened,
      hardened,
      idleTimeoutMs: hardened ? 0 : undefined,
      onIdle: hardened ? null : shutdown,
    });
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);

    if (hardened) {
      validateSocketPath(socketPath, { createParent: true });
      const runtimeDir = path.dirname(path.resolve(socketPath));
      errLogFd = openHardenedErrLog(runtimeDir, currentUidImpl());
      const lockDir = path.join(runtimeDir, 'proxy.lock');
      const release = await acquireLock(lockDir);
      try {
        const existing = await probeHealth(socketPath, 500);
        if (existing?.ok) {
          release();
          if (errLogFd !== null) {
            try { fs.closeSync(errLogFd); } catch {}
            errLogFd = null;
          }
          process.exit(0);
        }
        try {
          const st = fs.lstatSync(socketPath);
          if (!st.isSocket()) throw new Error(`Refusing to unlink non-socket path: ${socketPath}`);
          fs.unlinkSync(socketPath);
        } catch (err) {
          if (err.code !== 'ENOENT') throw err;
        }
        await proxy.listen(socketPath);
      } finally {
        release();
      }
    } else {
      await proxy.listen(socketPath);
    }
  } catch (err) {
    writeDaemonErr(JSON.stringify({ error: 'startup_failed', reason: err.message }) + '\n');
    if (errLogFd !== null) {
      try { fs.closeSync(errLogFd); } catch {}
      errLogFd = null;
    }
    process.exit(1);
  }
}
