import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile } from 'node:child_process';
import {
  buildCleanEnv,
  defaultPaths,
  resolveSystemBinary,
  udsRequest,
  verifyPrivateFile,
} from '../shared/runtime.mjs';
import { compareSemver, normalizeDaemonVersion } from '../shared/version.mjs';
import { assertCanonicalHttpsEndpointUrl } from '../proxy/router.mjs';
import { ensureProxy } from './ensure-proxy.mjs';

const CONTROL_AND_ESC_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/gu;
const ANSI_CSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]/g;
const ANSI_OSC_RE = /\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)/g;

const LOGIN_TIMEOUT_MS = 120_000;
const MAX_LOOPBACK_REQUESTS = 16;
const MAX_INVALID_STATE_ATTEMPTS = 5;
const MAX_CALLBACK_URL_BYTES = 8192;

const HTML_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  connection: 'close',
};

const SUCCESS_HTML =
  '<!doctype html><html><head><meta charset="utf-8"><title>Authentication Complete</title>' +
  '<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1rem;color:#111}</style>' +
  '</head><body><h1>Authentication complete</h1><p>You may close this browser tab and return to your terminal.</p></body></html>';

const ERROR_HTML =
  '<!doctype html><html><head><meta charset="utf-8"><title>Authentication Failed</title>' +
  '<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1rem;color:#111}</style>' +
  '</head><body><h1>Authentication failed</h1><p>Return to your terminal for details.</p></body></html>';

function sanitizeDisplayText(raw) {
  return String(raw ?? '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(CONTROL_AND_ESC_RE, '');
}

function failResult(error, reason, { remediation, exitCode = 1 } = {}) {
  return {
    ok: false,
    error,
    reason,
    ...(remediation ? { remediation } : {}),
    exitCode,
  };
}

function readLoginToken(socketPath) {
  const loginTokenPath = path.join(path.dirname(path.resolve(socketPath)), 'login.token');
  const verified = verifyPrivateFile(loginTokenPath);
  const token = fs.readFileSync(verified, 'utf8').trim();
  if (!token) {
    throw new Error(`Daemon login token is empty: ${loginTokenPath}`);
  }
  return token;
}

async function postOAuth(socketPath, reqPath, loginToken, payload, udsRequestImpl = udsRequest) {
  const res = await udsRequestImpl({
    socketPath,
    method: 'POST',
    reqPath,
    headers: { 'content-type': 'application/json' },
    body: Buffer.from(JSON.stringify({ loginToken, ...payload }), 'utf8'),
    timeoutMs: 220_000,
  });
  let parsed = null;
  try {
    parsed = JSON.parse(res.body.toString('utf8'));
  } catch {
    parsed = null;
  }
  if (res.status >= 200 && res.status < 300 && parsed?.ok === true) {
    return { ok: true, data: parsed };
  }
  return {
    ok: false,
    status: res.status,
    error: parsed?.error || 'oauth_request_failed',
    reason: parsed?.reason || `OAuth daemon request ${reqPath} failed with HTTP ${res.status}`,
    remediation: parsed?.remediation,
  };
}

function getSingleHostHeader(rawHeaders) {
  if (!Array.isArray(rawHeaders)) return null;
  let found = null;
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if (String(rawHeaders[i]).toLowerCase() === 'host') {
      if (found !== null) return null;
      found = String(rawHeaders[i + 1]);
    }
  }
  return found;
}

export async function defaultOpenBrowser(
  url,
  { env = process.env, platform = process.platform, resolveBinaryImpl = resolveSystemBinary, execFileImpl = execFile } = {},
) {
  assertCanonicalHttpsEndpointUrl(url, 'authorizationUrl');
  return new Promise((resolve) => {
    try {
      if (platform === 'darwin') {
        const bin = resolveBinaryImpl('open', { dirs: ['/usr/bin'] });
        execFileImpl(bin, ['-u', url], { env: buildCleanEnv(), timeout: 5_000 }, (err) => {
          resolve(!err);
        });
        return;
      }
      if (platform === 'linux') {
        const bin = resolveBinaryImpl('xdg-open', { dirs: ['/usr/bin'] });
        const childEnv = buildCleanEnv();
        if (env.DISPLAY) childEnv.DISPLAY = env.DISPLAY;
        if (env.WAYLAND_DISPLAY) childEnv.WAYLAND_DISPLAY = env.WAYLAND_DISPLAY;
        if (env.DBUS_SESSION_BUS_ADDRESS) childEnv.DBUS_SESSION_BUS_ADDRESS = env.DBUS_SESSION_BUS_ADDRESS;
        execFileImpl(bin, [url], { env: childEnv, timeout: 5_000 }, (err) => {
          resolve(!err);
        });
        return;
      }
      resolve(false);
    } catch {
      resolve(false);
    }
  });
}

function sendHtml(res, status, body, onFlushed = null) {
  res.writeHead(status, HTML_HEADERS);
  if (typeof onFlushed !== 'function') {
    res.end(body);
    return;
  }
  let called = false;
  const done = () => {
    if (called) return;
    called = true;
    clearTimeout(fallback);
    onFlushed();
  };
  const fallback = setTimeout(done, 250);
  fallback.unref?.();
  res.end(body, done);
}

function sendPlain(res, status, text) {
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    connection: 'close',
  });
  res.end(text);
}

function sleepAbortable(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    const t = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function runPkceFlow({
  bindingId,
  initData,
  socketPath,
  loginToken,
  noBrowser,
  isInteractive,
  headless,
  openBrowserImpl,
  udsRequestImpl,
  writeErr,
  timeoutMs,
  registerSignalHandlers,
}) {
  const callbackPort = initData.callbackPort ?? 0;
  const callbackPath = initData.callbackPath || '/oauth/callback';

  let sessionId = null;
  let expectedState = null;
  let actualPort = 0;
  let requestCount = 0;
  let invalidStateAttempts = 0;
  let completing = false;
  let cancelling = false;
  let settled = false;
  let timeoutHandle = null;
  let signalCleanup = () => {};

  const server = http.createServer();
  server.maxHeadersCount = 32;
  server.headersTimeout = 5_000;
  server.requestTimeout = 5_000;
  server.keepAliveTimeout = 1_000;

  return new Promise((resolve) => {
    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (timeoutHandle) clearTimeout(timeoutHandle);
      signalCleanup();
      try { server.close(); } catch {}
      try { server.closeAllConnections?.(); } catch {}
      resolve(result);
    };

    const cancelAndFinish = async (result) => {
      if (settled || cancelling) return;
      cancelling = true;
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
        timeoutHandle = null;
      }
      if (sessionId) {
        const sid = sessionId;
        sessionId = null;
        await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId: sid }, udsRequestImpl).catch(() => {});
      }
      finish(result);
    };

    if (registerSignalHandlers) {
      const onSig = () => {
        void cancelAndFinish(failResult('oauth_login_cancelled', 'OAuth login cancelled by user', { exitCode: 130 }));
      };
      process.on('SIGINT', onSig);
      process.on('SIGTERM', onSig);
      signalCleanup = () => {
        process.off('SIGINT', onSig);
        process.off('SIGTERM', onSig);
      };
    }

    server.on('request', async (req, res) => {
      if (settled) {
        sendPlain(res, 503, 'Session closed\n');
        return;
      }

      requestCount++;
      if (requestCount > MAX_LOOPBACK_REQUESTS) {
        sendHtml(res, 429, ERROR_HTML);
        await cancelAndFinish(
          failResult('oauth_callback_flood', 'Too many requests to OAuth loopback listener'),
        );
        return;
      }

      const hostHeader = getSingleHostHeader(req.rawHeaders);
      if (hostHeader !== `127.0.0.1:${actualPort}`) {
        sendPlain(res, 403, 'Forbidden\n');
        return;
      }

      if (req.method !== 'GET') {
        sendPlain(res, 405, 'Method Not Allowed\n');
        return;
      }

      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//') || req.url.includes('#')) {
        sendPlain(res, 400, 'Bad Request\n');
        return;
      }

      if (Buffer.byteLength(req.url, 'utf8') > MAX_CALLBACK_URL_BYTES) {
        sendPlain(res, 414, 'URI Too Long\n');
        return;
      }

      let parsedUrl;
      try {
        parsedUrl = new URL(req.url, `http://127.0.0.1:${actualPort}`);
      } catch {
        sendPlain(res, 400, 'Bad Request\n');
        return;
      }

      if (parsedUrl.pathname !== callbackPath) {
        sendPlain(res, 404, 'Not Found\n');
        return;
      }

      if (!sessionId || !expectedState) {
        sendPlain(res, 503, 'Session initializing\n');
        return;
      }

      const stateValues = parsedUrl.searchParams.getAll('state');
      const providedState = stateValues.length === 1 ? stateValues[0] : '';
      const a = Buffer.from(providedState, 'utf8');
      const b = Buffer.from(expectedState, 'utf8');
      const stateMatch = stateValues.length === 1 && a.length === b.length && crypto.timingSafeEqual(a, b);

      if (!stateMatch) {
        invalidStateAttempts++;
        sendHtml(res, 400, ERROR_HTML);
        if (invalidStateAttempts >= MAX_INVALID_STATE_ATTEMPTS) {
          await cancelAndFinish(
            failResult('oauth_callback_flood', 'Too many invalid OAuth callback state attempts'),
          );
        }
        return;
      }

      if (completing) {
        sendPlain(res, 409, 'Callback already processing\n');
        return;
      }
      completing = true;
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
        timeoutHandle = null;
      }

      const callbackQuery = parsedUrl.search.startsWith('?') ? parsedUrl.search.slice(1) : '';
      let completeRes;
      try {
        completeRes = await postOAuth(socketPath, '/__oauth/pkce/complete', loginToken, {
          sessionId,
          callbackQuery,
        }, udsRequestImpl);
      } catch (err) {
        sendHtml(res, 502, ERROR_HTML, () => {
          finish(failResult('oauth_request_failed', err?.message || 'OAuth completion request failed'));
        });
        return;
      }

      if (completeRes.ok) {
        sendHtml(res, 200, SUCCESS_HTML, () => {
          finish(completeRes.data);
        });
      } else {
        sendHtml(res, completeRes.status >= 400 && completeRes.status < 500 ? 400 : 502, ERROR_HTML, () => {
          finish(failResult(completeRes.error, completeRes.reason, { remediation: completeRes.remediation }));
        });
      }
    });

    server.on('error', (err) => {
      void cancelAndFinish(
        failResult('oauth_loopback_error', `Failed to start loopback callback listener: ${err.message}`),
      );
    });

    server.listen(callbackPort, '127.0.0.1', async () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        finish(failResult('oauth_loopback_error', 'Failed to resolve loopback listener port'));
        return;
      }
      actualPort = addr.port;

      let startRes;
      try {
        startRes = await postOAuth(socketPath, '/__oauth/pkce/start', loginToken, {
          bindingId,
          port: actualPort,
        }, udsRequestImpl);
      } catch (err) {
        finish(failResult('oauth_request_failed', err?.message || 'OAuth PKCE start request failed'));
        return;
      }
      if (!startRes.ok) {
        finish(failResult(startRes.error, startRes.reason, { remediation: startRes.remediation }));
        return;
      }

      if (settled || cancelling) {
        if (startRes.data?.sessionId) {
          await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId: startRes.data.sessionId }, udsRequestImpl).catch(() => {});
        }
        return;
      }

      sessionId = startRes.data.sessionId;
      expectedState = startRes.data.state;
      const authorizationUrl = startRes.data.authorizationUrl;
      try {
        assertCanonicalHttpsEndpointUrl(authorizationUrl, 'authorizationUrl');
      } catch (err) {
        await cancelAndFinish(failResult('oauth_invalid_response', err.message));
        return;
      }

      timeoutHandle = setTimeout(() => {
        void cancelAndFinish(
          failResult('oauth_login_timeout', 'OAuth login timed out waiting for browser callback'),
        );
      }, timeoutMs);
      timeoutHandle.unref?.();

      const shouldOpenBrowser = !noBrowser && isInteractive && !headless;
      if (shouldOpenBrowser) {
        writeErr(`Opening browser for ${bindingId} (${initData.origin})...\n`);
        let opened = false;
        try {
          opened = Boolean(await openBrowserImpl(authorizationUrl));
        } catch {
          opened = false;
        }
        if (!opened) {
          writeErr(`Could not launch browser automatically. Open this URL manually:\n  ${authorizationUrl}\n`);
        } else {
          writeErr(`If the browser did not open, visit:\n  ${authorizationUrl}\n`);
        }
      } else {
        writeErr(`Open this URL in your browser to authenticate ${bindingId} (${initData.origin}):\n  ${authorizationUrl}\n`);
      }
    });
  });
}

async function runDeviceFlow({
  bindingId,
  initData,
  socketPath,
  loginToken,
  udsRequestImpl,
  writeErr,
  registerSignalHandlers,
}) {
  const { sessionId, origin, verificationUri, verificationUriComplete, userCode } = initData;
  try {
    assertCanonicalHttpsEndpointUrl(verificationUri, 'verification_uri');
    if (verificationUriComplete) {
      assertCanonicalHttpsEndpointUrl(verificationUriComplete, 'verification_uri_complete');
    }
  } catch (err) {
    await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId }, udsRequestImpl).catch(() => {});
    return failResult('oauth_invalid_response', err.message);
  }
  const safeCode = sanitizeDisplayText(userCode);
  writeErr(`To authenticate ${bindingId} (${origin}):\n`);
  writeErr(`  Open: ${verificationUri}\n`);
  writeErr(`  Code: ${safeCode}\n`);
  if (verificationUriComplete) {
    writeErr(`  Direct URL: ${verificationUriComplete}\n`);
  }
  writeErr('Waiting for authorization...\n');

  const ac = new AbortController();
  let cancelled = false;
  const onSig = () => {
    cancelled = true;
    ac.abort();
  };
  if (registerSignalHandlers) {
    process.on('SIGINT', onSig);
    process.on('SIGTERM', onSig);
  }

  try {
    let intervalSec = Number.isFinite(initData.interval) && initData.interval > 0 ? initData.interval : 5;
    let nextWaitMs = Math.max(1000, intervalSec * 1000);
    while (!cancelled) {
      const slept = await sleepAbortable(nextWaitMs, ac.signal);
      if (!slept || cancelled) break;

      let pollRes;
      try {
        pollRes = await postOAuth(socketPath, '/__oauth/device/poll', loginToken, { sessionId }, udsRequestImpl);
      } catch (err) {
        await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId }, udsRequestImpl).catch(() => {});
        return failResult('oauth_request_failed', err?.message || 'OAuth device poll request failed');
      }
      if (!pollRes.ok) {
        await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId }, udsRequestImpl).catch(() => {});
        return failResult(pollRes.error, pollRes.reason, { remediation: pollRes.remediation });
      }
      if (pollRes.data.status === 'pending') {
        if (Number.isFinite(pollRes.data.interval) && pollRes.data.interval > 0) {
          intervalSec = pollRes.data.interval;
        }
        nextWaitMs = Number.isFinite(pollRes.data.retryAfterMs) && pollRes.data.retryAfterMs > 0
          ? Math.max(50, Math.min(pollRes.data.retryAfterMs, intervalSec * 1000))
          : Math.max(1000, intervalSec * 1000);
        continue;
      }
      return pollRes.data;
    }

    await postOAuth(socketPath, '/__oauth/cancel', loginToken, { sessionId }, udsRequestImpl).catch(() => {});
    return failResult('oauth_login_cancelled', 'OAuth login cancelled by user', { exitCode: 130 });
  } finally {
    if (registerSignalHandlers) {
      process.off('SIGINT', onSig);
      process.off('SIGTERM', onSig);
    }
  }
}

export async function runLogin(bindingId, opts = {}) {
  const defaults = defaultPaths();
  const socketPath = opts.socketPath ?? defaults.socketPath;
  const configPath = opts.configPath ?? defaults.configPath;
  const auditLogPath = opts.auditLogPath ?? defaults.auditLogPath;
  const device = Boolean(opts.device);
  const noBrowser = Boolean(opts.noBrowser);
  const isInteractive = opts.isInteractive !== undefined
    ? Boolean(opts.isInteractive)
    : Boolean(process.stdin.isTTY && process.stderr.isTTY);

  if (!isInteractive) {
    return failResult(
      'interactive_tty_required',
      'sap login requires an interactive terminal (TTY on stdin and stderr)',
      { remediation: 'Run sap login interactively in a human terminal.', exitCode: 2 },
    );
  }

  const env = opts.env ?? process.env;
  const isSsh = Boolean(env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY);
  const isHeadlessLinux = process.platform === 'linux' && !env.DISPLAY && !env.WAYLAND_DISPLAY;
  const headless = opts.headless !== undefined ? Boolean(opts.headless) : (isSsh || isHeadlessLinux);
  const writeErr = opts.writeErr ?? ((s) => process.stderr.write(s));
  const openBrowserImpl = opts.openBrowserImpl ?? ((url) => defaultOpenBrowser(url, { env }));
  const udsRequestImpl = opts.udsRequestImpl ?? udsRequest;
  const timeoutMs = opts.timeoutMs ?? LOGIN_TIMEOUT_MS;
  const registerSignalHandlers = opts.registerSignalHandlers ?? true;

  let health;
  try {
    if (typeof opts.ensureDaemon === 'function') {
      health = await opts.ensureDaemon();
    } else {
      health = await ensureProxy({
        socketPath,
        configPath,
        auditLogPath,
      });
    }
  } catch (err) {
    if (err?.code === 'protocol_mismatch') {
      return failResult('protocol_mismatch', err.message, { remediation: err.remediation || 'Run: sap restart' });
    }
    if (err?.code === 'config_missing') {
      return failResult('unknown_binding', `Binding "${bindingId}" not found`, { remediation: err.remediation });
    }
    return failResult('daemon_unavailable', err.message || 'Proxy daemon could not be started', {
      remediation: 'Run: sap doctor',
    });
  }

  const norm = normalizeDaemonVersion(health);
  if (norm.invalidVersion || compareSemver(norm.version, '0.4.0') < 0) {
    return failResult(
      'daemon_upgrade_required',
      `Running daemon (${norm.version}) does not support OAuth login (requires >= 0.4.0)`,
      { remediation: 'Upgrade and restart the sap daemon (sap restart).' },
    );
  }

  let loginToken;
  try {
    loginToken = readLoginToken(socketPath);
  } catch (err) {
    return failResult('oauth_login_token_unavailable', err.message || 'Failed to read daemon login.token', {
      remediation: 'Run: sap restart',
    });
  }

  let initRes;
  try {
    initRes = await postOAuth(socketPath, '/__oauth/init', loginToken, {
      bindingId,
      mode: device ? 'device' : noBrowser ? 'pkce' : 'auto',
      headless,
    }, udsRequestImpl);
  } catch (err) {
    return failResult('oauth_request_failed', err?.message || 'OAuth init request failed');
  }
  if (!initRes.ok) {
    return failResult(initRes.error, initRes.reason, { remediation: initRes.remediation });
  }

  if (initRes.data.flow === 'device') {
    return runDeviceFlow({
      bindingId,
      initData: initRes.data,
      socketPath,
      loginToken,
      udsRequestImpl,
      writeErr,
      registerSignalHandlers,
    });
  }

  if (initRes.data.flow === 'pkce') {
    return runPkceFlow({
      bindingId,
      initData: initRes.data,
      socketPath,
      loginToken,
      noBrowser,
      isInteractive,
      headless,
      openBrowserImpl,
      udsRequestImpl,
      writeErr,
      timeoutMs,
      registerSignalHandlers,
    });
  }

  return failResult('oauth_unsupported_flow', `Unsupported OAuth flow: ${initRes.data.flow}`);
}
