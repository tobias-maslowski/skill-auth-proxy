import { execFile } from 'node:child_process';
import { buildCleanEnv, resolveSystemBinary } from '../shared/runtime.mjs';

export const DEFAULT_CONFIRM_TTL_SECONDS = 120;
export const MAX_CONFIRM_TTL_SECONDS = 900;
export const CONFIRM_DIALOG_TIMEOUT_MS = 45_000;
export const CONFIRM_DIALOG_KILL_GRACE_MS = 5_000;
export const CONFIRM_QUEUE_WAIT_MS = 45_000;
export const MAX_PENDING_CONFIRMATIONS = 8;
export const NOTIFY_TIMEOUT_MS = 1_500;
export const MAX_CONCURRENT_NOTIFICATIONS = 4;

const STRIP_DISPLAY_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\u115F\u1160\u2800\u3164\uFFA0\p{Cf}\p{Cs}]/gu;
const COMBINING_FLOOD_RE = /\p{Mn}{3,}/gu;
const UNICODE_SPACE_RE = /\p{Zs}+/gu;
const MIME_ESSENCE_RE = /^[a-z0-9!#$&^_.+-]{1,31}\/[a-z0-9!#$&^_.+-]{1,32}$/;

const DIALOG_APPLESCRIPT = [
  'on run argv',
  '  set msg to item 1 of argv',
  '  set ttlSec to item 2 of argv',
  '  set timeoutSec to (item 3 of argv) as integer',
  '  activate',
  '  try',
  '    if ttlSec is "0" then',
  '      set res to display dialog msg with title "skill-auth-proxy: Confirm Write" buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" with icon caution giving up after timeoutSec',
  '      if gave up of res is true then return "TIMEOUT"',
  '      if button returned of res is "Allow" then return "ALLOW_ONCE"',
  '      return "DENIED"',
  '    else',
  '      set allowTtlBtn to "Allow (" & ttlSec & "s)"',
  '      set res to display dialog msg with title "skill-auth-proxy: Confirm Write" buttons {"Deny", "Allow Once", allowTtlBtn} default button "Deny" cancel button "Deny" with icon caution giving up after timeoutSec',
  '      if gave up of res is true then return "TIMEOUT"',
  '      set btn to button returned of res',
  '      if btn is "Allow Once" then return "ALLOW_ONCE"',
  '      if btn is allowTtlBtn then return "ALLOW_TTL"',
  '      return "DENIED"',
  '    end if',
  '  on error errMsg number errNum',
  '    if errNum is -128 then return "DENIED"',
  '    error errMsg number errNum',
  '  end try',
  'end run',
].join('\n');

const NOTIFY_APPLESCRIPT = [
  'on run argv',
  '  set titleText to item 1 of argv',
  '  set subtitleText to item 2 of argv',
  '  set bodyText to item 3 of argv',
  '  display notification bodyText with title titleText subtitle subtitleText',
  'end run',
].join('\n');

export function sanitizeDisplayText(raw, maxLen = 256) {
  const cleaned = String(raw ?? '')
    .replace(STRIP_DISPLAY_RE, '')
    .replace(COMBINING_FLOOD_RE, '')
    .replace(UNICODE_SPACE_RE, ' ')
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return cleaned.slice(0, Math.max(0, maxLen - 1)) + '…';
}

export function extractMimeEssence(rawContentType) {
  if (typeof rawContentType !== 'string' || !rawContentType) return null;
  const semiIdx = rawContentType.indexOf(';');
  const essence = (semiIdx === -1 ? rawContentType : rawContentType.slice(0, semiIdx)).trim().toLowerCase();
  return MIME_ESSENCE_RE.test(essence) ? essence : null;
}

export function mergeConfirmConfigs(a, b) {
  if (!a) return b || null;
  if (!b) return a || null;
  if (a.mode === 'dialog' || b.mode === 'dialog') {
    const byPattern = new Map();
    for (const src of [a, b]) {
      if (src.mode !== 'dialog') continue;
      for (const entry of src.matchedPatterns ?? []) {
        const prev = byPattern.get(entry.pattern);
        if (!prev) {
          byPattern.set(entry.pattern, { ...entry });
        } else {
          byPattern.set(entry.pattern, {
            ...prev,
            display: prev.display ?? entry.display,
            ttlSeconds: Math.min(prev.ttlSeconds, entry.ttlSeconds),
          });
        }
      }
    }
    const matchedPatterns = Array.from(byPattern.values()).sort((x, y) => (x.pattern < y.pattern ? -1 : x.pattern > y.pattern ? 1 : 0));
    const effectiveTtlSeconds = matchedPatterns.length > 0 ? Math.min(...matchedPatterns.map((x) => x.ttlSeconds)) : 0;
    return { mode: 'dialog', matchedPatterns, effectiveTtlSeconds };
  }
  if (a.mode === 'notify' || b.mode === 'notify') {
    return { mode: 'notify', matchedPatterns: [], effectiveTtlSeconds: 0 };
  }
  return null;
}

export function buildDialogMessage({
  bindingId,
  origin,
  method,
  pathname,
  queryKeys = [],
  bodyBytes = 0,
  contentType = null,
  cachePatterns = [],
  effectiveTtlSeconds = 0,
  graphql = null,
}) {
  const safeKeys = Array.isArray(queryKeys) && queryKeys.length > 0
    ? sanitizeDisplayText(queryKeys.map((k) => sanitizeDisplayText(k, 48)).filter(Boolean).join(', '), 128) || '(none)'
    : '(none)';
  const mime = extractMimeEssence(contentType);
  const bodyLine = mime ? `${bodyBytes} bytes (${mime})` : `${bodyBytes} bytes`;
  const lines = [
    `Binding: ${sanitizeDisplayText(bindingId, 64)}`,
    `Origin: ${sanitizeDisplayText(origin, 128)}`,
    `Request: ${sanitizeDisplayText(method, 16)} ${sanitizeDisplayText(pathname, 256)}`,
  ];
  if (graphql && typeof graphql === 'object' && graphql.operationType) {
    const opType = sanitizeDisplayText(graphql.operationType, 16);
    const opName = graphql.operationName ? ` ${sanitizeDisplayText(graphql.operationName, 64)}` : '';
    let fields = '(none)';
    if (Array.isArray(graphql.rootFields) && graphql.rootFields.length > 0) {
      const sanitized = graphql.rootFields.map((f) => sanitizeDisplayText(f, 64)).filter(Boolean);
      const shown = sanitized.slice(0, 16);
      const extra = sanitized.length - shown.length;
      const suffix = extra > 0 ? ` (+${extra} more)` : '';
      const maxPrefixLen = Math.max(16, 160 - suffix.length);
      fields = sanitizeDisplayText(shown.join(', '), maxPrefixLen) + suffix;
    }
    lines.push(`GraphQL: ${opType}${opName} (${fields})`);
  }
  lines.push(
    `Query keys: ${safeKeys}`,
    `Body: ${bodyLine}`,
  );
  if (effectiveTtlSeconds > 0 && Array.isArray(cachePatterns) && cachePatterns.length > 0) {
    const scope = sanitizeDisplayText(cachePatterns.join(', '), 160);
    lines.push(`Cache scope if allowed: ${sanitizeDisplayText(method, 16)} ${scope} (${effectiveTtlSeconds}s)`);
  }
  return lines.join('\n');
}

function runOsascriptWithAbort(osascriptBin, args, { timeoutMs, signal, execFileImpl = execFile }) {
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let killTimer = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (killTimer) clearTimeout(killTimer);
      signal?.removeEventListener('abort', onAbort);
      resolve(result);
    };

    let child;
    const terminateChild = () => {
      if (!child || child.killed || killTimer) return;
      try { child.kill('SIGTERM'); } catch {}
      killTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
      }, 1000);
      killTimer.unref?.();
    };

    const onAbort = () => {
      aborted = true;
      terminateChild();
    };

    if (signal?.aborted) {
      return resolve({ ok: false, aborted: true, timedOut: false, stdout: '', stderr: '' });
    }
    signal?.addEventListener('abort', onAbort, { once: true });

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      terminateChild();
    }, timeoutMs);
    timeoutTimer.unref?.();

    try {
      child = execFileImpl(
        osascriptBin,
        args,
        { env: buildCleanEnv(), maxBuffer: 64 * 1024 },
        (err, stdout, stderr) => {
          finish({
            ok: !err,
            aborted,
            timedOut,
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
            err,
          });
        },
      );
    } catch (err) {
      finish({ ok: false, aborted, timedOut, stdout: '', stderr: '', err });
    }
  });
}

export async function defaultOsascriptDialog({
  message,
  effectiveTtlSeconds = 0,
  timeoutMs = CONFIRM_DIALOG_TIMEOUT_MS,
  signal,
  strictRoot = false,
  execFileImpl = execFile,
  resolveBinaryImpl = resolveSystemBinary,
  platform = process.platform,
}) {
  if (platform !== 'darwin') {
    return { outcome: 'unavailable', reason: 'Native confirmation dialogs are only supported on macOS' };
  }
  let osascriptBin;
  try {
    osascriptBin = resolveBinaryImpl('osascript', { dirs: ['/usr/bin'], strictRoot });
  } catch (err) {
    return { outcome: 'unavailable', reason: err.message };
  }
  const ttl = Number.isInteger(effectiveTtlSeconds) && effectiveTtlSeconds > 0 ? effectiveTtlSeconds : 0;
  const appleTimeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const res = await runOsascriptWithAbort(
    osascriptBin,
    ['-e', DIALOG_APPLESCRIPT, '--', message, String(ttl), String(appleTimeoutSec)],
    { timeoutMs: timeoutMs + CONFIRM_DIALOG_KILL_GRACE_MS, signal, execFileImpl },
  );
  if (res.aborted) return { outcome: 'client_disconnected' };
  if (res.timedOut) return { outcome: 'timeout' };
  if (!res.ok) return { outcome: 'unavailable', reason: 'Native confirmation dialog failed or no GUI session is available' };

  const token = res.stdout.trim();
  if (token === 'ALLOW_ONCE') return { outcome: 'approved' };
  if (token === 'ALLOW_TTL') return { outcome: 'approved_cached' };
  if (token === 'DENIED') return { outcome: 'denied' };
  if (token === 'TIMEOUT') return { outcome: 'timeout' };
  return { outcome: 'unavailable', reason: 'Confirmation dialog returned an unexpected response' };
}

export async function defaultOsascriptNotify({
  title,
  subtitle,
  message,
  timeoutMs = NOTIFY_TIMEOUT_MS,
  strictRoot = false,
  execFileImpl = execFile,
  resolveBinaryImpl = resolveSystemBinary,
  platform = process.platform,
}) {
  if (platform !== 'darwin') {
    return { ok: false, reason: 'Notifications require macOS' };
  }
  let osascriptBin;
  try {
    osascriptBin = resolveBinaryImpl('osascript', { dirs: ['/usr/bin'], strictRoot });
  } catch (err) {
    return { ok: false, reason: err.message };
  }
  const res = await runOsascriptWithAbort(
    osascriptBin,
    [
      '-e',
      NOTIFY_APPLESCRIPT,
      '--',
      sanitizeDisplayText(title, 64),
      sanitizeDisplayText(subtitle, 96),
      sanitizeDisplayText(message, 256),
    ],
    { timeoutMs, execFileImpl },
  );
  return res.ok ? { ok: true } : { ok: false, reason: 'Notification dispatch failed' };
}

export function createConfirmationManager({
  confirmImpl = defaultOsascriptDialog,
  notifyImpl = defaultOsascriptNotify,
  strictRoot = false,
  now = () => Date.now(),
  maxPending = MAX_PENDING_CONFIRMATIONS,
  dialogTimeoutMs = CONFIRM_DIALOG_TIMEOUT_MS,
  queueWaitMs = CONFIRM_QUEUE_WAIT_MS,
  notifyTimeoutMs = NOTIFY_TIMEOUT_MS,
  maxConcurrentNotifications = MAX_CONCURRENT_NOTIFICATIONS,
} = {}) {
  const approvalCache = new Map();
  const queue = [];
  let activeCount = 0;
  let activeAbort = null;
  let activeNotifications = 0;
  let shuttingDown = false;

  const cacheKey = (bindingId, method, pattern) => `${bindingId}\0${method}\0${pattern}`;

  function isCacheApproved(bindingId, method, matchedPatterns) {
    if (!Array.isArray(matchedPatterns) || matchedPatterns.length === 0) return false;
    const t = now();
    for (const { pattern } of matchedPatterns) {
      const key = cacheKey(bindingId, method, pattern);
      const entry = approvalCache.get(key);
      if (!entry || t >= entry.expiresAt) {
        if (entry) approvalCache.delete(key);
        return false;
      }
    }
    return true;
  }

  function recordCacheApproval(bindingId, method, matchedPatterns, effectiveTtlSeconds) {
    if (!effectiveTtlSeconds || effectiveTtlSeconds <= 0) return;
    const t = now();
    for (const { pattern, ttlSeconds } of matchedPatterns) {
      if (!ttlSeconds || ttlSeconds <= 0) continue;
      const key = cacheKey(bindingId, method, pattern);
      const existing = approvalCache.get(key)?.expiresAt ?? 0;
      const next = Math.min(t + ttlSeconds * 1000, Math.max(existing, t + effectiveTtlSeconds * 1000));
      approvalCache.set(key, { expiresAt: next });
    }
  }

  async function sendNotification({ title, subtitle, message }) {
    if (shuttingDown || typeof notifyImpl !== 'function') {
      return { ok: false, outcome: 'notify_failed' };
    }
    if (activeNotifications >= maxConcurrentNotifications) {
      return { ok: false, outcome: 'notify_throttled' };
    }
    activeNotifications++;
    try {
      const res = await notifyImpl({
        title: sanitizeDisplayText(title, 64),
        subtitle: sanitizeDisplayText(subtitle, 96),
        message: sanitizeDisplayText(message, 256),
        timeoutMs: notifyTimeoutMs,
        strictRoot,
      });
      return res?.ok ? { ok: true, outcome: 'notified' } : { ok: false, outcome: 'notify_failed' };
    } catch {
      return { ok: false, outcome: 'notify_failed' };
    } finally {
      activeNotifications--;
    }
  }

  function drainQueue() {
    while (activeCount === 0 && queue.length > 0) {
      const next = queue.shift();
      clearTimeout(next.waitTimer);
      next.signal?.removeEventListener('abort', next.onAbort);
      if (next.settled) continue;
      runDialogSlot(next);
    }
  }

  async function runDialogSlot(item) {
    const { req, signal, resolve } = item;
    if (shuttingDown) {
      item.settled = true;
      resolve({
        ok: false,
        mode: 'dialog',
        outcome: 'unavailable',
        status: 503,
        code: 'proxy_shutting_down',
        reason: 'Proxy daemon is shutting down',
        remediation: 'Retry the request.',
      });
      drainQueue();
      return;
    }
    if (signal?.aborted) {
      item.settled = true;
      resolve({
        ok: false,
        mode: 'dialog',
        outcome: 'client_disconnected',
        status: 499,
        code: 'client_disconnected',
        reason: 'Client disconnected while awaiting confirmation',
      });
      drainQueue();
      return;
    }
    if (isCacheApproved(req.bindingId, req.method, req.confirm.matchedPatterns)) {
      item.settled = true;
      resolve({ ok: true, mode: 'dialog', outcome: 'cached' });
      drainQueue();
      return;
    }

    activeCount = 1;
    const dialogAbort = new AbortController();
    activeAbort = dialogAbort;
    const forwardAbort = () => dialogAbort.abort('client_disconnected');
    signal?.addEventListener('abort', forwardAbort, { once: true });

    try {
      const cachePatterns = req.confirm.matchedPatterns.map((p) => p.display ?? p.pattern);
      const effectiveTtlSeconds = req.confirm.effectiveTtlSeconds ?? 0;
      const message = buildDialogMessage({
        bindingId: req.bindingId,
        origin: req.origin,
        method: req.method,
        pathname: req.pathname,
        queryKeys: req.queryKeys,
        bodyBytes: req.bodyBytes,
        contentType: req.contentType,
        cachePatterns,
        effectiveTtlSeconds,
        graphql: req.graphql ?? null,
      });

      const res = await confirmImpl({
        bindingId: req.bindingId,
        origin: req.origin,
        method: req.method,
        pathname: req.pathname,
        queryKeys: req.queryKeys,
        bodyBytes: req.bodyBytes,
        contentType: req.contentType,
        graphql: req.graphql ?? null,
        message,
        effectiveTtlSeconds,
        cachePatterns,
        timeoutMs: dialogTimeoutMs,
        signal: dialogAbort.signal,
        strictRoot,
      });

      item.settled = true;
      if (shuttingDown) {
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'unavailable',
          status: 503,
          code: 'proxy_shutting_down',
          reason: 'Proxy daemon is shutting down',
          remediation: 'Retry the request.',
        });
      } else if (signal?.aborted || res?.outcome === 'client_disconnected') {
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'client_disconnected',
          status: 499,
          code: 'client_disconnected',
          reason: 'Client disconnected while awaiting confirmation',
        });
      } else if (res?.outcome === 'approved') {
        resolve({ ok: true, mode: 'dialog', outcome: 'approved' });
      } else if (res?.outcome === 'approved_cached') {
        if (effectiveTtlSeconds > 0) {
          recordCacheApproval(req.bindingId, req.method, req.confirm.matchedPatterns, effectiveTtlSeconds);
          resolve({ ok: true, mode: 'dialog', outcome: 'approved_cached' });
        } else {
          resolve({ ok: true, mode: 'dialog', outcome: 'approved' });
        }
      } else if (res?.outcome === 'denied') {
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'denied',
          status: 403,
          code: 'confirmation_denied',
          reason: `User denied ${req.method} ${req.pathname} on binding "${req.bindingId}"`,
          remediation: 'Re-run and approve the confirmation dialog if this write was intended.',
        });
      } else if (res?.outcome === 'timeout') {
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'timeout',
          status: 408,
          code: 'confirmation_timeout',
          reason: `Confirmation dialog timed out for ${req.method} ${req.pathname}`,
          remediation: 'Re-run and respond to the macOS confirmation dialog within 45 seconds.',
        });
      } else {
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'unavailable',
          status: 403,
          code: 'confirmation_unavailable',
          reason: res?.reason || 'Native confirmation dialog is unavailable in this environment',
          remediation: 'Ensure the sap daemon runs in an interactive macOS GUI session.',
        });
      }
    } catch {
      item.settled = true;
      resolve({
        ok: false,
        mode: 'dialog',
        outcome: 'unavailable',
        status: 403,
        code: 'confirmation_unavailable',
        reason: 'Native confirmation dialog failed',
        remediation: 'Ensure the sap daemon runs in an interactive macOS GUI session.',
      });
    } finally {
      signal?.removeEventListener('abort', forwardAbort);
      if (activeAbort === dialogAbort) activeAbort = null;
      activeCount = 0;
      drainQueue();
    }
  }

  async function confirmRequest(req, { signal } = {}) {
    if (!req?.confirm?.mode) {
      return { ok: true, mode: null, outcome: null };
    }
    if (req.confirm.mode === 'notify') {
      const gqlSuffix = req.graphql?.operationType === 'mutation' && Array.isArray(req.graphql.rootFields) && req.graphql.rootFields.length > 0
        ? ` — ${sanitizeDisplayText(req.graphql.rootFields.join(', '), 96)}`
        : '';
      const res = await sendNotification({
        title: 'skill-auth-proxy',
        subtitle: `${req.bindingId}: ${req.method}`,
        message: `${req.origin}${req.pathname}${gqlSuffix}`,
      });
      return { ok: true, mode: 'notify', outcome: res.outcome };
    }
    if (shuttingDown) {
      return {
        ok: false,
        mode: 'dialog',
        outcome: 'unavailable',
        status: 503,
        code: 'proxy_shutting_down',
        reason: 'Proxy daemon is shutting down',
        remediation: 'Retry the request.',
      };
    }
    if (isCacheApproved(req.bindingId, req.method, req.confirm.matchedPatterns)) {
      return { ok: true, mode: 'dialog', outcome: 'cached' };
    }
    if (signal?.aborted) {
      return {
        ok: false,
        mode: 'dialog',
        outcome: 'client_disconnected',
        status: 499,
        code: 'client_disconnected',
        reason: 'Client disconnected before confirmation',
      };
    }
    if (activeCount + queue.length >= maxPending) {
      return {
        ok: false,
        mode: 'dialog',
        outcome: 'queue_full',
        status: 429,
        code: 'confirmation_queue_full',
        reason: `Too many pending confirmation dialogs (limit ${maxPending})`,
        remediation: 'Wait for pending write confirmations to complete and retry.',
      };
    }

    return new Promise((resolve) => {
      const item = { req, signal, resolve, settled: false, waitTimer: null, onAbort: null };
      item.onAbort = () => {
        if (item.settled) return;
        item.settled = true;
        clearTimeout(item.waitTimer);
        const idx = queue.indexOf(item);
        if (idx !== -1) queue.splice(idx, 1);
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'client_disconnected',
          status: 499,
          code: 'client_disconnected',
          reason: 'Client disconnected while queued for confirmation',
        });
      };
      item.waitTimer = setTimeout(() => {
        if (item.settled) return;
        item.settled = true;
        signal?.removeEventListener('abort', item.onAbort);
        const idx = queue.indexOf(item);
        if (idx !== -1) queue.splice(idx, 1);
        resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'timeout',
          status: 408,
          code: 'confirmation_timeout',
          reason: `Timed out waiting in confirmation queue for ${req.method} ${req.pathname}`,
          remediation: 'Respond to pending confirmation dialogs and retry.',
        });
      }, queueWaitMs);
      item.waitTimer.unref?.();
      signal?.addEventListener('abort', item.onAbort, { once: true });
      queue.push(item);
      drainQueue();
    });
  }

  function evictExpired() {
    const t = now();
    for (const [k, entry] of approvalCache.entries()) {
      if (t >= entry.expiresAt) approvalCache.delete(k);
    }
  }

  function shutdown() {
    shuttingDown = true;
    approvalCache.clear();
    activeAbort?.abort('shutdown');
    while (queue.length > 0) {
      const item = queue.shift();
      clearTimeout(item.waitTimer);
      item.signal?.removeEventListener('abort', item.onAbort);
      if (!item.settled) {
        item.settled = true;
        item.resolve({
          ok: false,
          mode: 'dialog',
          outcome: 'unavailable',
          status: 503,
          code: 'proxy_shutting_down',
          reason: 'Proxy daemon is shutting down',
          remediation: 'Retry the request.',
        });
      }
    }
  }

  return {
    confirmRequest,
    isCacheApproved,
    sendNotification,
    evictExpired,
    shutdown,
    getPendingCount: () => activeCount + queue.length,
  };
}
