import { execFile } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { buildCleanEnv, resolveSystemBinary } from '../shared/runtime.mjs';
import {
  COMBINING_FLOOD_RE,
  NOT_REVIEWABLE,
  STRIP_DISPLAY_RE,
  UNICODE_SPACE_RE,
  UNTRUSTED_BEGIN,
  UNTRUSTED_END,
  redactText,
  renderFullView,
  renderPreview,
} from './review-render.mjs';
import { launchQuickLook, removeReviewFile, writeReviewFile } from './review-viewer.mjs';

export const DEFAULT_CONFIRM_TTL_SECONDS = 120;
export const MAX_CONFIRM_TTL_SECONDS = 900;
// ADR-0012 §6: one monotonic decision deadline per request, from queue admission (queue wait, dialogs, viewer).
export const CONFIRM_DECISION_TIMEOUT_MS = 180_000;
export const CONFIRM_DIALOG_KILL_GRACE_MS = 5_000;
export const MAX_PENDING_CONFIRMATIONS = 8;
export const NOTIFY_TIMEOUT_MS = 1_500;
export const MAX_CONCURRENT_NOTIFICATIONS = 4;
export const MAX_TARGET_URL_CHARS = 256;
export const TTL_WARNING_LINE = '⚠ A value above 0 sends later matching requests without review.';
export const VIEW_BUTTON = 'View Request…';

const MIME_ESSENCE_RE = /^[a-z0-9!#$&^_.+-]{1,31}\/[a-z0-9!#$&^_.+-]{1,32}$/;
const TTL_INPUT_RE = /^\d+$/;

// Static script: the message is read from a 0600 file (argv carries only its path, the max TTL, and the timeout),
// so request content never appears in process listings (ADR-0012 §4).
const DIALOG_APPLESCRIPT = [
  'on run argv',
  '  set msgPath to item 1 of argv',
  '  set ttlMax to item 2 of argv',
  '  set timeoutSec to (item 3 of argv) as integer',
  '  set msg to read (POSIX file msgPath) as «class utf8»',
  `  set viewBtn to "${VIEW_BUTTON}"`,
  '  activate',
  '  try',
  '    if ttlMax is "0" then',
  '      set res to display dialog msg with title "skill-auth-proxy: Confirm Write" buttons {"Deny", viewBtn, "Allow"} default button "Deny" cancel button "Deny" with icon caution giving up after timeoutSec',
  '    else',
  '      set res to display dialog msg with title "skill-auth-proxy: Confirm Write" default answer "0" buttons {"Deny", viewBtn, "Allow"} default button "Deny" cancel button "Deny" with icon caution giving up after timeoutSec',
  '    end if',
  '    if gave up of res is true then return "TIMEOUT"',
  '    set btn to button returned of res',
  '    if btn is "Allow" then',
  '      if ttlMax is "0" then return "ALLOW" & linefeed & "0"',
  '      return "ALLOW" & linefeed & (text returned of res)',
  '    end if',
  '    if btn is viewBtn then return "VIEW"',
  '    return "DENIED"',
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

/**
 * Validate the TTL field (ADR-0012 §4): trimmed, `/^\d+$/`, at most `maxSeconds`. Never widens approval.
 */
export function parseTtlInput(raw, maxSeconds) {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!TTL_INPUT_RE.test(text)) {
    return { ok: false, error: `Invalid duration "${sanitizeDisplayText(raw, 16)}": enter whole seconds from 0 to ${maxSeconds}.` };
  }
  const seconds = Number(text);
  if (!Number.isSafeInteger(seconds) || seconds > maxSeconds) {
    return { ok: false, error: `Duration ${sanitizeDisplayText(text, 16)} exceeds the maximum of ${maxSeconds} seconds.` };
  }
  return { ok: true, seconds };
}

/**
 * Dialog text (ADR-0012 §4): trusted header, delimited untrusted preview, trusted footer last.
 * `preview` is the result of `renderPreview`; without it only the trusted fields are shown.
 */
export function buildDialogMessage({
  bindingId,
  origin,
  method,
  targetUrl = null,
  pathname = null,
  bodyBytes = 0,
  contentType = null,
  cachePatterns = [],
  effectiveTtlSeconds = 0,
  graphql = null,
  preview = null,
  errorLine = null,
  redact = null,
}) {
  const ttl = Number.isInteger(effectiveTtlSeconds) && effectiveTtlSeconds > 0 ? effectiveTtlSeconds : 0;
  const lines = [];
  if (ttl > 0) lines.push(TTL_WARNING_LINE);
  if (errorLine) lines.push(`⚠ ${sanitizeDisplayText(errorLine, 160)}`);
  lines.push(
    `Binding: ${sanitizeDisplayText(bindingId, 64)}`,
    `Origin: ${sanitizeDisplayText(origin, 128)}`,
    `Method: ${sanitizeDisplayText(method, 16)}`,
    `Target: ${sanitizeDisplayText(redactText(targetUrl ?? pathname ?? '', redact), MAX_TARGET_URL_CHARS)}`,
  );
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
  const mime = extractMimeEssence(contentType);
  lines.push(`Body: ${bodyBytes} bytes${mime ? ` (${mime})` : ''}`);
  if (ttl > 0 && Array.isArray(cachePatterns) && cachePatterns.length > 0) {
    const scope = sanitizeDisplayText(cachePatterns.join(', '), 160);
    lines.push(`A value above 0 covers: ${sanitizeDisplayText(method, 16)} ${scope}`);
  }
  lines.push(UNTRUSTED_BEGIN);
  if (preview) {
    lines.push(...preview.lines);
    if (preview.truncated) {
      lines.push(`(truncated: request content is ${preview.totalBytes} bytes — use "${VIEW_BUTTON}" to see all of it)`);
      lines.push(...(preview.labels ?? []));
    }
  } else {
    lines.push(`${NOT_REVIEWABLE}: request content was not captured`);
  }
  lines.push(UNTRUSTED_END);
  lines.push(
    ttl > 0
      ? `Allow for (seconds, 0 = this request only, max ${ttl}). Click Allow; Return denies.`
      : 'Click Allow to send this request once; Return denies.',
  );
  return lines.join('\n');
}

export function runOsascriptWithAbort(osascriptBin, args, { timeoutMs, signal, execFileImpl = execFile, onSpawn = null }) {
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
      onSpawn?.(child);
    } catch (err) {
      finish({ ok: false, aborted, timedOut, stdout: '', stderr: '', err });
    }
  });
}

/**
 * Show one confirmation dialog. Returns `{ outcome: 'allow', ttlInput }`, `{ outcome: 'view' }`, or
 * `denied` / `timeout` / `unavailable` / `client_disconnected`.
 */
export async function defaultOsascriptDialog({
  messagePath = null,
  effectiveTtlSeconds = 0,
  timeoutMs = CONFIRM_DECISION_TIMEOUT_MS,
  signal,
  strictRoot = false,
  execFileImpl = execFile,
  resolveBinaryImpl = resolveSystemBinary,
  platform = process.platform,
  onSpawn = null,
}) {
  if (platform !== 'darwin') {
    return { outcome: 'unavailable', reason: 'Native confirmation dialogs are only supported on macOS' };
  }
  if (typeof messagePath !== 'string' || !messagePath) {
    return { outcome: 'unavailable', reason: 'Confirmation message file is unavailable' };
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
    ['-e', DIALOG_APPLESCRIPT, '--', messagePath, String(ttl), String(appleTimeoutSec)],
    { timeoutMs: timeoutMs + CONFIRM_DIALOG_KILL_GRACE_MS, signal, execFileImpl, onSpawn },
  );
  if (res.aborted) return { outcome: 'client_disconnected' };
  if (res.timedOut) return { outcome: 'timeout' };
  if (!res.ok) return { outcome: 'unavailable', reason: 'Native confirmation dialog failed or no GUI session is available' };

  const out = res.stdout.endsWith('\n') ? res.stdout.slice(0, -1) : res.stdout;
  const nl = out.indexOf('\n');
  const token = (nl === -1 ? out : out.slice(0, nl)).trim();
  if (token === 'ALLOW') return { outcome: 'allow', ttlInput: nl === -1 ? '' : out.slice(nl + 1) };
  if (token === 'VIEW') return { outcome: 'view' };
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

function defaultViewerImpl({ file, strictRoot }) {
  return launchQuickLook(file, { strictRoot });
}

const SHUTDOWN_RESULT = Object.freeze({
  ok: false,
  mode: 'dialog',
  outcome: 'unavailable',
  status: 503,
  code: 'proxy_shutting_down',
  reason: 'Proxy daemon is shutting down',
  remediation: 'Retry the request.',
});

export function createConfirmationManager({
  confirmImpl = defaultOsascriptDialog,
  notifyImpl = defaultOsascriptNotify,
  viewerImpl = defaultViewerImpl,
  runtimeDir = null,
  strictRoot = false,
  now = () => Date.now(),
  monoNow = () => performance.now(),
  maxPending = MAX_PENDING_CONFIRMATIONS,
  decisionTimeoutMs = CONFIRM_DECISION_TIMEOUT_MS,
  notifyTimeoutMs = NOTIFY_TIMEOUT_MS,
  maxConcurrentNotifications = MAX_CONCURRENT_NOTIFICATIONS,
  reviewFiles = { write: writeReviewFile, remove: removeReviewFile },
} = {}) {
  const approvalCache = new Map();
  const queue = [];
  let activeCount = 0;
  let activeAbort = null;
  let activeSession = null;
  let activeNotifications = 0;
  let shuttingDown = false;
  let reviewRuntimeDir = runtimeDir;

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

  // A shorter grant never shortens an existing one; each pattern stays capped by its own rule TTL.
  function recordCacheApproval(bindingId, method, matchedPatterns, seconds) {
    if (!seconds || seconds <= 0) return;
    const t = now();
    for (const { pattern, ttlSeconds } of matchedPatterns) {
      if (!ttlSeconds || ttlSeconds <= 0) continue;
      const key = cacheKey(bindingId, method, pattern);
      const existing = approvalCache.get(key)?.expiresAt ?? 0;
      const next = Math.min(t + ttlSeconds * 1000, Math.max(existing, t + seconds * 1000));
      approvalCache.set(key, { expiresAt: Math.max(existing, next) });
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

  const disconnectedResult = (reason = 'Client disconnected while awaiting confirmation') => ({
    ok: false,
    mode: 'dialog',
    outcome: 'client_disconnected',
    status: 499,
    code: 'client_disconnected',
    reason,
  });

  const timeoutResult = (req, reason) => ({
    ok: false,
    mode: 'dialog',
    outcome: 'timeout',
    status: 408,
    code: 'confirmation_timeout',
    reason: reason ?? `Confirmation timed out for ${req.method} ${req.pathname}`,
    remediation: `Re-run and respond to the macOS confirmation dialog within ${Math.round(decisionTimeoutMs / 1000)} seconds.`,
  });

  const unavailableResult = (reason) => ({
    ok: false,
    mode: 'dialog',
    outcome: 'unavailable',
    status: 403,
    code: 'confirmation_unavailable',
    reason: reason || 'Native confirmation dialog is unavailable in this environment',
    remediation: 'Ensure the sap daemon runs in an interactive macOS GUI session.',
  });

  function renderPreviewSafe(req) {
    if (!req.review) return null;
    try {
      return renderPreview(req.review, { redact: req.redaction ?? null });
    } catch {
      return { lines: [`${NOT_REVIEWABLE}: request content could not be rendered`], truncated: false, shownBytes: 0, totalBytes: 0, labels: [] };
    }
  }

  function fullViewText(req) {
    const headerLines = [
      'skill-auth-proxy: request under review',
      `Binding: ${req.bindingId}`,
      `Origin: ${req.origin}`,
      `Method: ${req.method}`,
      `Target: ${redactText(req.targetUrl ?? req.pathname, req.redaction)}`,
      `Body: ${req.review?.bodyBytes ?? req.bodyBytes ?? 0} bytes, sha256 ${req.review?.bodySha256 ?? '(none)'}`,
    ];
    if (!req.review) return [...headerLines, '', `${NOT_REVIEWABLE}: request content was not captured`, ''].join('\n');
    return renderFullView(req.review, { redact: req.redaction ?? null, headerLines });
  }

  // Waits for the viewer to exit; the dialog stays hidden meanwhile (ADR-0012 §5.3).
  function waitForViewer(viewer, item, signal) {
    return new Promise((resolve) => {
      const remaining = item.deadline - monoNow();
      let done = false;
      const finish = (why) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        resolve(why);
      };
      const timer = setTimeout(() => finish('deadline'), Math.max(0, remaining));
      timer.unref?.();
      const onAbort = () => finish('aborted');
      if (signal.aborted) return finish('aborted');
      signal.addEventListener('abort', onAbort, { once: true });
      Promise.resolve(viewer.exited).then(() => finish('exited'), () => finish('exited'));
    });
  }

  async function runDialogSlot(item) {
    const { req, signal, resolve } = item;
    const settle = (result) => {
      item.settled = true;
      resolve(result);
    };
    if (shuttingDown) {
      settle(SHUTDOWN_RESULT);
      drainQueue();
      return;
    }
    if (signal?.aborted) {
      settle(disconnectedResult());
      drainQueue();
      return;
    }
    if (isCacheApproved(req.bindingId, req.method, req.confirm.matchedPatterns)) {
      settle({ ok: true, mode: 'dialog', outcome: 'cached' });
      drainQueue();
      return;
    }

    activeCount = 1;
    const dialogAbort = new AbortController();
    activeAbort = dialogAbort;
    const forwardAbort = () => dialogAbort.abort('client_disconnected');
    signal?.addEventListener('abort', forwardAbort, { once: true });
    // ADR-0012 §6: the decision deadline is enforced here, not only by the dialog: the active dialog/viewer is
    // aborted at expiry, and no outcome (in particular a late Allow) is accepted once it has passed.
    let deadlineHit = false;
    const deadlineTimer = setTimeout(() => {
      deadlineHit = true;
      dialogAbort.abort('deadline');
    }, Math.max(0, item.deadline - monoNow()));
    deadlineTimer.unref?.();
    const expired = () => deadlineHit || item.deadline - monoNow() <= 0;

    const session = { viewer: null, viewFile: null, msgFile: null, reviewOpened: false };
    session.cleanup = () => {
      session.viewer?.kill?.();
      session.viewer = null;
      reviewFiles.remove(session.viewFile);
      session.viewFile = null;
      reviewFiles.remove(session.msgFile);
      session.msgFile = null;
    };
    activeSession = session;
    const withReview = (result) => (session.reviewOpened ? { ...result, reviewOpened: true } : result);

    try {
      const cachePatterns = req.confirm.matchedPatterns.map((p) => p.display ?? p.pattern);
      const effectiveTtlSeconds = req.confirm.effectiveTtlSeconds ?? 0;
      const preview = renderPreviewSafe(req);
      let errorLine = null;
      let result = null;

      while (!result) {
        if (shuttingDown) { result = SHUTDOWN_RESULT; break; }
        if (expired()) { result = timeoutResult(req); break; }
        if (signal?.aborted || dialogAbort.signal.aborted) { result = disconnectedResult(); break; }
        const remaining = item.deadline - monoNow();

        const message = buildDialogMessage({
          bindingId: req.bindingId,
          origin: req.origin,
          method: req.method,
          targetUrl: req.targetUrl ?? null,
          pathname: req.pathname,
          bodyBytes: req.bodyBytes,
          contentType: req.contentType,
          cachePatterns,
          effectiveTtlSeconds,
          graphql: req.graphql ?? null,
          preview,
          errorLine,
          redact: req.redaction ?? null,
        });
        errorLine = null;

        if (reviewRuntimeDir) {
          try {
            session.msgFile = reviewFiles.write(reviewRuntimeDir, message, { kind: 'msg' });
          } catch (err) {
            result = unavailableResult(`Could not prepare the confirmation message: ${sanitizeDisplayText(err.message, 160)}`);
            break;
          }
        }
        let res;
        try {
          res = await confirmImpl({
            bindingId: req.bindingId,
            origin: req.origin,
            method: req.method,
            pathname: req.pathname,
            targetUrl: req.targetUrl ?? null,
            queryKeys: req.queryKeys,
            bodyBytes: req.bodyBytes,
            contentType: req.contentType,
            graphql: req.graphql ?? null,
            message,
            messagePath: session.msgFile,
            effectiveTtlSeconds,
            cachePatterns,
            timeoutMs: Math.max(1, Math.ceil(remaining)),
            signal: dialogAbort.signal,
            strictRoot,
          });
        } finally {
          reviewFiles.remove(session.msgFile);
          session.msgFile = null;
        }

        if (shuttingDown) { result = SHUTDOWN_RESULT; break; }
        if (expired()) { result = timeoutResult(req, `Confirmation timed out for ${req.method} ${req.pathname} (decision deadline passed)`); break; }
        if (signal?.aborted || res?.outcome === 'client_disconnected') { result = disconnectedResult(); break; }

        const outcome = res?.outcome;
        const ttlInput = res?.ttlInput;

        if (outcome === 'allow') {
          if (effectiveTtlSeconds <= 0) {
            result = { ok: true, mode: 'dialog', outcome: 'approved' };
            break;
          }
          const parsed = parseTtlInput(ttlInput, effectiveTtlSeconds);
          if (!parsed.ok) {
            errorLine = parsed.error;
            continue;
          }
          if (expired()) {
            result = timeoutResult(req);
          } else if (parsed.seconds === 0) {
            result = { ok: true, mode: 'dialog', outcome: 'approved' };
          } else {
            recordCacheApproval(req.bindingId, req.method, req.confirm.matchedPatterns, parsed.seconds);
            result = { ok: true, mode: 'dialog', outcome: 'approved_cached', approvedSeconds: parsed.seconds };
          }
          break;
        }
        if (outcome === 'view') {
          if (!session.viewFile) {
            if (!reviewRuntimeDir) {
              errorLine = 'The request viewer is unavailable (no runtime directory).';
              continue;
            }
            try {
              session.viewFile = reviewFiles.write(reviewRuntimeDir, fullViewText(req));
            } catch (err) {
              errorLine = `Could not prepare the request view: ${sanitizeDisplayText(err.message, 120)}`;
              continue;
            }
          }
          try {
            session.viewer = await viewerImpl({ file: session.viewFile, strictRoot });
          } catch {
            session.viewer = null;
            errorLine = 'The request viewer (Quick Look) could not be opened.';
            continue;
          }
          session.reviewOpened = true;
          const why = await waitForViewer(session.viewer, item, dialogAbort.signal);
          if (why !== 'exited') session.viewer?.kill?.();
          session.viewer = null;
          if (why === 'deadline') { result = timeoutResult(req); break; }
          continue;
        }
        if (outcome === 'denied') {
          result = {
            ok: false,
            mode: 'dialog',
            outcome: 'denied',
            status: 403,
            code: 'confirmation_denied',
            reason: `User denied ${req.method} ${req.pathname} on binding "${req.bindingId}"`,
            remediation: 'Re-run and approve the confirmation dialog if this write was intended.',
          };
          break;
        }
        if (outcome === 'timeout') {
          result = timeoutResult(req, `Confirmation dialog timed out for ${req.method} ${req.pathname}`);
          break;
        }
        result = unavailableResult(res?.reason);
      }
      settle(withReview(result));
    } catch {
      settle(withReview(unavailableResult('Native confirmation dialog failed')));
    } finally {
      clearTimeout(deadlineTimer);
      session.cleanup();
      if (activeSession === session) activeSession = null;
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
    if (shuttingDown) return SHUTDOWN_RESULT;
    if (isCacheApproved(req.bindingId, req.method, req.confirm.matchedPatterns)) {
      return { ok: true, mode: 'dialog', outcome: 'cached' };
    }
    if (signal?.aborted) return disconnectedResult('Client disconnected before confirmation');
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
      const item = { req, signal, resolve, settled: false, waitTimer: null, onAbort: null, deadline: monoNow() + decisionTimeoutMs };
      item.onAbort = () => {
        if (item.settled) return;
        item.settled = true;
        clearTimeout(item.waitTimer);
        const idx = queue.indexOf(item);
        if (idx !== -1) queue.splice(idx, 1);
        resolve(disconnectedResult('Client disconnected while queued for confirmation'));
      };
      item.waitTimer = setTimeout(() => {
        if (item.settled) return;
        item.settled = true;
        signal?.removeEventListener('abort', item.onAbort);
        const idx = queue.indexOf(item);
        if (idx !== -1) queue.splice(idx, 1);
        resolve(timeoutResult(req, `Timed out waiting in confirmation queue for ${req.method} ${req.pathname}`));
      }, decisionTimeoutMs);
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
    activeSession?.cleanup();
    activeAbort?.abort('shutdown');
    while (queue.length > 0) {
      const item = queue.shift();
      clearTimeout(item.waitTimer);
      item.signal?.removeEventListener('abort', item.onAbort);
      if (!item.settled) {
        item.settled = true;
        item.resolve(SHUTDOWN_RESULT);
      }
    }
  }

  return {
    confirmRequest,
    isCacheApproved,
    sendNotification,
    evictExpired,
    shutdown,
    setRuntimeDir(dir) { reviewRuntimeDir = dir; },
    getPendingCount: () => activeCount + queue.length,
  };
}
