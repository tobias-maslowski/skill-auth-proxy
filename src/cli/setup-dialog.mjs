import { execFile } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import {
  CONFIRM_DECISION_TIMEOUT_MS,
  CONFIRM_DIALOG_KILL_GRACE_MS,
  runOsascriptWithAbort,
  sanitizeDisplayText,
} from '../proxy/confirm.mjs';
import { launchQuickLook, removeReviewFile, writeReviewFile } from '../proxy/review-viewer.mjs';
import { resolveSystemBinary } from '../shared/runtime.mjs';

// ADR-0015 §10.2: native approval dialog for `sap setup --dialog`, reusing the ADR-0012 mechanics.

export const SETUP_VIEW_BUTTON = 'View Changes…';
export const SETUP_DIALOG_TITLE = 'skill-auth-proxy: Review Setup Changes';
export const MAX_DIALOG_ESCALATIONS = 10;
export const ESCALATION_MAX_CHARS = 100;
// ADR-0012 §1: shown last in every setup dialog and review.
export const POLICY_BOUNDARY_STATEMENT =
  "sap's URL policy only narrows which requests are sent; the credential's server-side permissions are the authorization boundary.";

// Static scripts: the message is read from a 0600 file; argv carries only its path and the timeout (ADR-0012 §4).
const scriptFor = (buttons, offerApply) => [
  'on run argv',
  '  set msgPath to item 1 of argv',
  '  set timeoutSec to (item 2 of argv) as integer',
  '  set msg to read (POSIX file msgPath) as «class utf8»',
  `  set viewBtn to "${SETUP_VIEW_BUTTON}"`,
  '  activate',
  '  try',
  `    set res to display dialog msg with title "${SETUP_DIALOG_TITLE}" buttons ${buttons} default button "Cancel" cancel button "Cancel" with icon caution giving up after timeoutSec`,
  '    if gave up of res is true then return "TIMEOUT"',
  '    set btn to button returned of res',
  ...(offerApply ? ['    if btn is "Apply" then return "APPLY"'] : []),
  '    if btn is viewBtn then return "VIEW"',
  '    return "CANCEL"',
  '  on error errMsg number errNum',
  '    if errNum is -128 then return "CANCEL"',
  '    error errMsg number errNum',
  '  end try',
  'end run',
].join('\n');

// No blind Apply: the first dialog never offers it.
export const SETUP_REVIEW_APPLESCRIPT = scriptFor('{"Cancel", viewBtn}', false);
export const SETUP_APPLY_APPLESCRIPT = scriptFor('{"Cancel", viewBtn, "Apply"}', true);

/** Fail-closed pre-flight, before any planning or dialog: macOS, not SSH, `/usr/bin/osascript` present. */
export function checkDialogAvailable({ platform = process.platform, env = process.env, resolveBinaryImpl = resolveSystemBinary } = {}) {
  if (platform !== 'darwin') return { ok: false, reason: 'Native setup dialogs are only supported on macOS' };
  if (env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY) {
    return { ok: false, reason: 'Native setup dialogs are not available in an SSH session' };
  }
  try {
    resolveBinaryImpl('osascript', { dirs: ['/usr/bin'] });
  } catch (err) {
    return { ok: false, reason: `osascript is unavailable: ${sanitizeDisplayText(err.message, 160)}` };
  }
  return { ok: true };
}

/** One dialog. Returns `{ outcome: 'apply' | 'view' | 'cancel' | 'timeout' | 'unavailable' }`. */
export async function defaultSetupDialog({
  messagePath,
  offerApply = false,
  timeoutMs = CONFIRM_DECISION_TIMEOUT_MS,
  signal,
  execFileImpl = execFile,
  resolveBinaryImpl = resolveSystemBinary,
  platform = process.platform,
}) {
  if (platform !== 'darwin') return { outcome: 'unavailable', reason: 'Native setup dialogs are only supported on macOS' };
  if (typeof messagePath !== 'string' || !messagePath) return { outcome: 'unavailable', reason: 'Dialog message file is unavailable' };
  let bin;
  try {
    bin = resolveBinaryImpl('osascript', { dirs: ['/usr/bin'] });
  } catch (err) {
    return { outcome: 'unavailable', reason: err.message };
  }
  const appleTimeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const res = await runOsascriptWithAbort(
    bin,
    ['-e', offerApply ? SETUP_APPLY_APPLESCRIPT : SETUP_REVIEW_APPLESCRIPT, '--', messagePath, String(appleTimeoutSec)],
    { timeoutMs: timeoutMs + CONFIRM_DIALOG_KILL_GRACE_MS, signal, execFileImpl },
  );
  if (res.aborted || res.timedOut) return { outcome: 'timeout' };
  if (!res.ok) return { outcome: 'unavailable', reason: 'Native setup dialog failed or no GUI session is available' };
  const token = res.stdout.trim();
  if (token === 'APPLY') return { outcome: 'apply' };
  if (token === 'VIEW') return { outcome: 'view' };
  if (token === 'CANCEL') return { outcome: 'cancel' };
  if (token === 'TIMEOUT') return { outcome: 'timeout' };
  return { outcome: 'unavailable', reason: 'Setup dialog returned an unexpected response' };
}

/** Dialog text: trusted labels, sanitised values, escalations cut at 100 characters, boundary statement last. */
export function buildSetupDialogMessage({
  pluginId,
  heading,
  bindings = [],
  counts = {},
  escalations = [],
  configPath = null,
  offerApply = false,
  errorLine = null,
}) {
  const lines = [];
  if (errorLine) lines.push(`⚠ ${sanitizeDisplayText(errorLine, 160)}`);
  lines.push(`${sanitizeDisplayText(heading, 64)}: ${sanitizeDisplayText(pluginId, 64)}`);
  const ids = bindings.map((b) => sanitizeDisplayText(b, 64)).filter(Boolean);
  lines.push(`Bindings: ${ids.length ? sanitizeDisplayText(ids.join(', '), 200) : '(none)'}`);
  if (configPath) lines.push(`File: ${sanitizeDisplayText(configPath, 160)}`);
  const n = (k) => (Number.isInteger(counts[k]) && counts[k] > 0 ? counts[k] : 0);
  lines.push(`Changes: ${n('added')} added, ${n('updated')} updated, ${n('removed')} removed, ${n('dropped')} overlay rules dropped`);
  if (escalations.length) {
    lines.push('Highlighted changes (a reading aid, not a safety check):');
    for (const e of escalations.slice(0, MAX_DIALOG_ESCALATIONS)) lines.push(`• ${sanitizeDisplayText(e, ESCALATION_MAX_CHARS)}`);
    if (escalations.length > MAX_DIALOG_ESCALATIONS) {
      lines.push(`(+${escalations.length - MAX_DIALOG_ESCALATIONS} more — see "${SETUP_VIEW_BUTTON}")`);
    }
  } else {
    lines.push('No changes were highlighted. Highlighting is a reading aid, not a safety check; read the full review.');
  }
  lines.push(
    offerApply
      ? 'Click Apply to write hosts.json and restart a running sap daemon; Return cancels.'
      : `Click "${SETUP_VIEW_BUTTON}" to read the full review. Apply is offered after that; Return cancels.`,
  );
  lines.push(POLICY_BOUNDARY_STATEMENT);
  return lines.join('\n');
}

/**
 * Setup approver backed by the native dialog. `approve` resolves to
 * `{ outcome: 'apply' | 'cancel' | 'timeout' | 'unavailable', reason?, reviewOpened }`; it never writes hosts.json.
 */
export function createSetupDialogApprover({
  runtimeDir,
  platform = process.platform,
  env = process.env,
  resolveBinaryImpl = resolveSystemBinary,
  dialogImpl = (opts) => defaultSetupDialog({ ...opts, platform, resolveBinaryImpl }),
  viewerImpl = ({ file }) => launchQuickLook(file, { platform, resolveBinaryImpl }),
  reviewFiles = { write: writeReviewFile, remove: removeReviewFile },
  timeoutMs = CONFIRM_DECISION_TIMEOUT_MS,
  monoNow = () => performance.now(),
} = {}) {
  return {
    preflight: () => checkDialogAvailable({ platform, env, resolveBinaryImpl }),
    async approve({ fullText, signal = null, ...summary }) {
      const deadline = monoNow() + timeoutMs;
      const abort = new AbortController();
      let abortReason = null;
      const triggerAbort = (reason) => {
        if (!abortReason) abortReason = reason;
        if (!abort.signal.aborted) abort.abort(reason);
      };
      const onExternalAbort = () => triggerAbort('signal');
      if (signal?.aborted) return { outcome: 'cancel', reviewOpened: false };
      signal?.addEventListener('abort', onExternalAbort, { once: true });
      const deadlineTimer = setTimeout(() => triggerAbort('deadline'), timeoutMs);
      deadlineTimer.unref?.();
      const expired = () => abort.signal.aborted || deadline - monoNow() <= 0;
      const abortOutcome = () => (abortReason === 'signal' ? 'cancel' : 'timeout');
      const session = { msgFile: null, viewFile: null, viewer: null, reviewOpened: false };
      const done = (outcome, reason) => ({ outcome, ...(reason ? { reason } : {}), reviewOpened: session.reviewOpened });
      let errorLine = null;
      try {
        for (;;) {
          if (expired()) return done(abortOutcome());
          const offerApply = session.reviewOpened;
          const message = buildSetupDialogMessage({ ...summary, offerApply, errorLine });
          errorLine = null;
          try {
            session.msgFile = reviewFiles.write(runtimeDir, message, { kind: 'msg' });
          } catch (err) {
            return done('unavailable', `Could not prepare the dialog message: ${sanitizeDisplayText(err.message, 160)}`);
          }
          let res;
          try {
            res = await dialogImpl({ messagePath: session.msgFile, offerApply, timeoutMs: Math.max(1, Math.ceil(deadline - monoNow())), signal: abort.signal });
          } finally {
            reviewFiles.remove(session.msgFile);
            session.msgFile = null;
          }
          // No late Apply once the decision deadline has passed or signal aborted.
          if (expired()) return done(abortOutcome());
          const outcome = res?.outcome;
          if (outcome === 'apply') {
            if (!offerApply) return done('unavailable', 'The dialog returned Apply before the review was opened');
            return done('apply');
          }
          if (outcome === 'cancel' || outcome === 'timeout') return done(outcome);
          if (outcome !== 'view') return done('unavailable', res?.reason || 'Native setup dialog is unavailable');
          if (!session.viewFile) {
            try {
              session.viewFile = reviewFiles.write(runtimeDir, fullText);
            } catch (err) {
              errorLine = `Could not prepare the review: ${sanitizeDisplayText(err.message, 120)}`;
              continue;
            }
          }
          try {
            session.viewer = await viewerImpl({ file: session.viewFile });
          } catch {
            session.viewer = null;
            errorLine = 'The review viewer (Quick Look) could not be opened.';
            continue;
          }
          const viewerWait = await new Promise((resolve) => {
            if (abort.signal.aborted) return resolve({ why: 'abort' });
            const onAbort = () => resolve({ why: 'abort' });
            abort.signal.addEventListener('abort', onAbort, { once: true });
            Promise.resolve(session.viewer.exited).then(
              (exit) => { abort.signal.removeEventListener('abort', onAbort); resolve({ why: 'exited', exit }); },
              () => { abort.signal.removeEventListener('abort', onAbort); resolve({ why: 'failed' }); },
            );
          });
          if (viewerWait.why !== 'exited') session.viewer?.kill?.();
          session.viewer = null;
          if (viewerWait.why === 'abort') return done(abortOutcome());
          const exitCode = viewerWait.exit?.code;
          const exitSignal = viewerWait.exit?.signal;
          if (viewerWait.why === 'failed' || exitCode !== 0 || (exitSignal != null && exitSignal !== '')) {
            errorLine = 'The review viewer (Quick Look) exited unexpectedly before the review could be read.';
            continue;
          }
          session.reviewOpened = true;
        }
      } finally {
        clearTimeout(deadlineTimer);
        signal?.removeEventListener('abort', onExternalAbort);
        session.viewer?.kill?.();
        reviewFiles.remove(session.msgFile);
        reviewFiles.remove(session.viewFile);
      }
    },
  };
}
