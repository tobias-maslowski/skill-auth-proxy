import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { buildCleanEnv, currentUid, resolveSystemBinary, verifyPrivateDir } from '../shared/runtime.mjs';

// ADR-0012 §4/§5: private review files under <runtimeDir>/review/ and the Quick Look viewer lifecycle.

export const REVIEW_DIR_NAME = 'review';
export const VIEWER_KILL_GRACE_MS = 1_000;
export const VIEWER_ACTIVATE_TIMEOUT_MS = 5_000;
// qlmanage started by the daemon opens behind the frontmost app; activate it by PID (argv, never interpolated).
export const ACTIVATE_JXA = [
  "ObjC['import']('AppKit');",
  'function run(argv) {',
  '  const pid = parseInt(argv[0], 10);',
  '  for (let i = 0; i < 15; i++) {',
  '    const app = $.NSRunningApplication.runningApplicationWithProcessIdentifier(pid);',
  '    if (!app.isNil()) { app.activateWithOptions($.NSApplicationActivateAllWindows); if (app.active) return; }',
  '    delay(0.2);',
  '  }',
  '}',
].join('\n');
const REVIEW_FILE_RE = /^[0-9a-f]{32}(?:\.[a-z]+)?\.txt$/;

/** Verify (and create on first use) `<runtimeDir>/review` with the runtime-dir rules: 0700, owner, realpath, no symlink. */
export function ensureReviewDir(runtimeDir, { expectedOwnerUid = currentUid() } = {}) {
  const root = verifyPrivateDir(runtimeDir, { expectedOwnerUid });
  const dir = path.join(root, REVIEW_DIR_NAME);
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  return verifyPrivateDir(dir, { expectedOwnerUid });
}

/** Write a 0600 review file with O_CREAT|O_EXCL|O_NOFOLLOW under a 128-bit random name; always `.txt`. */
export function writeReviewFile(runtimeDir, text, { kind = '', expectedOwnerUid = currentUid(), randomName = null } = {}) {
  const dir = ensureReviewDir(runtimeDir, { expectedOwnerUid });
  const name = `${randomName ?? crypto.randomBytes(16).toString('hex')}${kind ? `.${kind}` : ''}.txt`;
  if (!REVIEW_FILE_RE.test(name)) throw new Error(`Invalid review file name: ${name}`);
  const file = path.join(dir, name);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(file, flags, 0o600);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.uid !== expectedOwnerUid) throw new Error(`Untrusted review file: ${file}`);
    if ((st.mode & 0o777) !== 0o600) fs.fchmodSync(fd, 0o600);
    const buf = Buffer.from(text, 'utf8');
    let off = 0;
    while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(file); } catch {}
    throw err;
  }
  fs.closeSync(fd);
  return file;
}

export function removeReviewFile(file) {
  if (!file) return;
  try {
    const st = fs.lstatSync(file);
    if (st.isFile() || st.isSymbolicLink()) fs.unlinkSync(file);
  } catch {}
}

/** Remove leftovers from a previous daemon. Called only after the socket is bound; never follows symlinks. */
export function sweepReviewDir(runtimeDir, { expectedOwnerUid = currentUid() } = {}) {
  const dir = path.join(path.resolve(runtimeDir), REVIEW_DIR_NAME);
  try {
    fs.lstatSync(dir);
  } catch (err) {
    if (err.code === 'ENOENT') return 0;
    throw err;
  }
  verifyPrivateDir(dir, { expectedOwnerUid });
  let removed = 0;
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    try {
      const st = fs.lstatSync(p);
      if (st.isDirectory()) continue;
      fs.unlinkSync(p);
      removed++;
    } catch {}
  }
  return removed;
}

/**
 * Launch `/usr/bin/qlmanage -p -c public.plain-text <file>` with the clean env. Resolves once the process
 * has spawned; rejects if it cannot be launched.
 */
export function launchQuickLook(file, {
  strictRoot = false,
  spawnImpl = spawn,
  resolveBinaryImpl = resolveSystemBinary,
  platform = process.platform,
  killGraceMs = VIEWER_KILL_GRACE_MS,
} = {}) {
  return new Promise((resolve, reject) => {
    if (platform !== 'darwin') return reject(new Error('The request viewer requires macOS'));
    let bin;
    try {
      bin = resolveBinaryImpl('qlmanage', { dirs: ['/usr/bin'], strictRoot });
    } catch (err) {
      return reject(err);
    }
    let child;
    try {
      child = spawnImpl(bin, ['-p', '-c', 'public.plain-text', file], { stdio: 'ignore', env: buildCleanEnv() });
    } catch (err) {
      return reject(err);
    }
    let exited = false;
    let killTimer = null;
    const exitedP = new Promise((res) => {
      child.once('exit', (code, signal) => {
        exited = true;
        if (killTimer) clearTimeout(killTimer);
        res({ code, signal });
      });
    });
    const kill = () => {
      if (exited || killTimer) return;
      try { child.kill('SIGTERM'); } catch {}
      killTimer = setTimeout(() => {
        if (!exited) try { child.kill('SIGKILL'); } catch {}
      }, killGraceMs);
      killTimer.unref?.();
    };
    child.once('error', (err) => {
      if (!spawned) reject(err);
    });
    let spawned = false;
    child.once('spawn', () => {
      spawned = true;
      bringToFront(child.pid, { strictRoot, spawnImpl, resolveBinaryImpl });
      resolve({ pid: child.pid, exited: exitedP, kill });
    });
  });
}

/** Best effort: failure leaves the viewer open, just not focused. */
function bringToFront(pid, { strictRoot, spawnImpl, resolveBinaryImpl }) {
  if (!Number.isInteger(pid) || pid <= 0) return;
  try {
    const bin = resolveBinaryImpl('osascript', { dirs: ['/usr/bin'], strictRoot });
    const p = spawnImpl(bin, ['-l', 'JavaScript', '-e', ACTIVATE_JXA, String(pid)], { stdio: 'ignore', env: buildCleanEnv() });
    p.once?.('error', () => {});
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, VIEWER_ACTIVATE_TIMEOUT_MS);
    timer.unref?.();
    p.once?.('exit', () => clearTimeout(timer));
  } catch {}
}
