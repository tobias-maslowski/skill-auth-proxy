import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildCleanEnv,
  currentUid,
  defaultPaths,
  probeHealth,
  resolveSystemBinary,
  validateSocketPath,
  verifyTrustedScriptPath,
} from '../shared/runtime.mjs';
import {
  checkDaemonCompatibility,
  SAP_PROTOCOL_VERSION,
  SAP_VERSION,
} from '../shared/version.mjs';

/* global __SAP_BUNDLED__ */
const IS_BUNDLED = typeof __SAP_BUNDLED__ !== 'undefined' && __SAP_BUNDLED__ === true;
const DEFAULT_SERVER_ENTRY = IS_BUNDLED
  ? fileURLToPath(import.meta.url)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../proxy/server.mjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export { probeHealth };

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (err) { return err.code !== 'ESRCH'; }
}

function inspectLockState(dirPath, { staleMs, noOwnerGraceMs }) {
  const ownerFile = path.join(dirPath, 'owner.json');
  try {
    const owner = JSON.parse(fs.readFileSync(ownerFile, 'utf8'));
    const stale = !isPidAlive(owner.pid) || Date.now() - owner.startedAtMs > staleMs;
    return { exists: true, hasOwner: true, owner, stale };
  } catch {
    try {
      const st = fs.lstatSync(dirPath);
      return { exists: true, hasOwner: false, owner: null, stale: Date.now() - st.mtimeMs > noOwnerGraceMs };
    } catch {
      return { exists: false, hasOwner: false, owner: null, stale: false };
    }
  }
}

// Note: POSIX rename() can overwrite an empty destination directory, so a narrow window
// remains if a peer has just called mkdirSync(lockDir) and not yet written owner.json.
function tryAtomicBreakStaleLock(lockDir, expected, opts) {
  const preCheck = inspectLockState(lockDir, opts);
  if (!preCheck.exists || !preCheck.stale) return false;
  if (expected.hasOwner && preCheck.hasOwner && (preCheck.owner.pid !== expected.owner.pid || preCheck.owner.token !== expected.owner.token)) {
    return false;
  }

  const stalePath = `${lockDir}.stale.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.renameSync(lockDir, stalePath);
  } catch {
    return false;
  }

  const moved = inspectLockState(stalePath, opts);
  const matchesObserved = expected.hasOwner
    ? moved.hasOwner && moved.owner.pid === expected.owner.pid && moved.owner.token === expected.owner.token
    : !moved.hasOwner && moved.stale;

  if (matchesObserved || moved.stale) {
    try { fs.rmSync(stalePath, { recursive: true, force: true }); } catch {}
    return true;
  }

  // Fresh live owner appeared between check and rename; restore if lockDir is free, otherwise clean up.
  try {
    fs.renameSync(stalePath, lockDir);
  } catch {
    try { fs.rmSync(stalePath, { recursive: true, force: true }); } catch {}
  }
  return false;
}

export async function acquireLock(lockDir, { timeoutMs = 25_000, staleMs = 20_000, noOwnerGraceMs = 2_000 } = {}) {
  const ownerFile = path.join(lockDir, 'owner.json');
  const token = crypto.randomBytes(8).toString('hex');
  const deadline = Date.now() + timeoutMs;
  const staleOpts = { staleMs, noOwnerGraceMs };

  while (Date.now() < deadline) {
    try {
      fs.mkdirSync(lockDir, { mode: 0o700 });
      fs.writeFileSync(ownerFile, JSON.stringify({ pid: process.pid, token, startedAtMs: Date.now() }), { mode: 0o600 });
      return () => {
        try {
          const cur = JSON.parse(fs.readFileSync(ownerFile, 'utf8'));
          if (cur.pid !== process.pid || cur.token !== token) return;
        } catch {
          return;
        }
        try { fs.unlinkSync(ownerFile); } catch {}
        try { fs.rmdirSync(lockDir); } catch {}
      };
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      const state = inspectLockState(lockDir, staleOpts);
      if (!state.exists) continue;
      if (state.stale && tryAtomicBreakStaleLock(lockDir, state, staleOpts)) continue;
      await sleep(50);
    }
  }
  throw new Error(`Timed out acquiring startup lock: ${lockDir}`);
}

async function waitForIdleAndStop(socketPath, health, { maxBusyWaitMs = 2000, maxStopWaitMs = 3000 } = {}) {
  let current = health;
  if (current?.busy) {
    const busyDeadline = Date.now() + maxBusyWaitMs;
    while (Date.now() < busyDeadline && current?.ok && current.busy) {
      await sleep(50);
      current = await probeHealth(socketPath, 500);
    }
    if (!current?.ok) {
      if (!isPidAlive(health?.pid)) return { stopped: true, eperm: false };
      current = health;
    }
  }
  if (!Number.isInteger(current?.pid) || current.pid <= 0) return { stopped: false, eperm: false };
  try {
    process.kill(current.pid, 'SIGTERM');
  } catch (err) {
    if (err.code === 'ESRCH') return { stopped: true, eperm: false };
    if (err.code === 'EPERM') return { stopped: false, eperm: true };
    throw err;
  }
  const stopDeadline = Date.now() + maxStopWaitMs;
  while (Date.now() < stopDeadline) {
    if (!(await probeHealth(socketPath, 200))) return { stopped: true, eperm: false };
    await sleep(50);
  }
  return { stopped: false, eperm: false };
}

function makeProtocolMismatchError(compat) {
  return Object.assign(new Error(compat.reason), {
    code: 'protocol_mismatch',
    remediation: compat.remediation,
  });
}

const MAX_ERR_LOG_BYTES = 1024 * 1024;
const MAX_ERR_READ_BYTES = 64 * 1024;

function readAppendedErrLog(errLogPath, startOffset) {
  let fd;
  try {
    fd = fs.openSync(errLogPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return '';
    const offset = st.size >= startOffset ? startOffset : 0;
    const len = Math.min(st.size - offset, MAX_ERR_READ_BYTES);
    if (len <= 0) return '';
    const buf = Buffer.alloc(len);
    const bytesRead = fs.readSync(fd, buf, 0, len, offset);
    return buf.subarray(0, bytesRead).toString('utf8').trim();
  } catch {
    return '';
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch {}
  }
}

function makeHardenedNotRunningError(reason = 'Hardened proxy daemon is not running') {
  return Object.assign(new Error(reason), {
    code: 'hardened_daemon_not_running',
    remediation: 'Start the LaunchAgent outside the sandbox: launchctl kickstart -k gui/$(id -u)/com.skill-auth-proxy.daemon',
  });
}

const SETUP_REMEDIATION = "No bindings are installed yet (hosts.json missing). Run the plugin's setup for this service: setup <fragment.json> --binding <id>";

function makeConfigMissingError(configPath) {
  return Object.assign(new Error(`No hosts.json at ${configPath}`), {
    code: 'config_missing',
    remediation: SETUP_REMEDIATION,
  });
}

function assertConfigPresent(configPath) {
  // Only absence is softened; any other config problem stays a loud daemon startup failure.
  try {
    fs.lstatSync(configPath);
  } catch (err) {
    if (err.code === 'ENOENT') throw makeConfigMissingError(configPath);
  }
}

/** Maps a pre-start config_missing onto the router's own error contract, so skills need no extra branch. */
export function configMissingRouteError(origin, bindingId) {
  return bindingId !== null
    ? { error: 'unknown_binding', reason: `Binding "${bindingId}" not found`, status: 404, remediation: SETUP_REMEDIATION, config: 'missing' }
    : { error: 'host_not_configured', reason: `No binding configured for origin ${origin}`, status: 404, remediation: SETUP_REMEDIATION, config: 'missing' };
}

export async function ensureProxy({
  socketPath = defaultPaths().socketPath,
  configPath = defaultPaths().configPath,
  auditLogPath = defaultPaths().auditLogPath,
  serverEntry = DEFAULT_SERVER_ENTRY,
  useServeSubcommand = IS_BUNDLED,
  nodeBin = null,
  strictRoot = false,
  hardenedMode = false,
  cliVersion = SAP_VERSION,
  cliProtocolVersion = SAP_PROTOCOL_VERSION,
} = {}) {
  validateSocketPath(socketPath, { createParent: !hardenedMode });

  const existing = await probeHealth(socketPath);
  if (existing?.ok) {
    const compat = checkDaemonCompatibility(existing, { cliVersion, cliProtocolVersion });
    if (compat.action === 'reuse') return existing;
    if (compat.action === 'protocol_mismatch') throw makeProtocolMismatchError(compat);
    if (existing.hardened === true && compat.action === 'upgrade') return existing;
  }

  if (hardenedMode) {
    throw makeHardenedNotRunningError();
  }

  // Fast-path when no older daemon needs stopping; if one is running, stop it under the lock first.
  if (!existing?.ok) {
    assertConfigPresent(configPath);
  }

  const lockDir = path.join(path.dirname(socketPath), 'proxy.lock');
  let release;
  try {
    release = await acquireLock(lockDir);
  } catch (err) {
    if (err.code === 'EPERM' || err.code === 'EACCES') {
      throw makeHardenedNotRunningError(`Cannot acquire proxy lock (${err.code})`);
    }
    throw err;
  }
  try {
    const recheck = await probeHealth(socketPath);
    if (recheck?.ok) {
      const compat = checkDaemonCompatibility(recheck, { cliVersion, cliProtocolVersion });
      if (compat.action === 'reuse') return recheck;
      if (compat.action === 'protocol_mismatch') throw makeProtocolMismatchError(compat);
      if (recheck.hardened === true && compat.action === 'upgrade') return recheck;
      const stopRes = await waitForIdleAndStop(socketPath, recheck);
      if (stopRes.eperm) return recheck;
      if (!stopRes.stopped) {
        throw new Error(`Older daemon PID ${recheck.pid} (${compat.daemonVersion}) did not exit during upgrade to ${cliVersion}`);
      }
    }

    try {
      if (!fs.lstatSync(socketPath).isSocket()) throw new Error(`Refusing to unlink non-socket path: ${socketPath}`);
      fs.unlinkSync(socketPath);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }

    assertConfigPresent(configPath);

    const trustedEntry = verifyTrustedScriptPath(serverEntry, { strictRoot });
    const bin = nodeBin || resolveSystemBinary('node', { strictRoot });
    const spawnArgs = useServeSubcommand
      ? ['--disable-sigusr1', trustedEntry, '__serve', '--socket', socketPath, '--config', configPath, '--audit-log', auditLogPath]
      : ['--disable-sigusr1', trustedEntry, '--socket', socketPath, '--config', configPath, '--audit-log', auditLogPath];

    const errLog = path.join(path.dirname(socketPath), 'daemon.err.log');
    const errFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
    const errFd = fs.openSync(errLog, errFlags, 0o600);
    let startOffset = 0;
    let exited = false;
    let exitCode = null;
    try {
      const errStat = fs.fstatSync(errFd);
      if (!errStat.isFile() || errStat.uid !== currentUid()) {
        throw new Error(`Untrusted daemon stderr log: ${errLog}`);
      }
      if ((errStat.mode & 0o777) !== 0o600) fs.fchmodSync(errFd, 0o600);
      if (errStat.size > MAX_ERR_LOG_BYTES) {
        fs.ftruncateSync(errFd, 0);
        startOffset = 0;
      } else {
        startOffset = errStat.size;
      }
      const child = spawn(bin, spawnArgs, {
        detached: true,
        stdio: ['ignore', 'ignore', errFd],
        env: buildCleanEnv(),
      });
      child.on('error', (err) => { exited = true; exitCode = err.code || 'spawn_error'; });
      child.on('exit', (code) => { exited = true; exitCode = code; });
      child.unref();
    } finally {
      fs.closeSync(errFd);
    }

    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const health = await probeHealth(socketPath, 500);
      if (health?.ok) return health;
      if (exited) {
        const detail = readAppendedErrLog(errLog, startOffset);
        throw new Error(`Proxy exited immediately (code ${exitCode}): ${detail || 'no stderr'}`);
      }
      await sleep(40);
    }
    const detail = readAppendedErrLog(errLog, startOffset);
    throw new Error(`Proxy failed to become healthy at ${socketPath}${detail ? `: ${detail}` : ''}`);
  } finally {
    release();
  }
}
