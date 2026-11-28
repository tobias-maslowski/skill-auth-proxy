import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildCleanEnv,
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

function tryAtomicBreakStaleLock(lockDir) {
  const stalePath = `${lockDir}.stale.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.renameSync(lockDir, stalePath);
  } catch {
    return false;
  }
  try { fs.rmSync(stalePath, { recursive: true, force: true }); } catch {}
  return true;
}

export async function acquireLock(lockDir, { timeoutMs = 25_000, staleMs = 20_000, noOwnerGraceMs = 2_000 } = {}) {
  const ownerFile = path.join(lockDir, 'owner.json');
  const token = crypto.randomBytes(8).toString('hex');
  const deadline = Date.now() + timeoutMs;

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
      let isStale = false;
      try {
        const owner = JSON.parse(fs.readFileSync(ownerFile, 'utf8'));
        if (!isPidAlive(owner.pid) || Date.now() - owner.startedAtMs > staleMs) isStale = true;
      } catch {
        try {
          if (Date.now() - fs.lstatSync(lockDir).mtimeMs > noOwnerGraceMs) isStale = true;
        } catch {
          continue;
        }
      }
      if (isStale && tryAtomicBreakStaleLock(lockDir)) continue;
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
  if (!Number.isInteger(current?.pid)) return { stopped: false, eperm: false };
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

export async function ensureProxy({
  socketPath = defaultPaths().socketPath,
  configPath = defaultPaths().configPath,
  auditLogPath = defaultPaths().auditLogPath,
  serverEntry = DEFAULT_SERVER_ENTRY,
  useServeSubcommand = IS_BUNDLED,
  nodeBin = null,
  strictRoot = false,
  cliVersion = SAP_VERSION,
  cliProtocolVersion = SAP_PROTOCOL_VERSION,
} = {}) {
  validateSocketPath(socketPath, { createParent: true });

  const existing = await probeHealth(socketPath);
  if (existing?.ok) {
    const compat = checkDaemonCompatibility(existing, { cliVersion, cliProtocolVersion });
    if (compat.action === 'reuse') return existing;
    if (compat.action === 'protocol_mismatch') throw makeProtocolMismatchError(compat);
  }

  const lockDir = path.join(path.dirname(socketPath), 'proxy.lock');
  const release = await acquireLock(lockDir);
  try {
    const recheck = await probeHealth(socketPath);
    if (recheck?.ok) {
      const compat = checkDaemonCompatibility(recheck, { cliVersion, cliProtocolVersion });
      if (compat.action === 'reuse') return recheck;
      if (compat.action === 'protocol_mismatch') throw makeProtocolMismatchError(compat);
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

    const trustedEntry = verifyTrustedScriptPath(serverEntry, { strictRoot });
    const bin = nodeBin || resolveSystemBinary('node', { strictRoot });
    const spawnArgs = useServeSubcommand
      ? ['--disable-sigusr1', trustedEntry, '__serve', '--socket', socketPath, '--config', configPath, '--audit-log', auditLogPath]
      : ['--disable-sigusr1', trustedEntry, '--socket', socketPath, '--config', configPath, '--audit-log', auditLogPath];

    const errLog = path.join(path.dirname(socketPath), `startup.${process.pid}.err`);
    const errFd = fs.openSync(errLog, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600);
    let exited = false;
    let exitCode = null;
    try {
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

    try {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const health = await probeHealth(socketPath, 500);
        if (health?.ok) return health;
        if (exited) {
          const detail = fs.readFileSync(errLog, 'utf8').trim();
          throw new Error(`Proxy exited immediately (code ${exitCode}): ${detail || 'no stderr'}`);
        }
        await sleep(40);
      }
      const detail = fs.readFileSync(errLog, 'utf8').trim();
      throw new Error(`Proxy failed to become healthy at ${socketPath}${detail ? `: ${detail}` : ''}`);
    } finally {
      try { fs.unlinkSync(errLog); } catch {}
    }
  } finally {
    release();
  }
}
