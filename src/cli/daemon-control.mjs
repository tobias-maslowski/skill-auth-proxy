import { probeHealth, validateExistingSocketPath } from '../shared/runtime.mjs';

// Standard-daemon stop/restart shared by `sap stop`, `sap restart` and `sap setup --dialog` (ADR-0015 §10.3).

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function codedError(code, message, remediation) {
  return Object.assign(new Error(message), { code, ...(remediation ? { remediation } : {}) });
}

export async function stopDaemon(socketPath, socketOpts = {}) {
  const sock = validateExistingSocketPath(socketPath, socketOpts);
  if (!sock.exists) return { existed: false, stopped: true };
  const health = await probeHealth(socketPath);
  if (!health?.ok || !Number.isInteger(health.pid) || health.pid <= 0) return { existed: false, stopped: true };
  if (health.hardened === true) {
    return { existed: true, stopped: false, hardened: true, pid: health.pid };
  }
  try { process.kill(health.pid, 'SIGTERM'); } catch (err) {
    if (err.code === 'ESRCH') return { existed: false, stopped: true };
    if (err.code === 'EPERM') return { existed: true, stopped: false, hardened: true, pid: health.pid };
    throw err;
  }
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (!(await probeHealth(socketPath, 200))) return { existed: true, stopped: true };
    await sleep(50);
  }
  return { existed: true, stopped: false, pid: health.pid };
}

/** Stop the Standard daemon (if any) and start it again via `start()`, which resolves to its `/__health`. */
export async function restartStandardDaemon({ socketPath, socketOpts = {}, start }) {
  const res = await stopDaemon(socketPath, socketOpts);
  if (res.hardened) {
    throw codedError(
      'hardened_daemon_managed',
      'Hardened daemon is managed by launchd and cannot be restarted directly',
      'Run outside the sandbox: launchctl kickstart -k gui/$(id -u)/com.skill-auth-proxy.daemon',
    );
  }
  if (!res.stopped) throw codedError('stop_timeout', `Daemon PID ${res.pid} did not exit within 3s`);
  return start();
}

/**
 * Restart a running Standard daemon and check that it serves `expectedConfigHash`. Skips the restart when no
 * daemon is running (the next start loads the new hosts.json).
 */
export async function restartIfRunning({ socketPath, socketOpts = {}, start, expectedConfigHash = null }) {
  const sock = validateExistingSocketPath(socketPath, socketOpts);
  const pre = sock.exists ? await probeHealth(socketPath) : null;
  if (!pre?.ok) return { restarted: false };
  const health = await restartStandardDaemon({ socketPath, socketOpts, start });
  if (expectedConfigHash !== null && health?.configHash !== expectedConfigHash) {
    throw codedError(
      'config_not_active',
      `The restarted daemon does not serve the new hosts.json (daemon configHash ${health?.configHash ?? 'unknown'}, written ${expectedConfigHash})`,
      'Run: sap restart, then check sap status',
    );
  }
  return { restarted: true, pid: health?.pid ?? null, configHash: health?.configHash ?? null };
}
