import { udsRequest } from '../shared/runtime.mjs';

/**
 * ADR-0011 §4: `sap doctor --probe` exercises the anti-CSRF token fetch (never a write) through the
 * daemon, which alone holds the credentials. Returns null when no selected binding declares `csrf`.
 */
export async function runCsrfProbeCheck({ loadedState, bindings, socketPath, health, ensureDaemon, hardened = false }) {
  const ids = (bindings.length > 0 ? bindings : Object.keys(loadedState.bindings))
    .filter((id) => loadedState.bindings[id]?.csrf);
  if (ids.length === 0) return null;
  // Hardened Profile: the root-owned daemon is restarted by re-running the installer (like bin/sap and doctor).
  const restartCmd = hardened || health?.hardened === true ? 'Run: sudo sap install --hardened' : 'Run: sap restart';
  const restart = () => restartCmd;
  try {
    let active = health;
    if (!active?.ok && typeof ensureDaemon === 'function') active = await ensureDaemon();
    if (!active?.ok) {
      return {
        name: 'csrf_probe',
        ok: false,
        error: 'daemon_unavailable',
        reason: 'Proxy daemon is not running and could not be started',
        remediation: restart(),
      };
    }
    if (loadedState.configHash && active.configHash !== loadedState.configHash) {
      return {
        name: 'csrf_probe',
        ok: false,
        error: 'config_not_active',
        reason: 'The daemon is serving a different config than the on-disk hosts.json',
        remediation: `${restart()}, then re-run: sap doctor --probe`,
      };
    }
    const res = await udsRequest({
      socketPath,
      method: 'POST',
      reqPath: '/__csrf/probe',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ bindings: ids }), 'utf8'),
    });
    let parsed = null;
    try {
      parsed = JSON.parse(res.body.toString('utf8'));
    } catch {}
    if ((res.status !== 200 && res.status !== 502) || !parsed?.results) {
      return {
        name: 'csrf_probe',
        ok: false,
        error: 'daemon_upgrade_required',
        reason: 'Running daemon does not support /__csrf/probe',
        remediation: restart(),
      };
    }
    const detail = Object.create(null);
    for (const [id, r] of Object.entries(parsed.results)) {
      detail[id] = { csrf: r.csrf, ...(r.ok ? {} : { reason: r.reason, remediation: `Run: sap doctor --probe ${id}` }) };
    }
    return { name: 'csrf_probe', ok: parsed.ok === true, detail };
  } catch (err) {
    return { name: 'csrf_probe', ok: false, error: err?.code || 'csrf_probe_failed', reason: err?.message };
  }
}
