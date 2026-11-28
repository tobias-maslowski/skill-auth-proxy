import fs from 'node:fs';
import path from 'node:path';
import {
  probeHealth,
  resolveSystemBinary,
  validateSocketPath,
  verifyPrivateFile,
} from '../shared/runtime.mjs';
import { checkDaemonCompatibility, SAP_PROTOCOL_VERSION, SAP_VERSION } from '../shared/version.mjs';
import { loadRouterConfig } from '../proxy/router.mjs';
import { PROVIDERS, getProvider } from '../proxy/providers/index.mjs';

export async function runDoctorChecks({ socketPath, configPath, providers = PROVIDERS }) {
  const checks = [];
  let ok = true;
  const check = (name, fn) => {
    try {
      checks.push({ name, ok: true, detail: fn() });
    } catch (err) {
      ok = false;
      checks.push({ name, ok: false, error: err.message });
    }
  };

  check('node_binary', () => resolveSystemBinary('node'));
  check('socket_path', () => {
    if (!socketPath || !path.isAbsolute(socketPath)) throw new Error(`Socket path must be absolute: ${socketPath}`);
    if (Buffer.byteLength(socketPath) > 103) {
      throw new Error(`Socket path exceeds 103 bytes (${Buffer.byteLength(socketPath)}): ${socketPath}`);
    }
    if (!fs.existsSync(path.dirname(socketPath))) return { status: 'not_created_yet', path: socketPath };
    return validateSocketPath(socketPath);
  });
  check('hosts_permissions', () => verifyPrivateFile(configPath));

  let loadedState = null;
  check('config_schema', () => {
    loadedState = loadRouterConfig(configPath, { verifyPermissions: false, providers });
    return {
      providers: Object.keys(loadedState.providers),
      bindings: Object.values(loadedState.bindings).map((b) => ({
        id: b.id,
        origin: b.origin,
        provider: b.secret.provider,
      })),
    };
  });

  if (loadedState) {
    for (const [providerId, providerCfg] of Object.entries(loadedState.providers)) {
      const provider = getProvider(providerId, providers);
      check(`provider_${providerId}`, () => provider.doctorCheck(providerCfg));
    }
  }

  const health = await probeHealth(socketPath);
  if (!health?.ok) {
    checks.push({ name: 'daemon', ok: false, detail: 'stopped' });
  } else {
    const compat = checkDaemonCompatibility(health);
    if (compat.action === 'protocol_mismatch') {
      ok = false;
      checks.push({
        name: 'daemon',
        ok: false,
        error: compat.reason,
        remediation: compat.remediation,
        detail: health,
      });
    } else if (compat.action === 'upgrade') {
      checks.push({
        name: 'daemon',
        ok: true,
        warning: `Running daemon (${compat.daemonVersion}) is older than CLI (${SAP_VERSION}); next request or sap restart will upgrade it`,
        detail: health,
      });
    } else {
      checks.push({ name: 'daemon', ok: true, detail: health });
    }
  }

  return { ok, version: SAP_VERSION, protocolVersion: SAP_PROTOCOL_VERSION, checks };
}
