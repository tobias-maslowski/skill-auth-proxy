import { execFileSync } from 'node:child_process';
import {
  probeHealth,
  resolveSystemBinary,
  validateExistingSocketPath,
  verifyPrivateFile,
} from '../shared/runtime.mjs';
import {
  checkDaemonCompatibility,
  isNodeVersionSupported,
  SAP_PROTOCOL_VERSION,
  SAP_VERSION,
} from '../shared/version.mjs';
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

  check('node_binary', () => {
    const binary = resolveSystemBinary('node');
    const version = execFileSync(binary, ['-p', 'process.versions.node'], {
      env: {},
      encoding: 'utf8',
      timeout: 2000,
    }).trim();
    if (!isNodeVersionSupported(version)) {
      throw new Error(
        `System node ${binary} is v${version}; requires >=22.14.0 (<23.0.0) or >=23.7.0 for --disable-sigusr1 (upgrade system Homebrew/pkg node; nvm/fnm shims are not used by the daemon)`,
      );
    }
    return { binary, version };
  });
  let socketPathSafe = false;
  check('socket_path', () => {
    const sock = validateExistingSocketPath(socketPath);
    socketPathSafe = sock.exists;
    if (!sock.exists) return { status: 'not_created_yet', path: socketPath };
    return sock.socketPath;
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

  const health = socketPathSafe ? await probeHealth(socketPath) : null;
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
