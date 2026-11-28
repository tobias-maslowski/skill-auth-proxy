export const SAP_VERSION = '0.1.3';
export const SAP_PROTOCOL_VERSION = 1;
export const LEGACY_FALLBACK_VERSION = '0.1.2';

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/;

export function parseSemver(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.match(SEMVER_RE);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) throw new Error(`Invalid semver comparison: "${a}" vs "${b}"`);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

export function normalizeDaemonVersion(health) {
  const protocolVersion = Number.isInteger(health?.protocolVersion) && health.protocolVersion > 0
    ? health.protocolVersion
    : 1;
  if (health?.version === undefined || health?.version === null) {
    return { version: LEGACY_FALLBACK_VERSION, protocolVersion, invalidVersion: false };
  }
  if (typeof health.version === 'string' && parseSemver(health.version)) {
    return { version: health.version, protocolVersion, invalidVersion: false };
  }
  return { version: String(health.version), protocolVersion, invalidVersion: true };
}

export function checkDaemonCompatibility(
  health,
  { cliVersion = SAP_VERSION, cliProtocolVersion = SAP_PROTOCOL_VERSION } = {},
) {
  const { version: daemonVersion, protocolVersion: daemonProtocolVersion, invalidVersion } = normalizeDaemonVersion(health);
  if (invalidVersion) {
    return {
      action: 'protocol_mismatch',
      daemonVersion,
      daemonProtocolVersion,
      cliVersion,
      cliProtocolVersion,
      reason: `Running daemon advertised an unparseable version: "${daemonVersion}"`,
      remediation: 'Run: sap restart',
    };
  }
  if (daemonProtocolVersion > cliProtocolVersion) {
    return {
      action: 'protocol_mismatch',
      daemonVersion,
      daemonProtocolVersion,
      cliVersion,
      cliProtocolVersion,
      reason: `Running daemon uses protocol v${daemonProtocolVersion} (${daemonVersion}), which is newer than this CLI's protocol v${cliProtocolVersion} (${cliVersion})`,
      remediation: 'Upgrade your bundled or installed sap CLI to match the running daemon.',
    };
  }
  if (daemonProtocolVersion < cliProtocolVersion) {
    return {
      action: 'protocol_mismatch',
      daemonVersion,
      daemonProtocolVersion,
      cliVersion,
      cliProtocolVersion,
      reason: `Running daemon uses older protocol v${daemonProtocolVersion} (${daemonVersion}); this CLI requires protocol v${cliProtocolVersion} (${cliVersion})`,
      remediation: 'Run: sap restart',
    };
  }
  if (compareSemver(cliVersion, daemonVersion) > 0) {
    return {
      action: 'upgrade',
      daemonVersion,
      daemonProtocolVersion,
      cliVersion,
      cliProtocolVersion,
    };
  }
  return {
    action: 'reuse',
    daemonVersion,
    daemonProtocolVersion,
    cliVersion,
    cliProtocolVersion,
  };
}
