export const SAP_VERSION = '0.11.1';
export const SAP_PROTOCOL_VERSION = 1;
export const LEGACY_FALLBACK_VERSION = '0.1.2';
export const SAP_REPO_URL = 'https://github.com/tobias-maslowski/skill-auth-proxy';
export const SAP_UPDATE_HINT = `To update a plugin-vendored sap: replace vendor/sap.mjs with the latest release asset (or the npm run build output, dist/sap.mjs) from ${SAP_REPO_URL} (see docs/EMBEDDING.md \u00a71).`;

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const NUMERIC_ID_RE = /^\d+$/;

export function parseSemver(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.match(SEMVER_RE);
  if (!m) return null;
  const prerelease = m[4] ? m[4].split('.') : [];
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease,
  };
}

export function isNodeVersionSupported(versionStr) {
  const m = typeof versionStr === 'string' ? versionStr.trim().match(/^(\d+)\.(\d+)\.(\d+)/) : null;
  if (!m) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return (major === 22 && minor >= 14) || (major === 23 && minor >= 7) || major >= 24;
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) throw new Error(`Invalid semver comparison: "${a}" vs "${b}"`);
  for (const field of ['major', 'minor', 'patch']) {
    if (pa[field] !== pb[field]) return pa[field] > pb[field] ? 1 : -1;
  }
  const preA = pa.prerelease;
  const preB = pb.prerelease;
  if (preA.length === 0 && preB.length === 0) return 0;
  if (preA.length === 0) return 1;
  if (preB.length === 0) return -1;
  const len = Math.min(preA.length, preB.length);
  for (let i = 0; i < len; i++) {
    if (preA[i] === preB[i]) continue;
    const numA = NUMERIC_ID_RE.test(preA[i]);
    const numB = NUMERIC_ID_RE.test(preB[i]);
    if (numA && numB) {
      const na = Number(preA[i]);
      const nb = Number(preB[i]);
      if (na !== nb) return na > nb ? 1 : -1;
      continue;
    }
    if (numA) return -1;
    if (numB) return 1;
    return preA[i] < preB[i] ? -1 : 1;
  }
  if (preA.length !== preB.length) return preA.length > preB.length ? 1 : -1;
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
      remediation: `Upgrade your bundled or installed sap CLI to match the running daemon. ${SAP_UPDATE_HINT}`,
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
  const cliParsed = parseSemver(cliVersion);
  const daemonParsed = parseSemver(daemonVersion);
  if (cliParsed && daemonParsed && cliParsed.prerelease.length > 0 && daemonParsed.prerelease.length === 0) {
    return {
      action: 'reuse',
      daemonVersion,
      daemonProtocolVersion,
      cliVersion,
      cliProtocolVersion,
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
