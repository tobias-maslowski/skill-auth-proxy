import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  assertSafeAncestors,
  CONTROL_RE,
  currentUid,
  MAX_SOCKET_PATH_BYTES,
  probeHealth,
  resolveOsTmpDir,
  resolveSystemBinary,
  ROOT_BIN_DIRS,
  verifyHardenedConfigFile,
} from '../shared/runtime.mjs';
import { isNodeVersionSupported, SAP_VERSION } from '../shared/version.mjs';
import { validateHostsConfig } from '../proxy/router.mjs';
import { getProvider, PROVIDERS } from '../proxy/providers/index.mjs';

/* global __SAP_BUNDLED__ */
const IS_BUNDLED = typeof __SAP_BUNDLED__ !== 'undefined' && __SAP_BUNDLED__ === true;

export const HARDENED_LAUNCHD_LABEL = 'com.skill-auth-proxy.daemon';
export const DEFAULT_HARDENED_PREFIX = '/usr/local';
export const DEFAULT_PLIST_DIR = '/Library/LaunchAgents';

const USERNAME_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,63}$/;
const DARWIN_USER_TEMP_RE = /^\/private\/var\/folders\/[^/]+\/[^/]+\/T\/?$/;
const XML_ILLEGAL_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\uFFFE\uFFFF]/;

function makeCodedError(code, message, { remediation = '', exitCode = 1 } = {}) {
  return Object.assign(new Error(message), { code, remediation, exitCode });
}

export function assertSafeHardenedPath(p, label = 'path') {
  if (typeof p !== 'string' || !p || !path.isAbsolute(p)) {
    throw makeCodedError('invalid_argument', `${label} must be an absolute path`, { exitCode: 2 });
  }
  if (p === '/' || p.includes('\0') || p.includes('"') || p.includes('\\') || CONTROL_RE.test(p)) {
    throw makeCodedError('invalid_argument', `${label} contains unsafe characters or is "/"`, { exitCode: 2 });
  }
  const normalized = path.resolve(p);
  if (normalized === '/') {
    throw makeCodedError('invalid_argument', `${label} must not resolve to "/"`, { exitCode: 2 });
  }
  return normalized;
}

export function escapePlistXml(value) {
  const str = String(value);
  if (XML_ILLEGAL_CONTROL_RE.test(str) || str.includes('\n') || str.includes('\r')) {
    throw makeCodedError('invalid_plist_value', 'Plist value contains illegal control characters');
  }
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function assertSafeSbplPath(p, label = 'SBPL path') {
  if (typeof p !== 'string' || !p || !path.isAbsolute(p)) {
    throw makeCodedError('unsafe_sbpl_path', `${label} must be a non-empty absolute path`);
  }
  if (p.includes('"') || p.includes('\\') || p.includes('\0') || CONTROL_RE.test(p)) {
    throw makeCodedError('unsafe_sbpl_path', `${label} contains unsafe SBPL characters`);
  }
  return p;
}

function defaultLookupUser(username, platform = process.platform) {
  if (!USERNAME_RE.test(username) || username === 'root') {
    throw makeCodedError('invalid_argument', `Invalid target username: ${username}`, { exitCode: 2 });
  }
  const idBin = resolveSystemBinary('id', { dirs: ['/usr/bin'], strictRoot: true });
  const uidStr = execFileSync(idBin, ['-u', username], { env: {}, encoding: 'utf8', timeout: 2000 }).trim();
  const gidStr = execFileSync(idBin, ['-g', username], { env: {}, encoding: 'utf8', timeout: 2000 }).trim();
  const uid = Number(uidStr);
  const gid = Number(gidStr);
  if (!Number.isInteger(uid) || uid <= 0 || !Number.isInteger(gid) || gid < 0) {
    throw makeCodedError('invalid_user', `Unable to resolve non-root UID/GID for user "${username}"`);
  }

  let homedir = '';
  if (platform === 'darwin') {
    const dsclBin = resolveSystemBinary('dscl', { dirs: ['/usr/bin'], strictRoot: true });
    const raw = execFileSync(dsclBin, ['.', '-read', `/Users/${username}`, 'NFSHomeDirectory'], {
      env: {},
      encoding: 'utf8',
      timeout: 2000,
    });
    const m = raw.match(/NFSHomeDirectory:\s*(.+)/);
    homedir = m ? m[1].trim() : '';
  } else {
    const getentBin = resolveSystemBinary('getent', { dirs: ['/usr/bin', '/bin'], strictRoot: true });
    const raw = execFileSync(getentBin, ['passwd', username], { env: {}, encoding: 'utf8', timeout: 2000 }).trim();
    const parts = raw.split(':');
    homedir = parts[5] || '';
  }
  if (!homedir || !path.isAbsolute(homedir)) {
    throw makeCodedError('invalid_user', `Unable to resolve home directory for user "${username}"`);
  }
  return { username, uid, gid, homedir };
}

export function resolveTargetUser({
  user = null,
  currentUid: curUid = currentUid(),
  env = process.env,
  platform = process.platform,
  lookupUserImpl = null,
} = {}) {
  const lookup = lookupUserImpl || ((u) => defaultLookupUser(u, platform));
  let resolved;

  if (user !== null && user !== undefined) {
    if (typeof user !== 'string' || !USERNAME_RE.test(user) || user === 'root') {
      throw makeCodedError('invalid_argument', `Invalid --user value: ${user}`, { exitCode: 2 });
    }
    resolved = lookup(user);
  } else if (curUid === 0) {
    const sudoUser = typeof env?.SUDO_USER === 'string' ? env.SUDO_USER.trim() : '';
    const sudoUidRaw = typeof env?.SUDO_UID === 'string' ? env.SUDO_UID.trim() : '';
    if (!sudoUser || sudoUser === 'root' || sudoUidRaw === '0') {
      throw makeCodedError(
        'user_required',
        'Pass --user <username> when running as root without sudo',
        { remediation: 'Re-run with --user <console-username>', exitCode: 2 },
      );
    }
    if (!USERNAME_RE.test(sudoUser)) {
      throw makeCodedError('user_required', `Invalid SUDO_USER value: ${sudoUser}`, { exitCode: 2 });
    }
    resolved = lookup(sudoUser);
    if (sudoUidRaw !== '') {
      const expectedUid = Number(sudoUidRaw);
      if (!Number.isInteger(expectedUid) || expectedUid <= 0 || resolved.uid !== expectedUid) {
        throw makeCodedError(
          'user_mismatch',
          `SUDO_UID (${sudoUidRaw}) does not match directory service UID (${resolved.uid}) for ${sudoUser}`,
        );
      }
    }
  } else {
    const info = os.userInfo();
    resolved = { username: info.username, uid: info.uid, gid: info.gid, homedir: info.homedir };
  }

  if (!resolved || !Number.isInteger(resolved.uid) || resolved.uid <= 0) {
    throw makeCodedError('invalid_user', 'Target console user must have uid > 0');
  }
  if (typeof resolved.homedir !== 'string' || !path.isAbsolute(resolved.homedir) || CONTROL_RE.test(resolved.homedir)) {
    throw makeCodedError('invalid_user', `Invalid target home directory: ${resolved.homedir}`);
  }
  const sockPath = path.join(resolved.homedir, '.skill-auth-proxy', 'proxy.sock');
  if (Buffer.byteLength(sockPath) > MAX_SOCKET_PATH_BYTES) {
    throw makeCodedError(
      'socket_path_too_long',
      `Target socket path exceeds ${MAX_SOCKET_PATH_BYTES} bytes (${Buffer.byteLength(sockPath)}): ${sockPath}`,
    );
  }
  return resolved;
}

export function generateLaunchAgentPlist({
  label = HARDENED_LAUNCHD_LABEL,
  targetUser,
  targetUid,
  targetHome,
  nodeBin,
  entryPath,
  socketPath,
  configPath,
  auditLogPath,
}) {
  if (!Number.isInteger(targetUid) || targetUid <= 0) {
    throw makeCodedError('invalid_plist_value', 'targetUid must be a positive integer');
  }
  const programArgs = [
    '/usr/bin/env',
    '-i',
    `HOME=${targetHome}`,
    `USER=${targetUser}`,
    `LOGNAME=${targetUser}`,
    'TMPDIR=/tmp',
    'LANG=en_US.UTF-8',
    nodeBin,
    '--disable-sigusr1',
    entryPath,
    '__serve',
    '--hardened',
    '--target-uid',
    String(targetUid),
    '--socket',
    socketPath,
    '--config',
    configPath,
    '--audit-log',
    auditLogPath,
  ];
  const argLines = programArgs.map((arg) => `    <string>${escapePlistXml(arg)}</string>`).join('\n');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${escapePlistXml(label)}</string>`,
    '  <key>LimitLoadToSessionType</key>',
    '  <string>Aqua</string>',
    '  <key>ProgramArguments</key>',
    '  <array>',
    argLines,
    '  </array>',
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '  <key>KeepAlive</key>',
    '  <dict>',
    '    <key>SuccessfulExit</key>',
    '    <false/>',
    '  </dict>',
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

// Binaries the agent sandbox must neither read nor execute.
export const SEATBELT_DENIED_BINARIES = Object.freeze([
  '/opt/homebrew/bin/op',
  '/usr/local/bin/op',
  '/usr/bin/op',
  '/bin/launchctl',
  '/usr/bin/security',
  '/usr/bin/osascript',
]);
// Version-stable install roots that the Homebrew `op` symlinks resolve into.
export const SEATBELT_DENIED_SUBPATHS = Object.freeze([
  '/opt/homebrew/Caskroom/1password-cli',
  '/usr/local/Caskroom/1password-cli',
]);

export function generateSeatbeltProfile({
  socketPath,
  runtimeDir,
  userHome,
  prefix = DEFAULT_HARDENED_PREFIX,
  darwinUserTempDir = null,
  resolvedDeniedBinaries = [],
}) {
  const safeSock = assertSafeSbplPath(socketPath, 'socketPath');
  const safeRuntimeDir = assertSafeSbplPath(runtimeDir, 'runtimeDir');
  const safeHome = assertSafeSbplPath(userHome, 'userHome');
  const safePrefix = assertSafeSbplPath(prefix, 'prefix');

  let extraTempRule = '';
  if (darwinUserTempDir !== null && darwinUserTempDir !== undefined && darwinUserTempDir !== '') {
    const safeTemp = assertSafeSbplPath(darwinUserTempDir, 'darwinUserTempDir');
    if (!DARWIN_USER_TEMP_RE.test(safeTemp)) {
      throw makeCodedError(
        'unsafe_sbpl_path',
        `darwinUserTempDir must be a /private/var/folders/.../T directory (got ${safeTemp})`,
      );
    }
    const normTemp = safeTemp.replace(/\/+$/, '');
    extraTempRule = `\n(allow file-write* (subpath "${normTemp}"))`;
  }

  const etcDir = path.join(safePrefix, 'etc/skill-auth-proxy');
  const libDir = path.join(safePrefix, 'lib/skill-auth-proxy');
  const hardenedHosts = path.join(etcDir, 'hosts.json');
  const userConfigDir = path.join(safeHome, '.config/skill-auth-proxy');
  const userLaunchAgents = path.join(safeHome, 'Library/LaunchAgents');
  const keychainsDir = path.join(safeHome, 'Library/Keychains');
  const opAppDir = path.join(safeHome, 'Library/Application Support/1Password');
  const opGroupDir = path.join(safeHome, 'Library/Group Containers/2BUA8C4S2C.com.1password');
  const opCfgDir = path.join(safeHome, '.config/op');

  const binaryDenyFilters = [
    ...SEATBELT_DENIED_BINARIES.map((p) => `  (literal "${p}")`),
    ...SEATBELT_DENIED_SUBPATHS.map((p) => `  (subpath "${p}")`),
    ...resolvedDeniedBinaries.map((p, i) => `  (literal "${assertSafeSbplPath(p, `resolvedDeniedBinaries[${i}]`)}")`),
  ].join('\n');

  return `(version 1)
(allow default)

;; 1. Network egress lockdown: ONLY UDS connect() to proxy.sock is permitted.
;;    (system-socket remains allowed so Node/libuv event-loop socketpairs work.)
(deny network-inbound)
(deny network-outbound)
(deny network-bind)
(allow network-outbound (remote unix-socket (path-literal "${safeSock}")))

;; 2. Signal, AppleEvent, & 1Password Mach XPC isolation:
(deny signal)
(allow signal (target same-sandbox))
(deny appleevent-send)
(deny mach-lookup
  (global-name-prefix "2BUA8C4S2C.com.1password")
  (global-name-prefix "com.1password"))

;; 3. Filesystem write containment: restrict writes to WORKSPACE_DIR and temp dirs only.
(deny file-write*)
(allow file-write* (subpath (param "WORKSPACE_DIR")))
(allow file-write* (subpath "/private/tmp"))${extraTempRule}
(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (literal "/dev/tty"))

;; 4. Explicit last-match-wins denials (enforced even if WORKSPACE_DIR is overly broad):
(deny file-read-data (subpath "${safeRuntimeDir}"))
(deny file-write* (subpath "${safeRuntimeDir}"))
(allow file-read-metadata (subpath "${safeRuntimeDir}"))

(deny file-read* (subpath "${userConfigDir}"))
(deny file-write* (subpath "${userConfigDir}"))
(deny file-read* (literal "${hardenedHosts}"))
(deny file-write* (subpath "${etcDir}"))
(deny file-write* (subpath "${libDir}"))
(deny file-write* (subpath "${userLaunchAgents}"))
(deny file-read*
  (subpath "${keychainsDir}")
  (subpath "${opAppDir}")
  (subpath "${opGroupDir}")
  (subpath "${opCfgDir}"))
(deny file-write*
  (subpath "${keychainsDir}")
  (subpath "${opAppDir}")
  (subpath "${opGroupDir}")
  (subpath "${opCfgDir}"))

;; 5. Defense in depth: block both reading (preventing copy-to-/private/tmp-and-exec) and
;;    direct execution of secret providers, keychain CLI, launchctl, and osascript.
;;    Seatbelt matches the symlink-resolved path, so install-time resolved targets and
;;    version-stable install roots are denied alongside the well-known paths.
(deny file-read-data
${binaryDenyFilters})
(deny process-exec
${binaryDenyFilters})
`;
}

/**
 * Returns the symlink-resolved targets of SEATBELT_DENIED_BINARIES that a literal rule on the
 * well-known path would miss (Seatbelt evaluates resolved paths) and no denied subpath covers.
 */
export function resolveSeatbeltDenyTargets({ realpathImpl = fs.realpathSync } = {}) {
  const targets = new Set();
  for (const bin of SEATBELT_DENIED_BINARIES) {
    let resolved;
    try {
      resolved = realpathImpl(bin);
    } catch {
      continue;
    }
    if (!isCoveredByDenyFilters(resolved, { literals: SEATBELT_DENIED_BINARIES, subpaths: SEATBELT_DENIED_SUBPATHS })) {
      targets.add(resolved);
    }
  }
  return [...targets].sort();
}

function isCoveredByDenyFilters(p, { literals, subpaths }) {
  return literals.includes(p) || subpaths.some((s) => p === s || p.startsWith(s + '/'));
}

function parseSeatbeltDenyForm(profileText, operation) {
  const literals = [];
  const subpaths = [];
  const formRe = new RegExp(`^\\(deny ${operation}\\n((?:  \\((?:literal|subpath) "[^"\\n]*"\\)\\)?\\n?)+)`, 'gm');
  for (const form of profileText.matchAll(formRe)) {
    for (const [, kind, value] of form[1].matchAll(/\((literal|subpath) "([^"\n]*)"\)/g)) {
      (kind === 'literal' ? literals : subpaths).push(value);
    }
  }
  return { literals, subpaths };
}

/**
 * Lists denied binaries whose current symlink-resolved path is NOT denied for both reading and
 * execution by the given profile (e.g. after `brew upgrade` or a manual re-link).
 */
export function findUncoveredSeatbeltDenyTargets(profileText, { realpathImpl = fs.realpathSync } = {}) {
  const readFilters = parseSeatbeltDenyForm(profileText, 'file-read-data');
  const execFilters = parseSeatbeltDenyForm(profileText, 'process-exec');
  const uncovered = [];
  for (const bin of SEATBELT_DENIED_BINARIES) {
    let resolved;
    try {
      resolved = realpathImpl(bin);
    } catch {
      continue;
    }
    for (const p of new Set([bin, resolved])) {
      if (!isCoveredByDenyFilters(p, readFilters) || !isCoveredByDenyFilters(p, execFilters)) {
        uncovered.push({ binary: bin, resolved: p });
      }
    }
  }
  return uncovered;
}

export function resolveInstallRoot(entryRealPath, isBundled = IS_BUNDLED) {
  const real = path.resolve(entryRealPath);
  if (isBundled || path.basename(real) === 'sap.mjs') {
    return path.dirname(real);
  }
  if (path.basename(path.dirname(real)) === 'bin') {
    return path.dirname(path.dirname(real));
  }
  return path.dirname(real);
}

export function resolveHardenedMarker(entryRealPath, { expectedRootUid = 0, platform = process.platform, isBundled = IS_BUNDLED } = {}) {
  const installRoot = resolveInstallRoot(entryRealPath, isBundled);
  const markerPath = path.join(installRoot, 'hardened.json');
  try {
    fs.lstatSync(markerPath);
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw makeCodedError('corrupt_hardened_install', `Cannot inspect hardened marker ${markerPath}: ${err.message}`, {
      remediation: 'Re-run: sudo sap install --hardened',
    });
  }

  try {
    const { rawBytes } = verifyHardenedConfigFile(markerPath, { expectedRootUid, platform });
    const meta = JSON.parse(rawBytes.toString('utf8'));
    if (
      !meta ||
      typeof meta !== 'object' ||
      Array.isArray(meta) ||
      meta.hardened !== true ||
      typeof meta.prefix !== 'string' ||
      !path.isAbsolute(meta.prefix) ||
      typeof meta.configPath !== 'string' ||
      !path.isAbsolute(meta.configPath) ||
      !Number.isInteger(meta.targetUid) ||
      meta.targetUid <= 0
    ) {
      throw new Error('Malformed hardened.json schema');
    }
    if (meta.socketPath !== undefined && (typeof meta.socketPath !== 'string' || !path.isAbsolute(meta.socketPath))) {
      throw new Error('Invalid socketPath in hardened.json');
    }
    return meta;
  } catch (err) {
    throw makeCodedError(
      'corrupt_hardened_install',
      `Hardened installation marker is corrupt or untrusted (${markerPath}): ${err.message}`,
      { remediation: 'Re-run: sudo sap install --hardened' },
    );
  }
}

const VALUE_TAKING_FLAGS = new Set([
  '-b', '--binding', '-H', '--header', '-d', '--data', '--json',
  '--config', '--prefix', '--plist-dir', '--seatbelt-out', '--user',
]);

export function resolveHardenedCliConfig({ hardenedMeta, argv = [], env = process.env, defaults }) {
  if (!hardenedMeta) {
    return {
      hardened: false,
      socketPath: env?.SKILL_AUTH_PROXY_SOCK || defaults.socketPath,
      configPath: defaults.configPath,
      auditLogPath: defaults.auditLogPath,
      prefix: DEFAULT_HARDENED_PREFIX,
    };
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--socket' || a.startsWith('--socket=')) {
      throw makeCodedError(
        'hardened_socket_override_forbidden',
        '--socket override is forbidden in Hardened Profile',
        { exitCode: 2 },
      );
    }
    if (VALUE_TAKING_FLAGS.has(a)) {
      i++; // Skip value operand so payloads like `-d --socket` are not mistaken for flags
    }
  }
  return {
    hardened: true,
    socketPath: hardenedMeta.socketPath || defaults.socketPath,
    configPath: hardenedMeta.configPath,
    auditLogPath: defaults.auditLogPath,
    prefix: hardenedMeta.prefix,
  };
}

function readSourceConfigNoFollow(configPath) {
  let fd;
  try {
    fd = fs.openSync(path.resolve(configPath), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw makeCodedError('invalid_config', `Config path is not a regular file: ${configPath}`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

const DARWIN_OS_SYMLINKS = new Set(['/tmp', '/var', '/etc']);

function fchownChmodDirNoFollow(dirPath, { mode, uid, gid, applyChown }) {
  const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW;
  let fd;
  try {
    fd = fs.openSync(dirPath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isDirectory()) {
      throw makeCodedError('not_a_directory', `Expected directory at ${dirPath}`);
    }
    if (applyChown) {
      fs.fchownSync(fd, uid, gid);
    }
    fs.fchmodSync(fd, mode);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function ensureRootDir(dirPath, { expectedRootUid, applyChown, platform = process.platform }) {
  const resolved = path.resolve(dirPath);
  const parts = resolved.split(path.sep).filter(Boolean);
  let cur = path.sep;
  for (const part of parts) {
    cur = path.join(cur, part);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      fs.mkdirSync(cur, { mode: 0o755 });
      st = fs.lstatSync(cur);
    }
    if (st.isSymbolicLink()) {
      if (cur !== resolved && platform === 'darwin' && st.uid === 0 && DARWIN_OS_SYMLINKS.has(cur)) {
        continue;
      }
      throw makeCodedError('symlink_detected', `Refusing symlink directory: ${cur}`);
    }
    if (!st.isDirectory()) {
      throw makeCodedError('not_a_directory', `Expected directory at ${cur}`);
    }
  }
  fchownChmodDirNoFollow(resolved, { mode: 0o755, uid: expectedRootUid, gid: 0, applyChown });
}

function atomicWriteRootFile(destPath, content, { mode, expectedRootUid, applyChown }) {
  const resolved = path.resolve(destPath);
  try {
    const existing = fs.lstatSync(resolved);
    if (existing.isDirectory()) {
      throw makeCodedError('is_a_directory', `Refusing to overwrite directory: ${resolved}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const tmpPath = `${resolved}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  let fd;
  try {
    fd = fs.openSync(tmpPath, flags, mode);
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    fs.writeSync(fd, buf, 0, buf.length, 0);
    fs.fchmodSync(fd, mode);
    if (applyChown) {
      fs.fchownSync(fd, expectedRootUid, 0);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

function atomicReplaceSymlink(linkPath, targetRel, { expectedRootUid, applyChown }) {
  const resolved = path.resolve(linkPath);
  const tmpLink = path.join(
    path.dirname(resolved),
    `.${path.basename(resolved)}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`,
  );
  try {
    fs.symlinkSync(targetRel, tmpLink);
    if (applyChown) {
      fs.lchownSync(tmpLink, expectedRootUid, 0);
    }
    fs.renameSync(tmpLink, resolved);
  } catch (err) {
    try { fs.unlinkSync(tmpLink); } catch {}
    throw err;
  }
}

function rewriteShebang(sourceText, nodeBin) {
  if (sourceText.startsWith('#!')) {
    const nl = sourceText.indexOf('\n');
    const rest = nl === -1 ? '' : sourceText.slice(nl + 1);
    return `#!${nodeBin}\n${rest}`;
  }
  return `#!${nodeBin}\n${sourceText}`;
}

function copyUnbundledTree(srcRoot, destLibDir, { nodeBin, expectedRootUid, applyChown }) {
  const binSrc = path.join(srcRoot, 'bin/sap');
  const pkgSrc = path.join(srcRoot, 'package.json');
  const srcDir = path.join(srcRoot, 'src');

  ensureRootDir(path.join(destLibDir, 'bin'), { expectedRootUid, applyChown });
  const binContent = rewriteShebang(fs.readFileSync(binSrc, 'utf8'), nodeBin);
  atomicWriteRootFile(path.join(destLibDir, 'bin/sap'), binContent, { mode: 0o755, expectedRootUid, applyChown });

  const pkgRaw = JSON.parse(fs.readFileSync(pkgSrc, 'utf8'));
  const minimalPkg = JSON.stringify(
    { name: pkgRaw.name || 'skill-auth-proxy', version: pkgRaw.version || SAP_VERSION, type: 'module' },
    null,
    2,
  ) + '\n';
  atomicWriteRootFile(path.join(destLibDir, 'package.json'), minimalPkg, { mode: 0o644, expectedRootUid, applyChown });

  const walk = (fromDir, toDir) => {
    ensureRootDir(toDir, { expectedRootUid, applyChown });
    for (const entry of fs.readdirSync(fromDir, { withFileTypes: true })) {
      const fromPath = path.join(fromDir, entry.name);
      const toPath = path.join(toDir, entry.name);
      if (entry.isDirectory()) {
        walk(fromPath, toPath);
      } else if (entry.isFile() && entry.name.endsWith('.mjs')) {
        atomicWriteRootFile(toPath, fs.readFileSync(fromPath), { mode: 0o644, expectedRootUid, applyChown });
      }
    }
  };
  walk(srcDir, path.join(destLibDir, 'src'));
}

function defaultLaunchctlRunner(args, { strictRoot = true, expectedRootUid = 0 } = {}) {
  const bin = resolveSystemBinary('launchctl', { dirs: ['/bin'], strictRoot, expectedRootUid });
  const res = spawnSync(bin, args, { env: {}, encoding: 'utf8', timeout: 10_000 });
  if (res.error) throw res.error;
  return { status: res.status ?? 1, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function hasDialogConfirm(loadedState) {
  for (const b of Object.values(loadedState.bindings)) {
    for (const r of b.policy.allow ?? []) {
      if (r.confirm === 'dialog') return true;
    }
    if (b.policy.graphql?.confirmMutations === 'dialog') return true;
  }
  return false;
}

function checkNoSymlinkAtTarget(p, platform) {
  assertSafeAncestors(p, { platform });
  try {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) {
      throw makeCodedError('symlink_detected', `Target path must not be a symlink: ${p}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
}

export async function installHardened({
  prefix = DEFAULT_HARDENED_PREFIX,
  plistDir = DEFAULT_PLIST_DIR,
  configSourcePath = null,
  seatbeltOut = null,
  user = null,
  targetUserInfo = null,
  dryRun = false,
  sourceEntryPath = null,
  isBundledSource = IS_BUNDLED,
  expectedRootUid = 0,
  currentUidImpl = currentUid,
  platform = process.platform,
  env = process.env,
  providers = PROVIDERS,
  nodeBinDirs = ROOT_BIN_DIRS,
  launchctlImpl = null,
  probeHealthImpl = probeHealth,
  lookupUserImpl = null,
  realpathImpl = fs.realpathSync,
} = {}) {
  const cleanPrefix = assertSafeHardenedPath(prefix, '--prefix');
  const cleanPlistDir = assertSafeHardenedPath(plistDir, '--plist-dir');
  const cleanSeatbeltOut = seatbeltOut ? assertSafeHardenedPath(seatbeltOut, '--seatbelt-out') : null;

  if (!dryRun) {
    if (platform !== 'darwin') {
      throw makeCodedError(
        'unsupported_platform',
        'Hardened Profile installation requires macOS (LaunchAgents + XNU Seatbelt)',
        { remediation: 'Use --dry-run to inspect generated plans on non-macOS systems.' },
      );
    }
    if (currentUidImpl() !== expectedRootUid) {
      throw makeCodedError(
        'root_required',
        'Hardened Profile installation requires root privileges (uid 0)',
        { remediation: 'Run: sudo sap install --hardened ...' },
      );
    }
  }

  const target = targetUserInfo || resolveTargetUser({
    user,
    currentUid: currentUidImpl(),
    env,
    platform,
    lookupUserImpl,
  });

  const destLibDir = path.join(cleanPrefix, 'lib/skill-auth-proxy');
  const destEtcDir = path.join(cleanPrefix, 'etc/skill-auth-proxy');
  const destBinDir = path.join(cleanPrefix, 'bin');
  const destHostsPath = path.join(destEtcDir, 'hosts.json');
  const destSbPath = path.join(destEtcDir, 'agent-sandbox.sb');
  const destPlistPath = path.join(cleanPlistDir, `${HARDENED_LAUNCHD_LABEL}.plist`);
  const destSymlinkPath = path.join(destBinDir, 'sap');
  const destMarkerPath = path.join(destLibDir, 'hardened.json');
  const destEntryPath = isBundledSource
    ? path.join(destLibDir, 'sap.mjs')
    : path.join(destLibDir, 'bin/sap');
  const relativeBinTarget = isBundledSource
    ? '../lib/skill-auth-proxy/sap.mjs'
    : '../lib/skill-auth-proxy/bin/sap';

  const runtimeDir = path.join(target.homedir, '.skill-auth-proxy');
  const socketPath = path.join(runtimeDir, 'proxy.sock');
  const auditLogPath = path.join(runtimeDir, 'audit.jsonl');
  if (Buffer.byteLength(socketPath) > MAX_SOCKET_PATH_BYTES) {
    throw makeCodedError(
      'socket_path_too_long',
      `Target socket path exceeds ${MAX_SOCKET_PATH_BYTES} bytes (${Buffer.byteLength(socketPath)}): ${socketPath}`,
    );
  }

  // 1. Resolve and validate source hosts.json (O_RDONLY | O_NOFOLLOW)
  let resolvedConfigSource = null;
  if (configSourcePath) {
    if (!fs.existsSync(configSourcePath)) {
      throw makeCodedError('config_missing', `Config file not found: ${configSourcePath}`, {
        remediation: 'Pass --config <path/to/hosts.json>',
      });
    }
    resolvedConfigSource = configSourcePath;
  } else if (fs.existsSync(destHostsPath)) {
    resolvedConfigSource = destHostsPath;
  } else {
    const userDefaultCfg = path.join(target.homedir, '.config/skill-auth-proxy/hosts.json');
    if (fs.existsSync(userDefaultCfg)) {
      resolvedConfigSource = userDefaultCfg;
    }
  }
  if (!resolvedConfigSource) {
    throw makeCodedError('config_missing', 'No hosts.json found to install', {
      remediation: 'Pass --config <path/to/hosts.json>',
    });
  }

  const rawConfigText = readSourceConfigNoFollow(resolvedConfigSource);
  let parsedConfig;
  try {
    parsedConfig = JSON.parse(rawConfigText);
  } catch (err) {
    throw makeCodedError('invalid_config', `Invalid JSON in ${resolvedConfigSource}: ${err.message}`);
  }
  const validatedState = validateHostsConfig(parsedConfig, { providers });

  // 2. Root-owned binary preflight checks
  const warnings = [];
  let resolvedNodeBin = '/usr/local/bin/node';
  try {
    const candidateNode = resolveSystemBinary('node', {
      dirs: nodeBinDirs,
      strictRoot: true,
      expectedRootUid,
    });
    const nodeVer = execFileSync(candidateNode, ['-p', 'process.versions.node'], {
      env: {},
      encoding: 'utf8',
      timeout: 3000,
    }).trim();
    if (!isNodeVersionSupported(nodeVer)) {
      throw new Error(`System node ${candidateNode} is v${nodeVer}; requires >=22.14.0 (<23.0.0) or >=23.7.0`);
    }
    resolvedNodeBin = candidateNode;
  } catch (err) {
    if (dryRun) {
      warnings.push(`node preflight: ${err.message}`);
    } else {
      throw makeCodedError('preflight_failed', err.message, {
        remediation: 'Install official root-owned Node.js (>=22.14) to /usr/local/bin/node.',
      });
    }
  }

  for (const [providerId, providerCfg] of Object.entries(validatedState.providers)) {
    const provider = getProvider(providerId, providers);
    const requiresWrite = Object.values(validatedState.bindings).some(
      (b) => b.secret.provider === providerId && b.auth?.type === 'oauth',
    );
    try {
      provider.doctorCheck(providerCfg, { strictRoot: true, expectedRootUid, requiresWrite });
    } catch (err) {
      if (dryRun) {
        warnings.push(`provider ${providerId} preflight: ${err.message}`);
      } else {
        throw makeCodedError('preflight_failed', `Provider "${providerId}" strict-root check failed: ${err.message}`);
      }
    }
  }

  if (hasDialogConfirm(validatedState)) {
    try {
      resolveSystemBinary('osascript', { dirs: ['/usr/bin'], strictRoot: true, expectedRootUid: platform === 'darwin' ? 0 : expectedRootUid });
    } catch (err) {
      if (dryRun) {
        warnings.push(`osascript preflight: ${err.message}`);
      } else {
        throw makeCodedError('preflight_failed', `osascript strict-root check failed: ${err.message}`);
      }
    }
  }

  const plistXml = generateLaunchAgentPlist({
    label: HARDENED_LAUNCHD_LABEL,
    targetUser: target.username,
    targetUid: target.uid,
    targetHome: target.homedir,
    nodeBin: resolvedNodeBin,
    entryPath: destEntryPath,
    socketPath,
    configPath: destHostsPath,
    auditLogPath,
  });

  let resolvedDarwinTemp = null;
  if (platform === 'darwin' && target.uid === currentUidImpl()) {
    const candidateTmp = resolveOsTmpDir();
    if (DARWIN_USER_TEMP_RE.test(candidateTmp)) {
      resolvedDarwinTemp = candidateTmp;
    }
  }

  const seatbeltProfile = generateSeatbeltProfile({
    socketPath,
    runtimeDir,
    userHome: target.homedir,
    prefix: cleanPrefix,
    darwinUserTempDir: resolvedDarwinTemp,
    resolvedDeniedBinaries: resolveSeatbeltDenyTargets({ realpathImpl }),
  });

  const paths = {
    prefix: cleanPrefix,
    libDir: destLibDir,
    entryPath: destEntryPath,
    markerPath: destMarkerPath,
    binSymlink: destSymlinkPath,
    configPath: destHostsPath,
    seatbeltPath: destSbPath,
    ...(cleanSeatbeltOut ? { seatbeltOut: cleanSeatbeltOut } : {}),
    plistPath: destPlistPath,
    runtimeDir,
    socketPath,
    auditLogPath,
  };

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      prefix: cleanPrefix,
      targetUser: target.username,
      targetUid: target.uid,
      paths,
      launchdStatus: 'dry_run',
      plistXml,
      seatbeltProfile,
      warnings,
    };
  }

  // 3. Ancestor hygiene checks (fail closed on non-OS symlinks or world-writable non-sticky dirs)
  checkNoSymlinkAtTarget(cleanPrefix, platform);
  checkNoSymlinkAtTarget(cleanPlistDir, platform);
  if (cleanSeatbeltOut) checkNoSymlinkAtTarget(cleanSeatbeltOut, platform);
  assertSafeAncestors(runtimeDir, { platform });

  // Validate existing runtimeDir BEFORE writing anything else
  let runtimeDirExists = false;
  try {
    const rtStat = fs.lstatSync(runtimeDir);
    if (rtStat.isSymbolicLink() || !rtStat.isDirectory()) {
      throw makeCodedError('symlink_detected', `Target runtime directory must not be a symlink: ${runtimeDir}`);
    }
    if (rtStat.uid !== target.uid) {
      throw makeCodedError('untrusted_runtime_dir', `Runtime directory ${runtimeDir} is not owned by uid ${target.uid}`);
    }
    if ((rtStat.mode & 0o777) !== 0o700) {
      throw makeCodedError('untrusted_runtime_dir', `Runtime directory ${runtimeDir} must have mode 0700`);
    }
    runtimeDirExists = true;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const applyChown = process.getuid?.() === 0;

  // 4. Create root-owned 0755 directories
  ensureRootDir(cleanPrefix, { expectedRootUid, applyChown });
  ensureRootDir(destBinDir, { expectedRootUid, applyChown });
  ensureRootDir(path.join(cleanPrefix, 'lib'), { expectedRootUid, applyChown });
  ensureRootDir(destLibDir, { expectedRootUid, applyChown });
  ensureRootDir(path.join(cleanPrefix, 'etc'), { expectedRootUid, applyChown });
  ensureRootDir(destEtcDir, { expectedRootUid, applyChown });
  ensureRootDir(cleanPlistDir, { expectedRootUid, applyChown });
  if (cleanSeatbeltOut) {
    ensureRootDir(path.dirname(cleanSeatbeltOut), { expectedRootUid, applyChown });
  }

  // 5. Install runtime code with pinned #!<resolvedNodeBin> shebang
  if (!sourceEntryPath) {
    throw makeCodedError('install_error', 'sourceEntryPath is required for installation');
  }
  const realSource = fs.realpathSync(sourceEntryPath);
  if (isBundledSource) {
    const bundledCode = rewriteShebang(fs.readFileSync(realSource, 'utf8'), resolvedNodeBin);
    atomicWriteRootFile(destEntryPath, bundledCode, { mode: 0o755, expectedRootUid, applyChown });
  } else {
    const srcRoot = path.basename(path.dirname(realSource)) === 'bin'
      ? path.dirname(path.dirname(realSource))
      : path.dirname(realSource);
    copyUnbundledTree(srcRoot, destLibDir, { nodeBin: resolvedNodeBin, expectedRootUid, applyChown });
  }

  // 6. Write hardened.json marker, hosts.json, agent-sandbox.sb, and LaunchAgent plist atomically
  const markerObj = {
    hardened: true,
    version: SAP_VERSION,
    prefix: cleanPrefix,
    configPath: destHostsPath,
    socketPath,
    targetUser: target.username,
    targetUid: target.uid,
    nodeBin: resolvedNodeBin,
    plistPath: destPlistPath,
    label: HARDENED_LAUNCHD_LABEL,
  };
  atomicWriteRootFile(destMarkerPath, JSON.stringify(markerObj, null, 2) + '\n', {
    mode: 0o644,
    expectedRootUid,
    applyChown,
  });
  atomicWriteRootFile(destHostsPath, rawConfigText, { mode: 0o644, expectedRootUid, applyChown });
  atomicWriteRootFile(destSbPath, seatbeltProfile, { mode: 0o644, expectedRootUid, applyChown });
  if (cleanSeatbeltOut && cleanSeatbeltOut !== destSbPath) {
    atomicWriteRootFile(cleanSeatbeltOut, seatbeltProfile, { mode: 0o644, expectedRootUid, applyChown });
  }
  atomicWriteRootFile(destPlistPath, plistXml, { mode: 0o644, expectedRootUid, applyChown });

  // 7. Atomic <prefix>/bin/sap relative symlink
  atomicReplaceSymlink(destSymlinkPath, relativeBinTarget, { expectedRootUid, applyChown });

  // 8. Prepare per-user runtime directory (0700) using O_DIRECTORY | O_NOFOLLOW + fchown/fchmod
  if (!runtimeDirExists) {
    fs.mkdirSync(runtimeDir, { mode: 0o700 });
    fchownChmodDirNoFollow(runtimeDir, { mode: 0o700, uid: target.uid, gid: target.gid, applyChown });
  }

  // 9. launchctl activation
  const runLaunchctl = launchctlImpl || ((args) => defaultLaunchctlRunner(args, { strictRoot: true, expectedRootUid }));
  let launchdStatus = 'installed_pending_login';
  const domain = `gui/${target.uid}`;
  const printRes = runLaunchctl(['print', domain]);
  if (printRes.status === 0) {
    try { runLaunchctl(['bootout', domain, destPlistPath]); } catch {}
    const bootRes = runLaunchctl(['bootstrap', domain, destPlistPath]);
    if (bootRes.status !== 0) {
      throw makeCodedError('launchd_error', `launchctl bootstrap failed: ${bootRes.stderr || bootRes.stdout}`);
    }
    const kickRes = runLaunchctl(['kickstart', '-k', `${domain}/${HARDENED_LAUNCHD_LABEL}`]);
    if (kickRes.status !== 0) {
      throw makeCodedError('launchd_error', `launchctl kickstart failed: ${kickRes.stderr || kickRes.stdout}`);
    }
    const deadline = Date.now() + 5000;
    let healthy = null;
    while (Date.now() < deadline) {
      healthy = await probeHealthImpl(socketPath, 500);
      if (healthy?.ok && healthy.hardened === true) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    if (!healthy?.ok || healthy.hardened !== true) {
      throw makeCodedError('daemon_unhealthy', `Hardened daemon did not become healthy at ${socketPath}`);
    }
    launchdStatus = 'active';
  }

  return {
    ok: true,
    dryRun: false,
    prefix: cleanPrefix,
    targetUser: target.username,
    targetUid: target.uid,
    paths,
    launchdStatus,
  };
}

export async function uninstallHardened({
  prefix = DEFAULT_HARDENED_PREFIX,
  plistDir = DEFAULT_PLIST_DIR,
  user = null,
  targetUserInfo = null,
  purgeConfig = false,
  dryRun = false,
  expectedRootUid = 0,
  currentUidImpl = currentUid,
  platform = process.platform,
  env = process.env,
  launchctlImpl = null,
  lookupUserImpl = null,
} = {}) {
  const cleanPrefix = assertSafeHardenedPath(prefix, '--prefix');
  const cleanPlistDir = assertSafeHardenedPath(plistDir, '--plist-dir');

  if (!dryRun) {
    if (platform !== 'darwin') {
      throw makeCodedError('unsupported_platform', 'Hardened Profile uninstallation requires macOS');
    }
    if (currentUidImpl() !== expectedRootUid) {
      throw makeCodedError('root_required', 'Hardened Profile uninstallation requires root privileges (uid 0)', {
        remediation: 'Run: sudo sap uninstall --hardened ...',
      });
    }
  }

  const destLibDir = path.join(cleanPrefix, 'lib/skill-auth-proxy');
  const destEtcDir = path.join(cleanPrefix, 'etc/skill-auth-proxy');
  const destBinLink = path.join(cleanPrefix, 'bin/sap');
  const destHostsPath = path.join(destEtcDir, 'hosts.json');
  const destSbPath = path.join(destEtcDir, 'agent-sandbox.sb');
  const destPlistPath = path.join(cleanPlistDir, `${HARDENED_LAUNCHD_LABEL}.plist`);

  let target = targetUserInfo;
  if (!target) {
    try {
      const markerPath = path.join(destLibDir, 'hardened.json');
      const meta = JSON.parse(readSourceConfigNoFollow(markerPath));
      if (meta && typeof meta.targetUser === 'string' && Number.isInteger(meta.targetUid) && meta.targetUid > 0) {
        target = { username: meta.targetUser, uid: meta.targetUid, gid: 0, homedir: path.dirname(path.dirname(meta.socketPath || '/Users/unknown/.skill-auth-proxy/proxy.sock')) };
      }
    } catch {}
  }
  if (!target) {
    try {
      target = resolveTargetUser({ user, currentUid: currentUidImpl(), env, platform, lookupUserImpl });
    } catch (err) {
      if (!dryRun) throw err;
    }
  }

  const removedPaths = [destLibDir, destBinLink, destSbPath, destPlistPath];
  if (purgeConfig) removedPaths.push(destHostsPath);

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      prefix: cleanPrefix,
      purgeConfig,
      removedPaths,
      preservedConfig: !purgeConfig ? destHostsPath : null,
    };
  }

  assertSafeAncestors(cleanPrefix, { platform });
  assertSafeAncestors(cleanPlistDir, { platform });

  const runLaunchctl = launchctlImpl || ((args) => defaultLaunchctlRunner(args, { strictRoot: true, expectedRootUid }));
  if (target?.uid) {
    try {
      runLaunchctl(['bootout', `gui/${target.uid}`, destPlistPath]);
    } catch {}
  }

  try {
    const linkSt = fs.lstatSync(destBinLink);
    if (linkSt.isSymbolicLink()) fs.unlinkSync(destBinLink);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  for (const p of [destPlistPath, destSbPath]) {
    try { fs.unlinkSync(p); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  }
  try {
    const libSt = fs.lstatSync(destLibDir);
    if (libSt.isSymbolicLink()) {
      fs.unlinkSync(destLibDir);
    } else {
      fs.rmSync(destLibDir, { recursive: true, force: true });
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (purgeConfig) {
    try { fs.unlinkSync(destHostsPath); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  }

  return {
    ok: true,
    dryRun: false,
    prefix: cleanPrefix,
    purgeConfig,
    removedPaths,
    preservedConfig: !purgeConfig && fs.existsSync(destHostsPath) ? destHostsPath : null,
  };
}

export async function restartHardenedDaemon({
  socketPath,
  uid = currentUid(),
  platform = process.platform,
  launchctlBin = null,
  launchctlImpl = null,
  probeHealthImpl = probeHealth,
  expectedRootUid = 0,
} = {}) {
  if (platform !== 'darwin') {
    throw makeCodedError(
      'hardened_daemon_managed',
      'Hardened daemon restart via launchctl is only supported on macOS',
      { remediation: 'Restart the hardened service using your system service manager.' },
    );
  }
  const service = `gui/${uid}/${HARDENED_LAUNCHD_LABEL}`;
  let res;
  try {
    if (launchctlImpl) {
      res = launchctlImpl(['kickstart', '-k', service]);
    } else {
      const bin = launchctlBin || resolveSystemBinary('launchctl', { dirs: ['/bin'], strictRoot: true, expectedRootUid });
      const r = spawnSync(bin, ['kickstart', '-k', service], { env: {}, encoding: 'utf8', timeout: 10_000 });
      if (r.error) throw r.error;
      res = { status: r.status ?? 1, stdout: r.stdout || '', stderr: r.stderr || '' };
    }
  } catch (err) {
    throw makeCodedError(
      'hardened_daemon_managed',
      `Failed to restart hardened LaunchAgent (${err.code || err.message})`,
      { remediation: `Run outside the sandbox: launchctl kickstart -k ${service}` },
    );
  }

  if (res.status !== 0) {
    throw makeCodedError(
      'hardened_daemon_managed',
      `launchctl kickstart failed (status ${res.status}): ${(res.stderr || res.stdout || '').trim() || 'not managed by launchd'}`,
      { remediation: `Run outside the sandbox: launchctl kickstart -k ${service}` },
    );
  }

  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    const health = await probeHealthImpl(socketPath, 500);
    if (health?.ok && health.hardened === true) {
      return health;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw makeCodedError('hardened_daemon_managed', `Hardened daemon did not become healthy at ${socketPath} after kickstart`, {
    remediation: `Check launchctl print ${service} and daemon.err.log`,
  });
}

export function verifyHardenedInstallation({
  prefix = DEFAULT_HARDENED_PREFIX,
  plistDir = DEFAULT_PLIST_DIR,
  expectedRootUid = 0,
  platform = process.platform,
} = {}) {
  const cleanPrefix = assertSafeHardenedPath(prefix, '--prefix');
  const libDir = path.join(cleanPrefix, 'lib/skill-auth-proxy');
  const markerPath = path.join(libDir, 'hardened.json');
  const binLink = path.join(cleanPrefix, 'bin/sap');
  const sbPath = path.join(cleanPrefix, 'etc/skill-auth-proxy/agent-sandbox.sb');
  const plistPath = path.join(plistDir, `${HARDENED_LAUNCHD_LABEL}.plist`);

  const checkDir = (d) => {
    const st = fs.lstatSync(d);
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`Expected real directory at ${d}`);
    if (st.uid !== expectedRootUid) throw new Error(`Directory ${d} not owned by uid ${expectedRootUid}`);
    if ((st.mode & 0o022) !== 0) throw new Error(`Directory ${d} is group/world-writable`);
  };

  checkDir(libDir);
  const { rawBytes: markerBytes } = verifyHardenedConfigFile(markerPath, { expectedRootUid, platform });
  const meta = JSON.parse(markerBytes.toString('utf8'));
  if (!meta || meta.hardened !== true || !Number.isInteger(meta.targetUid) || meta.targetUid <= 0) {
    throw new Error(`Invalid hardened.json metadata at ${markerPath}`);
  }

  // Verify <prefix>/bin/sap symlink ownership & target inside libDir
  const linkStat = fs.lstatSync(binLink);
  if (!linkStat.isSymbolicLink()) throw new Error(`Expected symlink at ${binLink}`);
  if (linkStat.uid !== expectedRootUid) throw new Error(`Symlink ${binLink} not owned by uid ${expectedRootUid}`);
  const entryReal = fs.realpathSync(binLink);
  const libReal = fs.realpathSync(libDir);
  if (!entryReal.startsWith(libReal + path.sep)) {
    throw new Error(`Symlink ${binLink} resolves outside ${libDir}: ${entryReal}`);
  }
  const entryStat = fs.lstatSync(entryReal);
  if (!entryStat.isFile() || entryStat.uid !== expectedRootUid || (entryStat.mode & 0o022) !== 0 || (entryStat.mode & 0o111) === 0) {
    throw new Error(`Hardened entrypoint ${entryReal} has invalid ownership or mode`);
  }
  const firstLine = fs.readFileSync(entryReal, 'utf8').split('\n')[0] || '';
  if (!firstLine.startsWith('#!') || firstLine.includes('/usr/bin/env')) {
    throw new Error(`Hardened entrypoint ${entryReal} must pin an explicit root node shebang (got "${firstLine}")`);
  }

  const { rawBytes: seatbeltBytes } = verifyHardenedConfigFile(sbPath, { expectedRootUid, platform });
  if (platform === 'darwin') {
    verifyHardenedConfigFile(plistPath, { expectedRootUid, platform });
  }

  return {
    prefix: cleanPrefix,
    entryPath: entryReal,
    markerPath,
    seatbeltPath: sbPath,
    seatbeltProfile: seatbeltBytes.toString('utf8'),
    ...(platform === 'darwin' ? { plistPath } : {}),
    targetUid: meta.targetUid,
    targetUser: meta.targetUser ?? null,
    meta,
  };
}
