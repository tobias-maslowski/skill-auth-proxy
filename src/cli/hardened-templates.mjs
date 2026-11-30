import path from 'node:path';
import { CONTROL_RE } from '../shared/runtime.mjs';
import {
  DARWIN_USER_TEMP_RE,
  DEFAULT_HARDENED_PREFIX,
  HARDENED_LAUNCHD_LABEL,
  makeCodedError,
  XML_ILLEGAL_CONTROL_RE,
} from './hardened-common.mjs';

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

export function generateSeatbeltProfile({
  socketPath,
  runtimeDir,
  userHome,
  prefix = DEFAULT_HARDENED_PREFIX,
  darwinUserTempDir = null,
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

;; 5. Block both reading (preventing copy-to-/private/tmp-and-exec) and direct execution
;;    of secret providers, keychain CLI, launchctl, and osascript.
(deny file-read-data
  (literal "/opt/homebrew/bin/op")
  (literal "/usr/local/bin/op")
  (literal "/usr/bin/op")
  (literal "/bin/launchctl")
  (literal "/usr/bin/security")
  (literal "/usr/bin/osascript"))
(deny process-exec
  (literal "/opt/homebrew/bin/op")
  (literal "/usr/local/bin/op")
  (literal "/usr/bin/op")
  (literal "/bin/launchctl")
  (literal "/usr/bin/security")
  (literal "/usr/bin/osascript"))
`;
}
