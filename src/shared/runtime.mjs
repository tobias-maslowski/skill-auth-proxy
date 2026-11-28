import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const ALLOWED_ENV_KEYS = new Set(
  process.platform === 'linux'
    ? ['HOME', 'USER', 'LOGNAME', 'TMPDIR', 'LANG', 'XDG_RUNTIME_DIR']
    : ['HOME', 'USER', 'LOGNAME', 'TMPDIR', 'LANG'],
);

export const SYSTEM_BIN_DIRS = ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin'];
export const MAX_SOCKET_PATH_BYTES = 103;
export const CONTROL_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/u;
export const QUERY_VALUE_CONTROL_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cs}]/u;
const CF_ENCODING_RE = /^0x[0-9A-Fa-f]+:0x[0-9A-Fa-f]+:0x[0-9A-Fa-f]+$/;

export const currentUid = () => os.userInfo().uid;

/**
 * Form-encode a single string component using application/x-www-form-urlencoded (RFC 6749 §2.3.1).
 */
export function formUrlEncodeComponent(value) {
  return new URLSearchParams([['k', String(value)]]).toString().slice(2);
}

export function defaultPaths() {
  const home = os.userInfo().homedir;
  const runtimeDir = path.join(home, '.skill-auth-proxy');
  const configDir = path.join(home, '.config', 'skill-auth-proxy');
  return {
    home,
    runtimeDir,
    configDir,
    socketPath: path.join(runtimeDir, 'proxy.sock'),
    lockDir: path.join(runtimeDir, 'proxy.lock'),
    auditLogPath: path.join(runtimeDir, 'audit.jsonl'),
    configPath: path.join(configDir, 'hosts.json'),
  };
}

export function isTrustedModeAndOwner(st, { myUid, myGid, strictRoot }) {
  if (strictRoot) return st.uid === 0 && (st.mode & 0o022) === 0;
  if (st.uid !== 0 && st.uid !== myUid) return false;
  if ((st.mode & 0o002) !== 0) return false; // Never allow world-writable
  if ((st.mode & 0o020) !== 0) {
    // Allow Apple Silicon Homebrew admin-group (gid 80) or wheel (0) on macOS
    if (process.platform !== 'darwin') return false;
    if (st.gid !== 0 && st.gid !== 80) return false;
  }
  return true;
}

export function verifyTrustedScriptPath(scriptPath, { strictRoot = false } = {}) {
  if (typeof scriptPath !== 'string' || !scriptPath) {
    throw new Error('Server entrypoint path must be a non-empty string');
  }
  const info = os.userInfo();
  const opts = { myUid: info.uid, myGid: info.gid, strictRoot };
  const real = fs.realpathSync(scriptPath);
  const fileStat = fs.lstatSync(real);
  if (!fileStat.isFile() || !isTrustedModeAndOwner(fileStat, opts)) {
    throw new Error(`Untrusted server entrypoint file: ${real}`);
  }
  const parentDir = path.dirname(real);
  const dirStat = fs.lstatSync(fs.realpathSync(parentDir));
  if (!dirStat.isDirectory() || !isTrustedModeAndOwner(dirStat, opts)) {
    throw new Error(`Untrusted server entrypoint directory: ${parentDir}`);
  }
  return real;
}

export function resolveSystemBinary(name, { dirs = SYSTEM_BIN_DIRS, strictRoot = false } = {}) {
  if (!name || name.includes('/') || name.includes('..')) {
    throw new Error(`Invalid binary name: ${name}`);
  }
  const info = os.userInfo();
  const opts = { myUid: info.uid, myGid: info.gid, strictRoot };

  for (const dir of dirs) {
    let dirStat;
    try {
      dirStat = fs.statSync(dir);
    } catch {
      continue;
    }
    if (!dirStat.isDirectory() || !isTrustedModeAndOwner(dirStat, opts)) continue;

    const candidate = path.join(dir, name);
    let binStat;
    try {
      binStat = fs.statSync(candidate);
      const realStat = fs.lstatSync(fs.realpathSync(candidate));
      if (!realStat.isFile() || !isTrustedModeAndOwner(realStat, opts)) continue;
    } catch {
      continue;
    }
    if (!binStat.isFile() || (binStat.mode & 0o111) === 0 || !isTrustedModeAndOwner(binStat, opts)) continue;
    return candidate;
  }
  throw new Error(`Trusted system binary not found: ${name}`);
}

export function resolveOsTmpDir() {
  const myUid = currentUid();
  if (process.platform === 'darwin') {
    try {
      const raw = execFileSync('/usr/bin/getconf', ['DARWIN_USER_TEMP_DIR'], {
        env: {},
        encoding: 'utf8',
        timeout: 2000,
      }).trim();
      if (raw) {
        const real = fs.realpathSync(raw);
        const st = fs.lstatSync(real);
        if (st.isDirectory() && st.uid === myUid && (st.mode & 0o777) === 0o700) return real;
      }
    } catch {}
  }
  return '/tmp';
}

export function buildCleanEnv() {
  const info = os.userInfo();
  const env = {
    HOME: info.homedir,
    USER: info.username,
    LOGNAME: info.username,
    TMPDIR: resolveOsTmpDir(),
    LANG: 'en_US.UTF-8',
  };
  if (process.platform === 'linux') {
    const xdg = `/run/user/${info.uid}`;
    try {
      const st = fs.lstatSync(xdg);
      if (st.isDirectory() && st.uid === info.uid && (st.mode & 0o777) === 0o700 && fs.realpathSync(xdg) === xdg) {
        env.XDG_RUNTIME_DIR = xdg;
      }
    } catch {}
  }
  return env;
}

export function findUnexpectedEnvKeys(env = process.env) {
  return Object.keys(env).filter((k) => {
    if (ALLOWED_ENV_KEYS.has(k)) return false;
    if (process.platform === 'darwin' && k === '__CF_USER_TEXT_ENCODING' && CF_ENCODING_RE.test(String(env[k] ?? ''))) {
      return false;
    }
    return true;
  });
}

export function verifyPrivateDir(dirPath, { create = false } = {}) {
  const resolved = path.resolve(dirPath);
  if (create && !fs.existsSync(resolved)) {
    fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
    fs.chmodSync(resolved, 0o700);
  }
  const st = fs.lstatSync(resolved);
  if (!st.isDirectory()) throw new Error(`Path is not a directory: ${resolved}`);
  if (st.uid !== currentUid()) throw new Error(`Directory not owned by current user: ${resolved}`);
  if ((st.mode & 0o777) !== 0o700) {
    throw new Error(`Directory must have mode 0700 (got 0${(st.mode & 0o777).toString(8)}): ${resolved}`);
  }
  if (fs.realpathSync(resolved) !== resolved) throw new Error(`Directory path contains symlink: ${resolved}`);
  return resolved;
}

export function verifyPrivateFile(filePath) {
  const resolved = path.resolve(filePath);
  verifyPrivateDir(path.dirname(resolved));
  const st = fs.lstatSync(resolved);
  if (!st.isFile()) throw new Error(`Path is not a regular file: ${resolved}`);
  if (st.uid !== currentUid()) throw new Error(`File not owned by current user: ${resolved}`);
  if ((st.mode & 0o777) !== 0o600) {
    throw new Error(`File must have mode 0600 (got 0${(st.mode & 0o777).toString(8)}): ${resolved}`);
  }
  if (fs.realpathSync(resolved) !== resolved) throw new Error(`File path contains symlink: ${resolved}`);
  return resolved;
}

export function validateSocketPath(sockPath, { createParent = false } = {}) {
  if (!sockPath || !path.isAbsolute(sockPath)) throw new Error(`Socket path must be absolute: ${sockPath}`);
  if (Buffer.byteLength(sockPath) > MAX_SOCKET_PATH_BYTES) {
    throw new Error(`Socket path exceeds ${MAX_SOCKET_PATH_BYTES} bytes (${Buffer.byteLength(sockPath)}): ${sockPath}`);
  }
  verifyPrivateDir(path.dirname(sockPath), { create: createParent });
  return sockPath;
}

export function validateExistingSocketPath(sockPath) {
  if (!sockPath || !path.isAbsolute(sockPath)) throw new Error(`Socket path must be absolute: ${sockPath}`);
  if (Buffer.byteLength(sockPath) > MAX_SOCKET_PATH_BYTES) {
    throw new Error(`Socket path exceeds ${MAX_SOCKET_PATH_BYTES} bytes (${Buffer.byteLength(sockPath)}): ${sockPath}`);
  }
  const parentDir = path.dirname(sockPath);
  try {
    fs.lstatSync(parentDir);
  } catch (err) {
    if (err.code === 'ENOENT') return { exists: false, socketPath: sockPath };
    throw err;
  }
  validateSocketPath(sockPath);
  return { exists: true, socketPath: sockPath };
}

export function udsRequest({ socketPath, method = 'GET', reqPath, headers = {}, body = null, timeoutMs = 220_000 }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = Object.create(null);
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      if (lower === 'content-length' || lower === 'transfer-encoding') continue;
      reqHeaders[lower] = v;
    }
    if (body && body.length > 0) reqHeaders['content-length'] = String(body.length);
    const req = http.request({ socketPath, agent: false, method, path: reqPath, headers: reqHeaders, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode || 500, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(Object.assign(new Error(`UDS request timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
    });
    if (body && body.length > 0) req.write(body);
    req.end();
  });
}

export async function probeHealth(socketPath, timeoutMs = 1500) {
  try {
    const res = await udsRequest({ socketPath, method: 'GET', reqPath: '/__health', timeoutMs });
    if (res.status !== 200) return null;
    return JSON.parse(res.body.toString('utf8'));
  } catch {
    return null;
  }
}
