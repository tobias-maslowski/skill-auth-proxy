import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { assertSafeAncestors } from '../shared/runtime.mjs';
import { SAP_VERSION } from '../shared/version.mjs';
import { makeCodedError } from './hardened-common.mjs';

export function readSourceConfigNoFollow(configPath) {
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

export const DARWIN_OS_SYMLINKS = new Set(['/tmp', '/var', '/etc']);

export function fchownChmodDirNoFollow(dirPath, { mode, uid, gid, applyChown }) {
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

export function ensureRootDir(dirPath, { expectedRootUid, applyChown, platform = process.platform }) {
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

export function atomicWriteRootFile(destPath, content, { mode, expectedRootUid, applyChown }) {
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

export function atomicReplaceSymlink(linkPath, targetRel, { expectedRootUid, applyChown }) {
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

export function rewriteShebang(sourceText, nodeBin) {
  if (sourceText.startsWith('#!')) {
    const nl = sourceText.indexOf('\n');
    const rest = nl === -1 ? '' : sourceText.slice(nl + 1);
    return `#!${nodeBin}\n${rest}`;
  }
  return `#!${nodeBin}\n${sourceText}`;
}

export function copyUnbundledTree(srcRoot, destLibDir, { nodeBin, expectedRootUid, applyChown }) {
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

export function checkNoSymlinkAtTarget(p, platform) {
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
