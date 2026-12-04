import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  currentUid,
  defaultPaths,
  probeHealth,
  resolveSystemBinary,
  ROOT_BIN_DIRS,
  udsRequest,
  validateExistingSocketPath,
  verifyHardenedConfigFile,
  verifyPrivateDir,
  verifyPrivateFile,
} from '../shared/runtime.mjs';
import {
  DEFAULT_HARDENED_PREFIX,
  DEFAULT_PLIST_DIR,
  findUncoveredSeatbeltDenyTargets,
  verifyHardenedInstallation,
} from './install.mjs';
import {
  checkDaemonCompatibility,
  compareSemver,
  isNodeVersionSupported,
  normalizeDaemonVersion,
  SAP_PROTOCOL_VERSION,
  SAP_VERSION,
} from '../shared/version.mjs';
import { evaluatePolicy } from '../proxy/router.mjs';
import { applyExtraCaCertificates, loadExtraCaCertificates, validateHostsConfig } from '../proxy/config.mjs';
import { PROVIDERS, getProvider } from '../proxy/providers/index.mjs';
import { runCsrfProbeCheck } from './doctor-csrf.mjs';

const OS_ROOT_SYMLINKS = new Set(['/var', '/tmp', '/etc']);

function checkAncestors(targetPath, platform) {
  const issues = [];
  const notes = [];
  let cur = path.dirname(path.resolve(targetPath));
  const visited = new Set();
  while (cur && !visited.has(cur)) {
    visited.add(cur);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err.code !== 'ENOENT') issues.push(`Cannot stat ancestor ${cur}: ${err.code || err.message}`);
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
      continue;
    }
    if (st.isSymbolicLink()) {
      if (platform === 'darwin' && st.uid === 0 && OS_ROOT_SYMLINKS.has(cur)) {
        notes.push(`OS-managed symlink ${cur}`);
      } else {
        issues.push(`Ancestor symlink detected at ${cur}; move config/socket to a non-symlinked path`);
      }
    } else if (st.isDirectory()) {
      const worldWritable = (st.mode & 0o002) !== 0;
      const sticky = (st.mode & 0o1000) !== 0;
      if (worldWritable && !sticky) {
        issues.push(`World-writable non-sticky ancestor directory: ${cur}`);
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return { issues, notes };
}

function checkOptionalPrivateFile(filePath, { expectedOwnerUid = currentUid() } = {}) {
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch (err) {
    if (err.code === 'ENOENT') return { status: 'not_created_yet' };
    throw err;
  }
  if (st.isSymbolicLink()) throw new Error(`Runtime file must not be a symlink: ${filePath}`);
  if (!st.isFile()) throw new Error(`Runtime path is not a regular file: ${filePath}`);
  if (st.uid !== expectedOwnerUid) throw new Error(`Runtime file not owned by expected user (${expectedOwnerUid}): ${filePath}`);
  if ((st.mode & 0o777) !== 0o600) {
    throw new Error(`Runtime file must have mode 0600 (got 0${(st.mode & 0o777).toString(8)}): ${filePath}`);
  }
  return { status: 'ok', mode: '0600' };
}

function checkPathHygiene(socketPath, configPath, platform, { expectedOwnerUid = currentUid() } = {}) {
  const issues = [];
  const ancestorNotes = [];
  const runtimeDir = path.dirname(path.resolve(socketPath));
  const detail = {
    runtimeDir: 'not_created_yet',
    auditLog: 'not_created_yet',
    daemonErrLog: 'not_created_yet',
    loginToken: 'not_created_yet',
  };

  let runtimeDirExists = false;
  try {
    fs.lstatSync(runtimeDir);
    runtimeDirExists = true;
  } catch (err) {
    if (err.code !== 'ENOENT') issues.push(err.message);
  }

  if (runtimeDirExists) {
    try {
      verifyPrivateDir(runtimeDir, { expectedOwnerUid });
      detail.runtimeDir = 'ok';
    } catch (err) {
      issues.push(err.message);
    }
    try {
      detail.auditLog = checkOptionalPrivateFile(path.join(runtimeDir, 'audit.jsonl'), { expectedOwnerUid }).status;
    } catch (err) {
      issues.push(err.message);
    }
    try {
      detail.daemonErrLog = checkOptionalPrivateFile(path.join(runtimeDir, 'daemon.err.log'), { expectedOwnerUid }).status;
    } catch (err) {
      issues.push(err.message);
    }
    try {
      detail.loginToken = checkOptionalPrivateFile(path.join(runtimeDir, 'login.token'), { expectedOwnerUid }).status;
    } catch (err) {
      issues.push(err.message);
    }
  }

  for (const target of [configPath, socketPath]) {
    const res = checkAncestors(target, platform);
    issues.push(...res.issues);
    ancestorNotes.push(...res.notes);
  }

  if (issues.length > 0) {
    throw new Error(Array.from(new Set(issues)).join('; '));
  }
  if (ancestorNotes.length > 0) {
    detail.ancestorNotes = Array.from(new Set(ancestorNotes));
  }
  return detail;
}

function detectConfirmUsage(loadedState) {
  let hasDialog = false;
  let hasNotify = false;
  for (const b of Object.values(loadedState.bindings)) {
    for (const r of b.policy.allow ?? []) {
      if (r.confirm === 'dialog') hasDialog = true;
      else if (r.confirm === 'notify') hasNotify = true;
    }
    if (b.policy.graphql?.confirmMutations === 'dialog') hasDialog = true;
    else if (b.policy.graphql?.confirmMutations === 'notify') hasNotify = true;
  }
  return { hasDialog, hasNotify };
}

function findUnreachableGraphqlPaths(loadedState) {
  const warnings = [];
  for (const b of Object.values(loadedState.bindings)) {
    const gql = b.policy.graphql;
    if (!gql) continue;
    for (const p of gql.paths) {
      if (p.includes('*')) continue;
      const trimmed = p.replace(/^\/|\/$/g, '');
      const segs = trimmed === '' ? [] : trimmed.split('/');
      if (!evaluatePolicy(b.policy, 'POST', segs).allowed) {
        warnings.push(`Binding "${b.id}" policy.graphql.paths entry "${p}" is not allowed for POST by policy.allow`);
      }
    }
  }
  return warnings;
}

async function runUpstreamProbes(loadedState, requestedBindings, { fetchImpl = fetch, timeoutMs = 5_000 } = {}) {
  const bindingIds = requestedBindings.length > 0 ? requestedBindings : Object.keys(loadedState.bindings);
  const originSet = new Set();
  for (const id of bindingIds) {
    const b = loadedState.bindings[id];
    originSet.add(b.origin);
    if (b.auth?.type === 'oauth') {
      if (b.auth.tokenUrl) originSet.add(new URL(b.auth.tokenUrl).origin);
      if (b.auth.deviceAuthorizationUrl) originSet.add(new URL(b.auth.deviceAuthorizationUrl).origin);
    }
  }
  const origins = Array.from(originSet);
  const results = Object.create(null);
  let allOk = true;

  for (const origin of origins) {
    const started = Date.now();
    try {
      const res = await fetchImpl(`${origin}/`, {
        method: 'HEAD',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
      await res.body?.cancel?.().catch(() => {});
      results[origin] = { ok: true, status: res.status, latencyMs: Date.now() - started };
    } catch (err) {
      allOk = false;
      const isTimeout = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      const causeCode = err?.cause?.code || err?.cause?.errors?.[0]?.code;
      const safeCause = typeof causeCode === 'string' && /^[A-Z0-9_]+$/.test(causeCode) ? causeCode : null;
      results[origin] = {
        ok: false,
        error: isTimeout ? 'probe_timeout' : 'probe_failed',
        reason: isTimeout
          ? `Upstream probe timed out after ${timeoutMs}ms`
          : safeCause
            ? `Upstream connection failed (${safeCause})`
            : 'Upstream connection failed',
        latencyMs: Date.now() - started,
      };
    }
  }
  return { ok: allOk, results };
}

export async function runDoctorChecks({
  socketPath,
  configPath,
  providers = PROVIDERS,
  vault = false,
  probe = false,
  bindings = [],
  ensureDaemon = null,
  fetchImpl = fetch,
  probeTimeoutMs = 5_000,
  platform = process.platform,
  resolveBinaryImpl = resolveSystemBinary,
  hardened = false,
  prefix = DEFAULT_HARDENED_PREFIX,
  plistDir = DEFAULT_PLIST_DIR,
  expectedRootUid = 0,
  runtimeOwnerUid = undefined,
  currentUidImpl = currentUid,
  realpathImpl = fs.realpathSync,
}) {
  const checks = [];
  let ok = true;
  const check = (name, fn) => {
    try {
      checks.push({ name, ok: true, detail: fn() });
      return true;
    } catch (err) {
      ok = false;
      checks.push({ name, ok: false, error: err.message });
      return false;
    }
  };

  let hardenedMeta = null;
  let seatbeltProfile = null;
  if (hardened) {
    check('hardened_install', () => {
      const info = verifyHardenedInstallation({ prefix, plistDir, expectedRootUid, platform });
      hardenedMeta = info.meta;
      seatbeltProfile = info.seatbeltProfile;
      return {
        prefix: info.prefix,
        entryPath: info.entryPath,
        markerPath: info.markerPath,
        seatbeltPath: info.seatbeltPath,
        ...(info.plistPath ? { plistPath: info.plistPath } : {}),
        targetUid: info.targetUid,
      };
    });
    if (seatbeltProfile !== null) {
      check('seatbelt_deny_targets', () => {
        const uncovered = findUncoveredSeatbeltDenyTargets(seatbeltProfile, { realpathImpl });
        if (uncovered.length > 0) {
          const list = uncovered.map((u) => (u.binary === u.resolved ? u.binary : `${u.binary} -> ${u.resolved}`)).join(', ');
          throw new Error(
            `agent-sandbox.sb does not deny read+exec of: ${list} (binary moved or re-linked since install). Run: sudo sap install --hardened`,
          );
        }
        return { covered: true };
      });
    }
  }

  let effectiveOwnerUid = runtimeOwnerUid;
  let effectiveSocketPath = socketPath;
  const curUid = currentUidImpl();
  if (hardened && curUid === expectedRootUid && hardenedMeta) {
    if (effectiveOwnerUid === undefined && Number.isInteger(hardenedMeta.targetUid)) {
      effectiveOwnerUid = hardenedMeta.targetUid;
    }
    if (hardenedMeta.socketPath && (!effectiveSocketPath || effectiveSocketPath === defaultPaths().socketPath)) {
      effectiveSocketPath = hardenedMeta.socketPath;
    }
  }
  if (effectiveOwnerUid === undefined) {
    effectiveOwnerUid = curUid;
  }

  const nodeOk = check('node_binary', () => {
    const binary = hardened
      ? resolveBinaryImpl('node', { dirs: ROOT_BIN_DIRS, strictRoot: true, expectedRootUid })
      : resolveBinaryImpl('node');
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
  const sockOk = check('socket_path', () => {
    const sock = validateExistingSocketPath(effectiveSocketPath, { expectedOwnerUid: effectiveOwnerUid });
    socketPathSafe = sock.exists;
    if (!sock.exists) return { status: 'not_created_yet', path: effectiveSocketPath };
    return sock.socketPath;
  });
  const permsOk = check('hosts_permissions', () =>
    hardened
      ? verifyHardenedConfigFile(configPath, { expectedRootUid, platform }).path
      : verifyPrivateFile(configPath, { expectedOwnerUid: effectiveOwnerUid }),
  );
  check('path_hygiene', () => checkPathHygiene(effectiveSocketPath, configPath, platform, { expectedOwnerUid: effectiveOwnerUid }));

  let loadedState = null;
  let schemaErr = null;
  const schemaOk = check('config_schema', () => {
    try {
      const rawBytes = fs.readFileSync(configPath);
      const configHash = crypto.createHash('sha256').update(rawBytes).digest('hex');
      const state = validateHostsConfig(JSON.parse(rawBytes.toString('utf8')), { providers });
      for (const caFile of state.tls.extraCaFiles) {
        if (hardened) verifyHardenedConfigFile(caFile, { expectedRootUid, platform });
        else verifyPrivateFile(caFile, { expectedOwnerUid: effectiveOwnerUid });
      }
      state.tls.extraCaPems = loadExtraCaCertificates(state.tls.extraCaFiles, {
        hardened,
        verifyPermissions: false,
        expectedRootUid,
      });
      loadedState = { ...state, configHash };
      applyExtraCaCertificates(loadedState.tls.extraCaPems);
    } catch (err) {
      schemaErr = err;
      throw err;
    }
    return {
      providers: Object.keys(loadedState.providers),
      bindings: Object.values(loadedState.bindings).map((b) => ({
        id: b.id,
        origin: b.origin,
        provider: b.secret.provider,
        authType: b.auth.type,
      })),
    };
  });
  const schemaCheck = checks[checks.length - 1];
  if (!schemaOk && schemaErr?.code === 'secret_mapping_missing') {
    schemaCheck.code = 'secret_mapping_missing';
    schemaCheck.remediation = hardened
      ? 'Run: sap setup <fragment> (then apply with the printed sudo sap install --hardened command), or add secrets.<id> to hosts.json'
      : 'Run: sap setup <fragment>, or add secrets.<id> to hosts.json';
  }
  if (schemaOk && loadedState) {
    const configWarnings = Array.isArray(loadedState.warnings) ? loadedState.warnings : [];
    const warningTexts = [
      ...configWarnings.map((w) => `${w.code}: ${w.message}`),
      ...findUnreachableGraphqlPaths(loadedState),
    ];
    if (warningTexts.length > 0) {
      schemaCheck.warning = warningTexts.join('; ');
    }
    if (configWarnings.length > 0) {
      schemaCheck.warnings = configWarnings.map((w) => ({ code: w.code, bindingId: w.bindingId, message: w.message }));
    }
    const pluginIds = Object.keys(loadedState.plugins ?? {});
    if (pluginIds.length > 0) {
      const detail = Object.create(null);
      for (const pluginId of pluginIds) {
        detail[pluginId] = { bindings: Object.keys(loadedState.plugins[pluginId].bindings) };
      }
      checks.push({ name: 'plugins', ok: true, detail });
    }
  }
  const configNotActiveRemediation = hardened
    ? 'To apply a staged change, re-run sap setup and use the exact sudo command it prints; to restart with the active root config, run: sudo sap install --hardened'
    : 'Run: sap restart';

  if (loadedState) {
    for (const [providerId, providerCfg] of Object.entries(loadedState.providers)) {
      const provider = getProvider(providerId, providers);
      const requiresWrite = Object.values(loadedState.bindings).some(
        (b) => b.secret.provider === providerId && b.auth?.type === 'oauth',
      );
      check(`provider_${providerId}`, () =>
        provider.doctorCheck(providerCfg, {
          requiresWrite,
          strictRoot: hardened,
          expectedRootUid,
        }),
      );
    }

    const { hasDialog, hasNotify } = detectConfirmUsage(loadedState);
    if (hasDialog || hasNotify) {
      if (platform !== 'darwin') {
        if (hasDialog) {
          ok = false;
          checks.push({
            name: 'confirm_dialog',
            ok: false,
            error: 'confirm: "dialog" is configured, but native confirmation dialogs are only supported on macOS',
          });
        } else {
          checks.push({
            name: 'confirm_dialog',
            ok: true,
            warning: 'confirm: "notify" is configured, but native notifications require macOS',
          });
        }
      } else {
        try {
          const binary = resolveBinaryImpl('osascript', {
            dirs: ['/usr/bin'],
            strictRoot: hardened,
            expectedRootUid: hardened ? 0 : expectedRootUid,
          });
          checks.push({ name: 'confirm_dialog', ok: true, detail: { binary } });
        } catch (err) {
          if (hasDialog) {
            ok = false;
            checks.push({ name: 'confirm_dialog', ok: false, error: err.message });
          } else {
            checks.push({ name: 'confirm_dialog', ok: true, warning: err.message });
          }
        }
      }
    }
  }

  let bindingFilterOk = true;
  if ((vault || probe) && bindings.length > 0 && loadedState) {
    const unknown = bindings.filter((id) => !Object.hasOwn(loadedState.bindings, id));
    if (unknown.length > 0) {
      bindingFilterOk = false;
      ok = false;
      checks.push({
        name: 'binding_filter',
        ok: false,
        error: `Unknown binding(s): ${unknown.join(', ')}`,
      });
    }
  }

  let health = socketPathSafe ? await probeHealth(effectiveSocketPath) : null;
  if (!health?.ok) {
    if (hardened) ok = false;
    checks.push({ name: 'daemon', ok: false, detail: 'stopped' });
  } else if (hardened && health.hardened !== true) {
    ok = false;
    checks.push({
      name: 'daemon',
      ok: false,
      error: 'Running daemon is not in Hardened Profile mode (health.hardened !== true)',
      remediation: 'Run: sudo sap install --hardened',
      detail: health,
    });
  } else {
    const compat = checkDaemonCompatibility(health);
    const warnings = [];
    if (compat.action === 'upgrade') {
      warnings.push(`Running daemon (${compat.daemonVersion}) is older than CLI (${SAP_VERSION}); next request or sap restart will upgrade it`);
    }
    const configNotActive = Boolean(
      loadedState?.configHash && health.configHash && health.configHash !== loadedState.configHash,
    );
    if (configNotActive) {
      warnings.push(`config_not_active: Running daemon has stale hosts.json in memory; ${configNotActiveRemediation}`);
    }
    if (compat.action === 'protocol_mismatch') {
      ok = false;
      checks.push({
        name: 'daemon',
        ok: false,
        error: compat.reason,
        remediation: compat.remediation,
        detail: health,
      });
    } else if (warnings.length > 0) {
      checks.push({
        name: 'daemon',
        ok: true,
        warning: warnings.join('; '),
        ...(configNotActive ? { code: 'config_not_active', remediation: configNotActiveRemediation } : {}),
        detail: health,
      });
    } else {
      checks.push({ name: 'daemon', ok: true, detail: health });
    }
  }

  if (vault) {
    if (!nodeOk || !sockOk || !permsOk || !schemaOk || !bindingFilterOk) {
      ok = false;
      checks.push({
        name: 'vault_lint',
        ok: false,
        error: 'Skipped vault lint because local prerequisite checks failed',
      });
    } else {
      try {
        let activeHealth = health;
        const needsEnsure = !activeHealth?.ok || checkDaemonCompatibility(activeHealth).action === 'upgrade';
        if (needsEnsure && typeof ensureDaemon === 'function') {
          activeHealth = await ensureDaemon();
        }
        if (!activeHealth?.ok) {
          ok = false;
          checks.push({
            name: 'vault_lint',
            ok: false,
            error: 'daemon_unavailable',
            reason: 'Proxy daemon is not running and could not be started',
            remediation: 'Run: sap restart',
          });
        } else {
          const norm = normalizeDaemonVersion(activeHealth);
          if (norm.invalidVersion || compareSemver(norm.version, '0.2.0') < 0) {
            ok = false;
            checks.push({
              name: 'vault_lint',
              ok: false,
              error: 'daemon_upgrade_required',
              reason: `Running daemon (${norm.version}) does not support /__verify (requires >= 0.2.0)`,
              remediation: 'Upgrade and restart the sap daemon (sap restart).',
            });
          } else if (loadedState?.configHash && activeHealth.configHash !== loadedState.configHash) {
            // Refuse before /__verify: a stale (or hash-less) daemon would unlock vault items for an unknown config.
            ok = false;
            checks.push({
              name: 'vault_lint',
              ok: false,
              error: 'config_not_active',
              reason: typeof activeHealth.configHash === 'string'
                ? 'The daemon is serving a different config than the on-disk hosts.json; vault lint would not verify the current setup'
                : 'The daemon does not report a configHash, so it cannot be shown to serve the on-disk hosts.json',
              remediation: `${configNotActiveRemediation}, then re-run: sap doctor --vault`,
            });
          } else {
            const verifyRes = await udsRequest({
              socketPath: effectiveSocketPath,
              method: 'POST',
              reqPath: '/__verify',
              headers: { 'content-type': 'application/json' },
              body: Buffer.from(JSON.stringify({ bindings }), 'utf8'),
            });
            const parsed = JSON.parse(verifyRes.body.toString('utf8'));
            const vaultOk = verifyRes.status === 200 && parsed?.ok === true;
            if (!vaultOk) ok = false;
            checks.push({
              name: 'vault_lint',
              ok: vaultOk,
              detail: parsed?.results ?? parsed,
            });
          }
        }
      } catch (err) {
        ok = false;
        checks.push({
          name: 'vault_lint',
          ok: false,
          error: err?.code || 'vault_lint_failed',
          reason: err.message,
        });
      }
    }
  }

  if (probe) {
    if (!schemaOk || !bindingFilterOk || !loadedState) {
      ok = false;
      checks.push({
        name: 'upstream_probe',
        ok: false,
        error: 'Skipped upstream probe because config_schema or binding_filter failed',
      });
    } else {
      const probeRes = await runUpstreamProbes(loadedState, bindings, { fetchImpl, timeoutMs: probeTimeoutMs });
      if (!probeRes.ok) ok = false;
      checks.push({
        name: 'upstream_probe',
        ok: probeRes.ok,
        detail: probeRes.results,
      });
      const csrfCheck = await runCsrfProbeCheck({ loadedState, bindings, socketPath: effectiveSocketPath, health, ensureDaemon, hardened });
      if (csrfCheck) {
        if (!csrfCheck.ok) ok = false;
        checks.push(csrfCheck);
      }
    }
  }

  return { ok, version: SAP_VERSION, protocolVersion: SAP_PROTOCOL_VERSION, checks };
}
