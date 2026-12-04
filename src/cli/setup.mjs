import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { PROVIDERS, getProvider } from '../proxy/providers/index.mjs';
import { validateHostsConfig, validateSecretMapping } from '../proxy/config.mjs';
import { defaultPaths, verifyHardenedConfigFile, verifyPrivateDir, verifyPrivateFile } from '../shared/runtime.mjs';
import { appendAuditLog } from '../proxy/forward.mjs';
import { restartIfRunning } from './daemon-control.mjs';
import { acquireLock, ensureProxy } from './ensure-proxy.mjs';
import { DEFAULT_HARDENED_PREFIX, DEFAULT_PLIST_DIR } from './hardened-common.mjs';
import {
  canonicalize,
  displaySafe,
  emptyBaseConfig,
  fragmentSharedOrigins,
  findSharedOrigins,
  parseJsonStrict,
  assertFragmentSelection,
  planBindingRemoval,
  planFragmentInstall,
  planPluginRemoval,
  readBoundedFile,
  readFragmentFile,
  renderChange,
  requiredOriginsValue,
  sha256Hex,
  validateFragment,
  vaultFieldsForAuth,
} from './setup-plan.mjs';
import { createSetupDialogApprover, POLICY_BOUNDARY_STATEMENT } from './setup-dialog.mjs';
import { planOverlayApply, planOverlayRemoval, renderOverlayChange, validateOverlayFile } from './setup-overlay.mjs';

const MAX_FIELD_ATTEMPTS = 3;
const SETUP_LOCK_NAME = '.setup.lock';
const SETUP_LOCK_STALE_MS = 15 * 60_000;
const OVERLAY_FILE_OPTS = { label: 'Overlay', invalidCode: 'invalid_overlay', missingCode: 'overlay_missing' };
// ADR-0012 §2: shown for every added or changed binding, before the credential mapping prompt.
export const LEAST_PRIVILEGE_NOTICE =
  'sap limits which requests are sent, not what the server lets this credential do. Map a credential whose server-side permissions match this policy (not an admin account), and check that an out-of-scope request is denied by the server.';

function codedError(code, message, remediation) {
  return Object.assign(new Error(message), { code, ...(remediation ? { remediation } : {}) });
}

/** Terminal prompter on stdin/stderr. EOF or Ctrl-C cancels without writing anything. */
export function createTtyPrompter({ input = process.stdin, output = process.stderr } = {}) {
  const rl = readline.createInterface({ input, output, terminal: true });
  let closed = false;
  rl.on('close', () => { closed = true; });
  rl.on('SIGINT', () => rl.close());
  const question = (q) =>
    new Promise((resolve, reject) => {
      if (closed) return reject(codedError('setup_cancelled', 'Setup cancelled; hosts.json was not changed'));
      const onClose = () => reject(codedError('setup_cancelled', 'Setup cancelled; hosts.json was not changed'));
      rl.once('close', onClose);
      rl.question(q, (answer) => {
        rl.off('close', onClose);
        resolve(answer);
      });
    });
  return {
    write: (text) => output.write(text),
    async ask(label, { defaultValue = '' } = {}) {
      const suffix = defaultValue ? ` [${displaySafe(defaultValue)}]` : '';
      const answer = (await question(`${label}${suffix}: `)).trim();
      return answer || defaultValue;
    },
    async confirm(label, { defaultYes = false } = {}) {
      const answer = (await question(`${label} ${defaultYes ? '[Y/n]' : '[y/N]'} `)).trim().toLowerCase();
      if (!answer) return defaultYes;
      return answer === 'y' || answer === 'yes';
    },
    close: () => rl.close(),
  };
}

function readBase({ hardened, userConfigPath, hardenedConfigPath, expectedRootUid, platform }) {
  if (hardened) {
    const { rawBytes } = verifyHardenedConfigFile(hardenedConfigPath, { expectedRootUid, platform });
    return { path: hardenedConfigPath, bytes: rawBytes, exists: true };
  }
  if (!fs.existsSync(userConfigPath)) return { path: userConfigPath, bytes: null, exists: false };
  verifyPrivateFile(userConfigPath);
  return { path: userConfigPath, bytes: fs.readFileSync(userConfigPath), exists: true };
}

function hashOf(base) {
  return base.bytes === null ? null : sha256Hex(base.bytes);
}

function parseBase(base) {
  if (base.bytes === null) return emptyBaseConfig();
  const raw = parseJsonStrict(base.bytes.toString('utf8'), base.path);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw codedError('invalid_config', `${base.path} must contain a JSON object`);
  }
  return raw;
}

function readOverlay(overlayPath) {
  return validateOverlayFile(parseJsonStrict(readBoundedFile(overlayPath, OVERLAY_FILE_OPTS).toString('utf8'), 'overlay'));
}

function loadValidatedBase(opts, registry) {
  const base = readBase(opts);
  const baseRaw = parseBase(base);
  if (base.exists) {
    try {
      validateHostsConfig(baseRaw, { providers: registry });
    } catch (err) {
      throw codedError('invalid_config', `Current ${base.path} is invalid: ${displaySafe(err.message)}`, 'Fix or remove it before running sap setup');
    }
  }
  return { base, baseRaw };
}

function assertNotShadowedByHardened(hardened, defaultHardenedMarkerPath) {
  if (!hardened && defaultHardenedMarkerPath && fs.existsSync(defaultHardenedMarkerPath)) {
    // A plugin-vendored sap cannot see the Hardened install; editing the user file would not reach the root config.
    throw codedError(
      'hardened_profile_detected',
      `A Hardened Profile install exists (${defaultHardenedMarkerPath}) but this sap is not the hardened binary`,
      `Run: ${path.join(DEFAULT_HARDENED_PREFIX, 'bin/sap')} setup ...`,
    );
  }
}

function shellQuote(s) {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`;
}

/** Map the root-owned hardened.json marker to runSetup's `hardenedInstall` (prefix, plist dir, target user). */
export function hardenedInstallFromMarker(meta) {
  if (!meta) return null;
  return {
    prefix: meta.prefix,
    plistDir: typeof meta.plistPath === 'string' ? path.dirname(meta.plistPath) : DEFAULT_PLIST_DIR,
    targetUser: typeof meta.targetUser === 'string' ? meta.targetUser : null,
  };
}

function hardenedApplyCommand({ prefix, plistDir, targetUser }, userConfigPath, baseHash, configHash) {
  const args = [path.join(prefix, 'bin/sap'), 'install', '--hardened'];
  // Pin the installed target user so running the command from another sudo account cannot retarget the install.
  if (targetUser) args.push('--user', targetUser);
  if (prefix !== DEFAULT_HARDENED_PREFIX) args.push('--prefix', prefix);
  if (plistDir !== DEFAULT_PLIST_DIR) args.push('--plist-dir', plistDir);
  args.push('--config', userConfigPath, '--expect-base', baseHash, '--expect-config', configHash);
  return `sudo ${args.map(shellQuote).join(' ')}`;
}

function describeRef(providerId, ref) {
  const parts = Object.entries(ref ?? {}).map(([k, v]) => `${displaySafe(k)}=${displaySafe(v)}`);
  return `${providerId}: ${parts.join(', ')}`;
}

async function chooseProvider(candidate, { prompter, registry, needsWrite }) {
  const usable = (id) => {
    const p = getProvider(id, registry);
    return p && (!needsWrite || typeof p.writeItem === 'function');
  };
  const configured = Object.keys(candidate.providers).filter(usable);
  if (configured.length === 1) return configured[0];
  const pool = configured.length ? configured : Object.keys(registry).filter(usable);
  if (pool.length === 0) {
    throw codedError('no_usable_provider', needsWrite
      ? 'No configured secret provider supports writing (required for OAuth bindings)'
      : 'No secret provider is available');
  }
  if (pool.length === 1) return pool[0];
  for (let attempt = 0; attempt < MAX_FIELD_ATTEMPTS; attempt++) {
    const picked = await prompter.ask(`Secret provider (${pool.join(', ')})`, { defaultValue: pool[0] });
    if (pool.includes(picked)) return picked;
    prompter.write(`  Unknown provider "${displaySafe(picked)}".\n`);
  }
  throw codedError('setup_cancelled', 'Too many invalid answers; hosts.json was not changed');
}

// `remembered` holds the user's own earlier answers for this run; reusable fields (account, vault) become the Enter default.
async function collectMapping(installedId, change, candidate, fragment, { prompter, registry, remembered = {} }) {
  const auth = change.afterDef.auth;
  const providerId = await chooseProvider(candidate, { prompter, registry, needsWrite: auth.type === 'oauth' });
  const provider = getProvider(providerId, registry);
  const providerRaw = Object.hasOwn(candidate.providers, providerId) ? candidate.providers[providerId] : {};
  const normalizedProviders = { [providerId]: provider.validateProviderConfig(providerRaw, `providers.${providerId}`) };
  const hints = fragment.providerHints[providerId] ?? {};
  const fields = provider.setup?.fields ?? [];
  if (fields.length === 0) throw codedError('provider_not_setup_capable', `Provider "${providerId}" has no setup descriptor`);

  prompter.write(`\nSecret mapping for ${installedId} (${provider.setup.itemLabel ?? providerId}):\n`);
  if (fragment.hints[change.sourceId]) prompter.write(`  Plugin note: ${displaySafe(fragment.hints[change.sourceId])}\n`);
  for (let attempt = 0; attempt < MAX_FIELD_ATTEMPTS; attempt++) {
    const ref = {};
    for (const field of fields) {
      const label = `  ${field.label}${field.required ? '' : ' (optional)'}`;
      // Plugin hints are suggestions only (ADR-0009 §2): each one needs an explicit yes, and declining leaves the field empty.
      const hint = field.hintable && typeof hints[field.key] === 'string' ? hints[field.key] : '';
      let value = '';
      if (hint && (await prompter.confirm(`  Use plugin-suggested ${field.label} "${displaySafe(hint)}"?`))) {
        value = hint;
      } else {
        const previous = field.reusable ? remembered[`${providerId}:${field.key}`] ?? '' : '';
        value = await prompter.ask(label, { defaultValue: previous });
        while (field.required && !value) value = await prompter.ask(`${label} (required)`);
      }
      if (value) ref[field.key] = value;
    }
    const mapping = { provider: providerId, ref };
    try {
      validateSecretMapping(installedId, mapping, normalizedProviders, { providers: registry, auth });
      for (const field of fields) {
        if (field.reusable && ref[field.key]) remembered[`${providerId}:${field.key}`] = ref[field.key];
      }
      if (!Object.hasOwn(candidate.providers, providerId)) candidate.providers[providerId] = {};
      return mapping;
    } catch (err) {
      prompter.write(`  Invalid mapping: ${displaySafe(err.message)}\n`);
    }
  }
  throw codedError('setup_cancelled', 'Too many invalid answers; hosts.json was not changed');
}

/**
 * The setup lock serialises commits and dialog runs (ADR-0015 §10.2). Staleness is decided by the owner PID, so a
 * dialog that stays open for minutes keeps its lock. `wait: false` fails at once with `setup_busy`.
 */
async function acquireSetupLock(userConfigPath, { wait = true } = {}) {
  const configDir = path.dirname(userConfigPath);
  verifyPrivateDir(configDir, { create: true });
  try {
    return await acquireLock(path.join(configDir, SETUP_LOCK_NAME), { timeoutMs: wait ? 5_000 : 250, staleMs: SETUP_LOCK_STALE_MS });
  } catch (err) {
    if (/^Timed out acquiring/.test(err.message)) {
      throw codedError('setup_busy', 'Another sap setup run is in progress; nothing was written', 'Finish or cancel the other setup run (or its dialog), then re-run');
    }
    throw err;
  }
}

function writeCandidate(candidate, base, { userConfigPath, hardened, expectedRootUid, platform, heldLock = false }) {
  const configDir = path.dirname(userConfigPath);
  verifyPrivateDir(configDir, { create: true });
  const locked = heldLock ? Promise.resolve(() => {}) : acquireSetupLock(userConfigPath);
  return locked.then((release) => {
    try {
      const current = readBase({ hardened, userConfigPath, hardenedConfigPath: base.path, expectedRootUid, platform });
      if (hashOf(current) !== hashOf(base)) {
        throw codedError('config_changed', `${base.path} changed while setup was running; nothing was written`, 'Re-run sap setup');
      }
      if (hardened && fs.existsSync(userConfigPath)) verifyPrivateFile(userConfigPath);
      const content = Buffer.from(JSON.stringify(candidate, null, 2) + '\n', 'utf8');
      const tmp = path.join(configDir, `.hosts.json.${process.pid}.${Date.now()}.tmp`);
      const fd = fs.openSync(
        tmp,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW,
        0o600,
      );
      try {
        try {
          let off = 0;
          while (off < content.length) off += fs.writeSync(fd, content, off, content.length - off);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fs.renameSync(tmp, userConfigPath);
      } catch (err) {
        try { fs.unlinkSync(tmp); } catch {}
        throw err;
      }
      const dfd = fs.openSync(configDir, fs.constants.O_RDONLY);
      try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
      return sha256Hex(content);
    } finally {
      release();
    }
  });
}

function describeFragmentBinding(fragment, id) {
  const hint = fragment.hints[id] ? ` - ${displaySafe(fragment.hints[id])}` : '';
  return `${displaySafe(id)}  ${displaySafe(fragment.definitions[id].origin)}${hint}`;
}

/** ADR-0014 §3: first install without selection flags. No default; empty or invalid input re-prompts. */
async function chooseBindings(fragment, { prompter }) {
  const ids = Object.keys(fragment.definitions);
  // Menu numbers would be ambiguous if a binding ID is itself a number; then only IDs are accepted.
  const numbered = !ids.some((id) => /^\d+$/.test(id));
  prompter.write(`\nPlugin "${displaySafe(fragment.plugin)}" offers ${ids.length} bindings:\n`);
  ids.forEach((id, i) => prompter.write(`  ${numbered ? `${i + 1}.` : '-'} ${describeFragmentBinding(fragment, id)}\n`));
  const question = `Install which bindings? Enter ${numbered ? 'numbers or IDs' : 'IDs'} (comma-separated), or "all"`;
  for (let attempt = 0; attempt < MAX_FIELD_ATTEMPTS; attempt++) {
    const answer = (await prompter.ask(question)).trim();
    // An exact binding ID wins over the "all" keyword.
    if (answer.toLowerCase() === 'all' && !ids.includes(answer)) return ids;
    const tokens = answer.split(/[\s,]+/).filter(Boolean);
    const picked = [];
    let bad = null;
    for (const t of tokens) {
      const isIndex = numbered && /^\d+$/.test(t) && Number(t) >= 1 && Number(t) <= ids.length;
      const id = isIndex ? ids[Number(t) - 1] : t;
      if (!ids.includes(id)) { bad = t; break; }
      if (!picked.includes(id)) picked.push(id);
    }
    if (bad !== null) prompter.write(`  Unknown binding "${displaySafe(bad)}".\n`);
    else if (picked.length) return picked;
    else prompter.write('  Select at least one binding.\n');
  }
  throw codedError('setup_cancelled', 'Too many invalid answers; hosts.json was not changed');
}

// The plugin's sap wrapper path is unknown here (EMBEDDING.md §2), so name the flag rather than a full command line.
function renderAvailable(fragment, plan) {
  if (!plan.available.length) return [];
  const lines = ['\nAvailable, not installed (no policy added):'];
  for (const id of plan.available) {
    lines.push(`  ${describeFragmentBinding(fragment, id)}`);
    lines.push(`    add with: run setup for this fragment again with only --binding ${displaySafe(id)}`);
  }
  const removed = plan.changes.filter((c) => c.kind === 'remove').map((c) => displaySafe(c.installedId));
  if (removed.length) {
    lines.push(
      `  ! ${removed.join(', ')} ${removed.length === 1 ? 'was' : 'were'} removed from the plugin and bindings are available that you have not installed.`,
      '    If one of them replaces a removed binding, re-run with --binding <id>.',
    );
  }
  return lines;
}

function renderItemInstructions(installedIds, candidate, validated, registry) {
  const lines = [];
  for (const id of installedIds) {
    const b = validated.bindings[id];
    const mapping = candidate.secrets[id];
    const provider = getProvider(mapping.provider ?? Object.keys(validated.providers)[0], registry);
    lines.push(`\n${id}: ${provider?.setup?.itemLabel ?? 'vault item'} ${describeRef(mapping.provider ?? '', mapping.ref)}`);
    for (const f of vaultFieldsForAuth(b.auth)) lines.push(`  field "${displaySafe(f.field)}" (${f.mode})`);
    lines.push(`  field "sap_allowed_origin" = ${requiredOriginsValue(b)}`);
    lines.push('  (if sap_allowed_origin is absent, the item URL fallback from ADR-0003 applies)');
  }
  return lines;
}

const cancelled = (message = 'Setup cancelled; hosts.json was not changed') => codedError('setup_cancelled', message);

/** Exit code for a returned setup result: a dialog run that wrote but could not activate the config exits 1 (ADR-0015 §10.5). */
export function setupExitCode(result) {
  return result?.applied === true && result.active === false ? 1 : 0;
}

export function setupErrorExitCode(err) {
  if (err?.code === 'setup_cancelled') return 130;
  return err?.code === 'invalid_argument' || err?.code === 'setup_requires_tty' ? 2 : 1;
}

// Collects review text for the dialog; any terminal question in a dialog run is a bug and fails closed.
function createCollectingPrompter() {
  const out = [];
  const refuse = (label) => Promise.reject(codedError('setup_requires_tty', `This setup run needs terminal input (${displaySafe(label)}); it cannot run with --dialog`));
  return { write: (t) => out.push(t), ask: refuse, confirm: refuse, close() {}, text: () => out.join('') };
}

/** Plan step: base config plus the candidate for the requested run. Never writes. */
async function planRun({ fragmentPath, asId, removePlugin, overlayPath, removeOverlay, bindings, all, baseRaw, registry, chooseSelection }) {
  let plan;
  let fragment = null;
  if (overlayPath !== null) {
    plan = planOverlayApply(baseRaw, readOverlay(overlayPath));
  } else if (removeOverlay !== null) {
    plan = planOverlayRemoval(baseRaw, removeOverlay, bindings);
  } else if (removePlugin !== null) {
    plan = bindings.length ? planBindingRemoval(baseRaw, removePlugin, bindings) : planPluginRemoval(baseRaw, removePlugin);
  } else {
    fragment = validateFragment(parseJsonStrict(readFragmentFile(fragmentPath).toString('utf8'), 'fragment'), { providers: registry });
    assertFragmentSelection(fragment, bindings);
    const installedRecord = Object.hasOwn(baseRaw.plugins ?? {}, fragment.plugin) ? baseRaw.plugins[fragment.plugin]?.bindings : null;
    const isUpgrade = Object.keys(installedRecord ?? {}).length > 0;
    let selection;
    if (all) selection = 'all';
    else if (bindings.length || asId !== null || isUpgrade) selection = bindings;
    else if (Object.keys(fragment.definitions).length === 1) selection = 'all';
    else selection = await chooseSelection(fragment);
    plan = planFragmentInstall(baseRaw, fragment, { asId, selection });
  }
  return { plan, fragment };
}

/** Review step: the same text a TTY run prints, plus the highlighted lines for the dialog summary. */
function renderReview({ heading, pluginId, changes, candidate, installedIds, availableLines, droppedOverlayRules }) {
  const parts = [`\n${heading} "${pluginId}":\n`];
  const escalations = [];
  for (const c of changes) {
    const lines = c.overlay ? renderOverlayChange(c) : renderChange(c);
    parts.push(lines.join('\n') + '\n');
    if (c.kind === 'add' || c.kind === 'update') parts.push(`  ! ${LEAST_PRIVILEGE_NOTICE}\n`);
    for (const l of lines) {
      const m = /^\s*!\s+(.*)$/.exec(l);
      if (m && m[1].trim() && !m[1].trim().endsWith(':')) escalations.push(`${c.installedId}: ${m[1].trim()}`);
    }
  }
  if (droppedOverlayRules.length) {
    parts.push(
      '  ! Widening rules were dropped from your overlay. To allow them again, put them in an overlay file and run\n' +
        '    sap setup --overlay <file> after this upgrade; it is reviewed against the new binding.\n',
    );
  }
  for (const note of findSharedOrigins(candidate, installedIds)) parts.push(`  ! ${note}\n`);
  if (availableLines.length) parts.push(availableLines.join('\n') + '\n');
  return { text: parts.join(''), escalations };
}

function validateCandidate(candidate, registry) {
  try {
    return validateHostsConfig(candidate, { providers: registry });
  } catch (err) {
    throw codedError('invalid_candidate', `Resulting hosts.json would be invalid: ${displaySafe(err.message)}`);
  }
}

/** TTY approval (ADR-0009 §4): review, "Continue?", secret mappings, validation, "Write?". */
async function approveOnTty(ctx, { prompter, registry, target }) {
  const { candidate, changes, mappingTargets, fragment } = ctx;
  prompter.write(ctx.review.text);
  if (changes.length && !(await prompter.confirm('\nContinue with these binding changes?'))) throw cancelled();

  const oauthRelogin = [];
  const remembered = {};
  for (const c of mappingTargets) {
    if (!c.needsMapping && c.credentialChange) {
      const existing = candidate.secrets[c.installedId];
      prompter.write(`\n${c.installedId}: origin or auth changed. Current mapping: ${describeRef(existing.provider ?? '', existing.ref)}\n`);
      if (await prompter.confirm('  Keep using this item for the changed binding?')) {
        if (c.afterDef.auth.type === 'oauth') oauthRelogin.push(c.installedId);
        continue;
      }
    }
    const previousTtl = candidate.secrets[c.installedId]?.ttlSeconds;
    candidate.secrets[c.installedId] = await collectMapping(c.installedId, c, candidate, fragment, { prompter, registry, remembered });
    if (previousTtl !== undefined) candidate.secrets[c.installedId].ttlSeconds = previousTtl;
    if (c.afterDef.auth.type === 'oauth') oauthRelogin.push(c.installedId);
  }

  const validated = validateCandidate(candidate, registry);
  for (const w of validated.warnings) prompter.write(`  ! ${displaySafe(w.message)}\n`);
  if (!(await prompter.confirm(`\nWrite ${target}?`))) throw cancelled();
  return { validated, oauthRelogin };
}

/** Dialog approval (ADR-0015 §10.2): the candidate is validated first; nothing is written before Apply. */
async function approveInDialog(ctx, { approver, registry, base, userConfigPath, audit, signal }) {
  const { candidate, changes, pluginId, heading, droppedOverlayRules } = ctx;
  const validated = validateCandidate(candidate, registry);
  const warnings = validated.warnings.map((w) => `  ! ${displaySafe(w.message)}\n`).join('');
  const fullText = [
    'skill-auth-proxy: sap setup review',
    `Base config: ${base.path}${base.exists ? '' : ' (new file)'}`,
    ctx.review.text + warnings,
    `Apply writes ${userConfigPath} and restarts a running sap daemon.`,
    POLICY_BOUNDARY_STATEMENT,
    '',
  ].join('\n');
  const affected = changes.filter((c) => c.kind !== 'unchanged').map((c) => c.installedId);
  const count = (k) => changes.filter((c) => c.kind === k).length;
  const decision = await approver.approve({
    pluginId,
    heading,
    bindings: affected,
    configPath: userConfigPath,
    counts: { added: count('add'), updated: count('update'), removed: count('remove'), dropped: droppedOverlayRules.length },
    escalations: ctx.review.escalations,
    fullText,
    signal,
  });
  const auditDecision = (outcome) => audit({ outcome, bindings: affected, configHash: hashOf(base), reviewOpened: decision?.reviewOpened === true });
  if (decision?.outcome === 'apply') return { validated, oauthRelogin: [], affected, reviewOpened: true };
  if (decision?.outcome === 'cancel' || decision?.outcome === 'timeout') {
    auditDecision(decision.outcome === 'timeout' ? 'timeout' : 'cancelled');
    throw cancelled(decision.outcome === 'timeout'
      ? 'The setup dialog timed out; hosts.json was not changed'
      : 'Setup cancelled in the dialog; hosts.json was not changed');
  }
  throw codedError(
    'confirmation_unavailable',
    `Native setup dialog is unavailable: ${displaySafe(decision?.reason ?? 'unknown error')}; hosts.json was not changed`,
    'Ask the user to run the same sap setup command (without --dialog) in a terminal',
  );
}

function defaultDaemonControl() {
  const { socketPath, configPath, auditLogPath } = defaultPaths();
  return {
    restartIfRunning: (expectedConfigHash) => restartIfRunning({
      socketPath,
      expectedConfigHash,
      start: () => ensureProxy({ socketPath, configPath, auditLogPath }),
    }),
  };
}

/**
 * `sap setup`: plan -> review text -> approve (TTY or `--dialog`) -> commit. Human-facing text goes to
 * `prompter.write` (stderr; collected silently for `--dialog`); the return value is a JSON-serializable summary for stdout.
 */
export async function runSetup({
  fragmentPath = null,
  asId = null,
  removePlugin = null,
  overlayPath = null,
  removeOverlay = null,
  check = false,
  dialog = false,
  bindings = [],
  all = false,
  interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY),
  prompter: injectedPrompter = null,
  dialogApprover = null,
  daemonControl = null,
  hardened = false,
  hardenedConfigPath = null,
  hardenedInstall = null,
  defaultHardenedMarkerPath = null,
  userConfigPath = defaultPaths().configPath,
  runtimeDir = defaultPaths().runtimeDir,
  auditLogPath = defaultPaths().auditLogPath,
  expectedRootUid = 0,
  platform = process.platform,
  env = process.env,
  registry = PROVIDERS,
  registerSignalHandlers = true,
} = {}) {
  if (dialog && check) throw codedError('invalid_argument', '--dialog cannot be combined with --check');
  if (all && (bindings.length || asId !== null || removePlugin !== null || check)) {
    throw codedError('invalid_argument', '--all cannot be combined with --binding, --as, --remove, or --check');
  }
  if (overlayPath !== null && (fragmentPath !== null || bindings.length || all || asId !== null || removePlugin !== null || removeOverlay !== null)) {
    throw codedError('invalid_argument', '--overlay cannot be combined with a fragment, --binding, --all, --as, --remove, or --remove-overlay');
  }
  if (removeOverlay !== null && (fragmentPath !== null || all || asId !== null || removePlugin !== null || check)) {
    throw codedError('invalid_argument', '--remove-overlay can only be combined with --binding');
  }
  if (check && overlayPath !== null) {
    // ADR-0015 §4: agent-safe. Reads hosts.json to check IDs and classify rules; never writes and needs no TTY.
    assertNotShadowedByHardened(hardened, defaultHardenedMarkerPath);
    const overlay = readOverlay(overlayPath);
    const { base, baseRaw } = loadValidatedBase({ hardened, userConfigPath, hardenedConfigPath, expectedRootUid, platform }, registry);
    const { changes } = planOverlayApply(baseRaw, overlay);
    return {
      ok: true,
      checked: true,
      plugin: overlay.plugin,
      configPath: base.path,
      bindings: changes.map((c) => ({
        binding: c.installedId,
        rules: c.overlay.rules.map((r) => ({ list: r.list, index: r.index, classification: r.classification, rule: r.rule })),
      })),
    };
  }
  if (check) {
    // Read-only validation for agents and CI: no TTY, no hosts.json access, nothing written.
    if (fragmentPath === null || asId !== null || removePlugin !== null) {
      throw codedError('invalid_argument', 'Usage: sap setup --check <fragment.json> [--binding <id>]...');
    }
    const fragment = validateFragment(parseJsonStrict(readFragmentFile(fragmentPath).toString('utf8'), 'fragment'), { providers: registry });
    assertFragmentSelection(fragment, bindings);
    const { pluginId, changes } = planFragmentInstall(emptyBaseConfig(), fragment, { selection: 'all' });
    return { ok: true, checked: true, pluginId, bindings: changes.map((c) => c.installedId), sharedOrigins: fragmentSharedOrigins(fragment) };
  }
  if (!dialog && !interactive) {
    throw codedError(
      'setup_requires_tty',
      'sap setup must be run by a human in an interactive terminal (stdin and stderr must be TTYs)',
      'Run sap setup yourself in a terminal; agents must not edit hosts.json',
    );
  }
  if ([fragmentPath, removePlugin, overlayPath, removeOverlay].filter((v) => v !== null).length !== 1) {
    throw codedError(
      'invalid_argument',
      'Usage: sap setup <fragment.json> [--binding <id>]... [--as <bindingId>] | sap setup <fragment.json> --all | sap setup --remove <pluginId> [--binding <id>]... | sap setup --overlay <overlay.json> | sap setup --remove-overlay <pluginId> [--binding <id>]... (each write form also accepts --dialog)',
    );
  }
  if (asId !== null && removePlugin !== null) throw codedError('invalid_argument', '--as cannot be combined with --remove');

  const terminalRemediation = 'Ask the user to run the same sap setup command (without --dialog) in a terminal';
  let approver = null;
  if (dialog) {
    if (asId !== null) {
      throw codedError('setup_requires_tty', `--as ${asId} needs a secret mapping entered in a terminal; it cannot run with --dialog`, terminalRemediation);
    }
    // ADR-0015 §10.4: the hardened sap runs inside the Seatbelt profile, which (correctly) blocks dialogs.
    if (hardened || (defaultHardenedMarkerPath && fs.existsSync(defaultHardenedMarkerPath))) {
      throw codedError(
        'dialog_unavailable_hardened',
        '--dialog is not available with a Hardened Profile install',
        'Ask the user to run the same sap setup command (without --dialog) in a terminal and then the printed sudo apply command',
      );
    }
    approver = dialogApprover ?? createSetupDialogApprover({ runtimeDir, platform, env });
    const avail = approver.preflight();
    if (!avail?.ok) {
      throw codedError('confirmation_unavailable', `Native setup dialog is unavailable: ${displaySafe(avail?.reason ?? 'unknown reason')}`, terminalRemediation);
    }
  }

  assertNotShadowedByHardened(hardened, defaultHardenedMarkerPath);
  if (hardened && (!hardenedInstall || typeof hardenedInstall.targetUser !== 'string' || !hardenedInstall.targetUser)) {
    throw codedError('invalid_argument', 'Hardened setup requires the hardened install metadata (including targetUser)', 'Re-run: sudo sap install --hardened');
  }

  // A dialog run holds the setup lock from planning to commit, so only one setup dialog is open at a time.
  const releaseLock = dialog ? await acquireSetupLock(userConfigPath, { wait: false }) : null;
  const prompter = dialog ? createCollectingPrompter() : injectedPrompter ?? createTtyPrompter();
  const signalAbort = dialog ? new AbortController() : null;
  const onSig = signalAbort ? () => signalAbort.abort('signal') : null;
  if (onSig && registerSignalHandlers) {
    process.on('SIGINT', onSig);
    process.on('SIGTERM', onSig);
  }
  try {
    if (dialog) verifyPrivateDir(runtimeDir, { create: true });
    const { base, baseRaw } = loadValidatedBase({ hardened, userConfigPath, hardenedConfigPath, expectedRootUid, platform }, registry);
    prompter.write(`Base config: ${base.path}${base.exists ? '' : ' (new file)'}\n`);

    const overlayRun = overlayPath !== null || removeOverlay !== null;
    const { plan, fragment } = await planRun({
      fragmentPath, asId, removePlugin, overlayPath, removeOverlay, bindings, all, baseRaw, registry,
      chooseSelection: dialog
        ? () => { throw codedError('setup_requires_tty', 'A first install needs the binding chooser and secret mappings in a terminal; it cannot run with --dialog', terminalRemediation); }
        : (frag) => chooseBindings(frag, { prompter }),
    });
    const { candidate, changes, pluginId } = plan;
    const ownRecord = (cfg) => (Object.hasOwn(cfg?.plugins ?? {}, pluginId) ? cfg.plugins[pluginId] : null);
    const partialRemoval = removePlugin !== null && ownRecord(candidate) !== null;

    const mappingTargets = changes.filter((c) => c.kind !== 'remove' && (c.needsMapping || c.credentialChange));
    if (dialog && mappingTargets.length) {
      const ids = mappingTargets.map((c) => displaySafe(c.installedId)).join(', ');
      throw codedError(
        'setup_requires_tty',
        `Binding${mappingTargets.length === 1 ? '' : 's'} ${ids} need${mappingTargets.length === 1 ? 's' : ''} a secret mapping (new binding or changed credential use); this cannot run with --dialog`,
        terminalRemediation,
      );
    }
    const recordChanged = JSON.stringify(canonicalize(ownRecord(baseRaw))) !== JSON.stringify(canonicalize(ownRecord(candidate)));
    const availableLines = fragment ? renderAvailable(fragment, plan) : [];
    if ((fragment || overlayRun) && !recordChanged && mappingTargets.length === 0 && changes.every((c) => c.kind === 'unchanged')) {
      prompter.write(`Plugin "${pluginId}" is already up to date; nothing to change.\n`);
      if (availableLines.length) prompter.write(availableLines.join('\n') + '\n');
      return {
        ok: true, changed: false, pluginId, configPath: userConfigPath,
        ...(fragment ? { available: plan.available } : {}),
        ...(dialog ? { applied: false } : {}),
      };
    }

    const heading = overlayPath !== null
      ? 'Applying your overlay to plugin'
      : removeOverlay !== null
        ? 'Removing your overlay from plugin'
        : removePlugin === null ? 'Installing plugin' : partialRemoval ? 'Removing bindings from plugin' : 'Removing plugin';
    const droppedOverlayRules = changes.flatMap((c) => (c.overlay?.dropped ?? []).map((r) => ({
      binding: c.installedId, list: r.list, rule: r.rule, reason: r.reason,
    })));
    const installedIds = changes.filter((c) => c.kind !== 'remove').map((c) => c.installedId);
    const review = renderReview({ heading, pluginId, changes, candidate, installedIds, availableLines, droppedOverlayRules });
    const ctx = { candidate, changes, mappingTargets, fragment, pluginId, heading, droppedOverlayRules, review };

    const audit = (entry) => appendAuditLog(auditLogPath, { type: 'setup', approvedVia: 'dialog', pluginId, ...entry });
    const target = hardened ? `${userConfigPath} (staging copy for the Hardened Profile)` : userConfigPath;
    const approval = dialog
      ? await approveInDialog(ctx, { approver, registry, base, userConfigPath, audit, signal: signalAbort.signal })
      : await approveOnTty(ctx, { prompter, registry, target });
    const { validated, oauthRelogin } = approval;

    const baseHash = hashOf(base);
    let configHash;
    try {
      configHash = await writeCandidate(candidate, base, { userConfigPath, hardened, expectedRootUid, platform, heldLock: dialog });
    } catch (err) {
      if (dialog) audit({ outcome: err.code === 'config_changed' ? 'config_changed' : 'write_failed', bindings: approval.affected, configHash: baseHash, reviewOpened: true });
      throw err;
    }
    if (dialog) audit({ outcome: 'applied', bindings: approval.affected, configHash, reviewOpened: true });
    prompter.write(`\nWrote ${userConfigPath} (sha256 ${configHash}).\n`);

    const remaining = installedIds.filter((id) => Object.hasOwn(validated.bindings, id));
    if (!overlayRun) {
      for (const line of renderItemInstructions(remaining, candidate, validated, registry)) prompter.write(line + '\n');
    }

    const next = [];
    let activation = {};
    if (hardened) {
      next.push(hardenedApplyCommand(hardenedInstall, userConfigPath, baseHash, configHash));
    } else if (dialog) {
      // ADR-0015 §10.3: activate the new config and report it separately from the write.
      try {
        const res = await (daemonControl ?? defaultDaemonControl()).restartIfRunning(configHash);
        activation = { active: true, restarted: res?.restarted === true };
      } catch (err) {
        activation = {
          active: false,
          restarted: false,
          error: typeof err?.code === 'string' && /^[a-z_]+$/.test(err.code) ? err.code : 'restart_failed',
          reason: displaySafe(err?.message ?? 'restart failed'),
        };
        next.push('sap restart', `sap status   (configHash must be ${configHash})`);
      }
    } else {
      next.push('sap restart', `sap status   (configHash must be ${configHash})`);
    }
    // OAuth tokens are bound to their issuing config, so log in before verifying.
    for (const id of oauthRelogin) next.push(`sap login ${id}`);
    if (remaining.length && !overlayRun) next.push(`sap doctor --vault ${remaining.join(' ')}`);
    for (const c of changes) {
      if (c.kind !== 'remove' && c.installedId !== c.sourceId) next.push(`skills call this instance with: sap -b ${c.installedId} ...`);
    }
    if (next.length) prompter.write('\nNext steps:\n' + next.map((s) => `  ${s}`).join('\n') + '\n');

    return {
      ok: !dialog || activation.active === true,
      changed: true,
      pluginId,
      configPath: userConfigPath,
      configHash,
      ...(hardened ? { expectBase: baseHash, expectConfig: configHash } : {}),
      ...(dialog ? { approvedVia: 'dialog', applied: true, ...activation } : {}),
      bindings: remaining,
      ...(fragment ? { available: plan.available } : {}),
      ...(droppedOverlayRules.length ? { droppedOverlayRules } : {}),
      nextSteps: next,
    };
  } finally {
    if (onSig && registerSignalHandlers) {
      process.off('SIGINT', onSig);
      process.off('SIGTERM', onSig);
    }
    if (!dialog && !injectedPrompter) prompter.close();
    releaseLock?.();
  }
}
