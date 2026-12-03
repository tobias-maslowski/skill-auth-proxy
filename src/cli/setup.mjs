import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { PROVIDERS, getProvider } from '../proxy/providers/index.mjs';
import { validateHostsConfig, validateSecretMapping } from '../proxy/config.mjs';
import { defaultPaths, verifyHardenedConfigFile, verifyPrivateDir, verifyPrivateFile } from '../shared/runtime.mjs';
import { acquireLock } from './ensure-proxy.mjs';
import { DEFAULT_HARDENED_PREFIX, DEFAULT_PLIST_DIR } from './hardened-common.mjs';
import {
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
import { planOverlayApply, planOverlayRemoval, renderOverlayChange, validateOverlayFile } from './setup-overlay.mjs';

const MAX_FIELD_ATTEMPTS = 3;
const SETUP_LOCK_NAME = '.setup.lock';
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

function writeCandidate(candidate, base, { userConfigPath, hardened, expectedRootUid, platform }) {
  const configDir = path.dirname(userConfigPath);
  verifyPrivateDir(configDir, { create: true });
  return acquireLock(path.join(configDir, SETUP_LOCK_NAME), { timeoutMs: 5_000 }).then((release) => {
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

/**
 * Interactive `sap setup`. All human-facing text goes to `prompter.write` (stderr); the return value is a
 * JSON-serializable summary for stdout.
 */
export async function runSetup({
  fragmentPath = null,
  asId = null,
  removePlugin = null,
  overlayPath = null,
  removeOverlay = null,
  check = false,
  bindings = [],
  all = false,
  interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY),
  prompter: injectedPrompter = null,
  hardened = false,
  hardenedConfigPath = null,
  hardenedInstall = null,
  defaultHardenedMarkerPath = null,
  userConfigPath = defaultPaths().configPath,
  expectedRootUid = 0,
  platform = process.platform,
  registry = PROVIDERS,
} = {}) {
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
  if (!interactive) {
    throw codedError(
      'setup_requires_tty',
      'sap setup must be run by a human in an interactive terminal (stdin and stderr must be TTYs)',
      'Run sap setup yourself in a terminal; agents must not edit hosts.json',
    );
  }
  if ([fragmentPath, removePlugin, overlayPath, removeOverlay].filter((v) => v !== null).length !== 1) {
    throw codedError(
      'invalid_argument',
      'Usage: sap setup <fragment.json> [--binding <id>]... [--as <bindingId>] | sap setup <fragment.json> --all | sap setup --remove <pluginId> [--binding <id>]... | sap setup --overlay <overlay.json> | sap setup --remove-overlay <pluginId> [--binding <id>]...',
    );
  }
  if (asId !== null && removePlugin !== null) throw codedError('invalid_argument', '--as cannot be combined with --remove');

  assertNotShadowedByHardened(hardened, defaultHardenedMarkerPath);
  if (hardened && (!hardenedInstall || typeof hardenedInstall.targetUser !== 'string' || !hardenedInstall.targetUser)) {
    throw codedError('invalid_argument', 'Hardened setup requires the hardened install metadata (including targetUser)', 'Re-run: sudo sap install --hardened');
  }

  const prompter = injectedPrompter ?? createTtyPrompter();
  try {
    const { base, baseRaw } = loadValidatedBase({ hardened, userConfigPath, hardenedConfigPath, expectedRootUid, platform }, registry);
    prompter.write(`Base config: ${base.path}${base.exists ? '' : ' (new file)'}\n`);

    let plan;
    let fragment = null;
    const overlayRun = overlayPath !== null || removeOverlay !== null;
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
      else selection = await chooseBindings(fragment, { prompter });
      plan = planFragmentInstall(baseRaw, fragment, { asId, selection });
    }
    const { candidate, changes, pluginId } = plan;
    const ownRecord = (cfg) => (Object.hasOwn(cfg?.plugins ?? {}, pluginId) ? cfg.plugins[pluginId] : null);
    const partialRemoval = removePlugin !== null && ownRecord(candidate) !== null;

    const mappingTargets = changes.filter((c) => c.kind !== 'remove' && (c.needsMapping || c.credentialChange));
    const recordChanged = JSON.stringify(ownRecord(baseRaw)) !== JSON.stringify(ownRecord(candidate));
    const availableLines = fragment ? renderAvailable(fragment, plan) : [];
    if ((fragment || overlayRun) && !recordChanged && mappingTargets.length === 0 && changes.every((c) => c.kind === 'unchanged')) {
      prompter.write(`Plugin "${pluginId}" is already up to date; nothing to change.\n`);
      if (availableLines.length) prompter.write(availableLines.join('\n') + '\n');
      return { ok: true, changed: false, pluginId, configPath: userConfigPath, ...(fragment ? { available: plan.available } : {}) };
    }

    const heading = overlayPath !== null
      ? 'Applying your overlay to plugin'
      : removeOverlay !== null
        ? 'Removing your overlay from plugin'
        : removePlugin === null ? 'Installing plugin' : partialRemoval ? 'Removing bindings from plugin' : 'Removing plugin';
    prompter.write(`\n${heading} "${pluginId}":\n`);
    for (const c of changes) {
      prompter.write((c.overlay ? renderOverlayChange(c) : renderChange(c)).join('\n') + '\n');
      if (c.kind === 'add' || c.kind === 'update') prompter.write(`  ! ${LEAST_PRIVILEGE_NOTICE}\n`);
    }
    const droppedOverlayRules = changes.flatMap((c) => (c.overlay?.dropped ?? []).map((r) => ({
      binding: c.installedId, list: r.list, rule: r.rule, reason: r.reason,
    })));
    if (droppedOverlayRules.length) {
      prompter.write(
        '  ! Widening rules were dropped from your overlay. To allow them again, put them in an overlay file and run\n' +
          '    sap setup --overlay <file> after this upgrade; it is reviewed against the new binding.\n',
      );
    }
    const installedIds = changes.filter((c) => c.kind !== 'remove').map((c) => c.installedId);
    for (const note of findSharedOrigins(candidate, installedIds)) prompter.write(`  ! ${note}\n`);
    if (availableLines.length) prompter.write(availableLines.join('\n') + '\n');

    if (changes.length && !(await prompter.confirm('\nContinue with these binding changes?'))) {
      throw codedError('setup_cancelled', 'Setup cancelled; hosts.json was not changed');
    }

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

    let validated;
    try {
      validated = validateHostsConfig(candidate, { providers: registry });
    } catch (err) {
      throw codedError('invalid_candidate', `Resulting hosts.json would be invalid: ${displaySafe(err.message)}`);
    }
    for (const w of validated.warnings) prompter.write(`  ! ${displaySafe(w.message)}\n`);

    const target = hardened ? `${userConfigPath} (staging copy for the Hardened Profile)` : userConfigPath;
    if (!(await prompter.confirm(`\nWrite ${target}?`))) {
      throw codedError('setup_cancelled', 'Setup cancelled; hosts.json was not changed');
    }
    const baseHash = hashOf(base);
    const configHash = await writeCandidate(candidate, base, { userConfigPath, hardened, expectedRootUid, platform });
    prompter.write(`\nWrote ${userConfigPath} (sha256 ${configHash}).\n`);

    const remaining = installedIds.filter((id) => Object.hasOwn(validated.bindings, id));
    if (!overlayRun) {
      for (const line of renderItemInstructions(remaining, candidate, validated, registry)) prompter.write(line + '\n');
    }

    const next = [];
    if (hardened) {
      next.push(hardenedApplyCommand(hardenedInstall, userConfigPath, baseHash, configHash));
    } else {
      next.push('sap restart', `sap status   (configHash must be ${configHash})`);
    }
    // OAuth tokens are bound to their issuing config, so log in before verifying.
    for (const id of oauthRelogin) next.push(`sap login ${id}`);
    if (remaining.length && !overlayRun) next.push(`sap doctor --vault ${remaining.join(' ')}`);
    for (const c of changes) {
      if (c.kind !== 'remove' && c.installedId !== c.sourceId) next.push(`skills call this instance with: sap -b ${c.installedId} ...`);
    }
    prompter.write('\nNext steps:\n' + next.map((s) => `  ${s}`).join('\n') + '\n');

    return {
      ok: true,
      changed: true,
      pluginId,
      configPath: userConfigPath,
      configHash,
      ...(hardened ? { expectBase: baseHash, expectConfig: configHash } : {}),
      bindings: remaining,
      ...(fragment ? { available: plan.available } : {}),
      ...(droppedOverlayRules.length ? { droppedOverlayRules } : {}),
      nextSteps: next,
    };
  } finally {
    if (!injectedPrompter) prompter.close();
  }
}
