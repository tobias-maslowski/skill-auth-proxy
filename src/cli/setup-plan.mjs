import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PROVIDERS, getProvider } from '../proxy/providers/index.mjs';
import { validateBindingDefinition } from '../proxy/config.mjs';
import { getRequiredOriginsForBinding } from '../proxy/oauth.mjs';
import { BINDING_ID_RE } from '../proxy/url-guards.mjs';
import { reconcileOverlay } from './setup-overlay.mjs';

// Pure planning logic for `sap setup` (ADR-0009 §2, §4). No terminal I/O and no writes here.

export const MAX_FRAGMENT_BYTES = 256 * 1024;
export const MAX_FRAGMENT_BINDINGS = 32;
export const MAX_HINT_CHARS = 500;
const ALLOWED_FRAGMENT_KEYS = new Set(['fragmentVersion', 'plugin', 'bindings', 'hints', 'providerHints']);
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const FRAGMENT_SECRET_KEYS = ['secret', 'secretTtlSeconds', 'ttlSeconds', 'provider', 'account', 'vault', 'itemId'];
const DISPLAY_UNSAFE_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}\p{Cs}]/gu;

function codedError(code, message) {
  return Object.assign(new Error(message), { code });
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertId(id, label) {
  if (typeof id !== 'string' || !BINDING_ID_RE.test(id)) {
    throw codedError('invalid_fragment', `${label} "${displaySafe(id)}" must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`);
  }
  // IDs become hosts.json keys; parseJsonStrict would reject the written file on the next read.
  if (FORBIDDEN_JSON_KEYS.has(id)) throw codedError('invalid_fragment', `${label} "${id}" is a reserved name`);
}

/** Make untrusted text safe to print: control, bidi/format, and lone-surrogate code points become visible escapes. */
export function displaySafe(raw) {
  return String(raw ?? '').replace(DISPLAY_UNSAFE_RE, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}

export function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** JSON.parse that rejects prototype-polluting keys anywhere in the document. */
export function parseJsonStrict(text, label) {
  try {
    return JSON.parse(text, (key, value) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) throw codedError('invalid_json', `${label} contains forbidden key "${key}"`);
      return value;
    });
  } catch (err) {
    if (err.code) throw err;
    throw codedError('invalid_json', `${label} is not valid JSON: ${displaySafe(err.message)}`);
  }
}

/** Read a small regular, non-symlink JSON input file (fragment or overlay) without following links or blocking. */
export function readBoundedFile(filePath, { label = 'Fragment', invalidCode = 'invalid_fragment', missingCode = 'fragment_missing' } = {}) {
  let fd;
  try {
    try {
      // O_NONBLOCK: opening a FIFO must not hang before fstat rejects it.
      fd = fs.openSync(path.resolve(filePath), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    } catch (err) {
      if (err.code === 'ELOOP') throw codedError(invalidCode, `${label} path must not be a symlink: ${displaySafe(filePath)}`);
      if (err.code === 'ENOENT') throw codedError(missingCode, `${label} not found: ${displaySafe(filePath)}`);
      throw err;
    }
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw codedError(invalidCode, `${label} is not a regular file: ${displaySafe(filePath)}`);
    if (st.size > MAX_FRAGMENT_BYTES) {
      throw codedError(invalidCode, `${label} exceeds ${MAX_FRAGMENT_BYTES} bytes: ${displaySafe(filePath)}`);
    }
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    return buf.subarray(0, off);
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch {}
  }
}

export function readFragmentFile(fragmentPath) {
  return readBoundedFile(fragmentPath);
}

export function validateFragment(raw, { providers: registry = PROVIDERS } = {}) {
  if (!isPlainObject(raw)) throw codedError('invalid_fragment', 'Fragment must be a JSON object');
  for (const k of Object.keys(raw)) {
    if (!ALLOWED_FRAGMENT_KEYS.has(k)) throw codedError('invalid_fragment', `Unknown key "${displaySafe(k)}" in fragment`);
  }
  if (raw.fragmentVersion !== 1) throw codedError('invalid_fragment', 'fragment.fragmentVersion must be 1');
  assertId(raw.plugin, 'fragment.plugin');
  if (!isPlainObject(raw.bindings)) throw codedError('invalid_fragment', 'fragment.bindings must be an object');
  const ids = Object.keys(raw.bindings);
  if (ids.length === 0 || ids.length > MAX_FRAGMENT_BINDINGS) {
    throw codedError('invalid_fragment', `fragment.bindings must contain 1..${MAX_FRAGMENT_BINDINGS} bindings`);
  }

  const definitions = Object.create(null);
  for (const id of ids) {
    assertId(id, 'fragment binding id');
    const b = raw.bindings[id];
    if (isPlainObject(b)) {
      for (const k of FRAGMENT_SECRET_KEYS) {
        if (b[k] !== undefined) {
          throw codedError('invalid_fragment', `fragment.bindings.${id}.${k} is not allowed: fragments must not carry secret mappings`);
        }
      }
    }
    try {
      definitions[id] = validateBindingDefinition(id, b, `fragment.bindings.${id}`);
    } catch (err) {
      throw codedError('invalid_fragment', displaySafe(err.message));
    }
  }

  const hints = Object.create(null);
  if (raw.hints !== undefined) {
    if (!isPlainObject(raw.hints)) throw codedError('invalid_fragment', 'fragment.hints must be an object');
    for (const [id, text] of Object.entries(raw.hints)) {
      if (!Object.hasOwn(definitions, id)) {
        throw codedError('invalid_fragment', `fragment.hints.${displaySafe(id)} does not name a fragment binding`);
      }
      if (typeof text !== 'string' || text.length > MAX_HINT_CHARS) {
        throw codedError('invalid_fragment', `fragment.hints.${id} must be a string of at most ${MAX_HINT_CHARS} characters`);
      }
      hints[id] = text;
    }
  }

  const providerHints = Object.create(null);
  if (raw.providerHints !== undefined) {
    if (!isPlainObject(raw.providerHints)) throw codedError('invalid_fragment', 'fragment.providerHints must be an object');
    for (const [providerId, hintObj] of Object.entries(raw.providerHints)) {
      const provider = getProvider(providerId, registry);
      if (!provider) throw codedError('invalid_fragment', `fragment.providerHints names unknown provider "${displaySafe(providerId)}"`);
      if (!isPlainObject(hintObj)) throw codedError('invalid_fragment', `fragment.providerHints.${providerId} must be an object`);
      const hintable = new Set((provider.setup?.fields ?? []).filter((f) => f.hintable).map((f) => f.key));
      const out = Object.create(null);
      for (const [k, v] of Object.entries(hintObj)) {
        if (!hintable.has(k)) {
          throw codedError('invalid_fragment', `fragment.providerHints.${providerId}.${displaySafe(k)} is not a hintable field`);
        }
        if (typeof v !== 'string' || !v || v.length > 256) {
          throw codedError('invalid_fragment', `fragment.providerHints.${providerId}.${k} must be a non-empty string (<=256 chars)`);
        }
        out[k] = v;
      }
      providerHints[providerId] = out;
    }
  }

  return { plugin: raw.plugin, rawBindings: raw.bindings, definitions, hints, providerHints };
}

function clone(v) {
  return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

export function emptyBaseConfig() {
  return { providers: {}, bindings: {}, secrets: {}, plugins: {} };
}

/** Origin + auth define where and how a credential is used; any change requires re-confirming the mapping. */
export function credentialUseKey(def) {
  return JSON.stringify({ origin: def.origin, auth: def.auth });
}

function assertSelectionIds(ids, valid, label) {
  const seen = new Set();
  for (const id of ids) {
    if (typeof id !== 'string' || !valid.includes(id)) {
      throw codedError('invalid_argument', `Unknown ${label} "${displaySafe(id)}"; valid IDs: ${valid.map(displaySafe).join(', ') || '(none)'}`);
    }
    if (seen.has(id)) throw codedError('invalid_argument', `Duplicate --binding ${displaySafe(id)}`);
    seen.add(id);
  }
}

/** Validate `--binding` IDs against a fragment (ADR-0014 §1). */
export function assertFragmentSelection(fragment, ids) {
  assertSelectionIds(ids, Object.keys(fragment.definitions), 'fragment binding');
}

/**
 * Plan installing/upgrading a fragment into a raw base config. Returns the candidate raw config (secrets for
 * bindings needing a mapping are left out; the caller fills them), a change list, and the fragment bindings left
 * uninstalled (`available`).
 *
 * `selection` (ADR-0014 §2) is additive: `'all'` or an array of fragment binding IDs to install in addition to
 * the plugin's already installed bindings, which are always updated. A first install must select at least one.
 */
export function planFragmentInstall(baseRaw, fragment, { asId = null, selection = [] } = {}) {
  const candidate = clone(baseRaw ?? emptyBaseConfig());
  candidate.providers ??= {};
  candidate.bindings ??= {};
  candidate.secrets ??= {};
  candidate.plugins ??= {};
  if (!isPlainObject(candidate.bindings) || !isPlainObject(candidate.secrets) || !isPlainObject(candidate.plugins)) {
    throw codedError('invalid_config', 'hosts.json bindings, secrets, and plugins must be objects');
  }
  const pluginId = fragment.plugin;
  const record = (Object.hasOwn(candidate.plugins, pluginId) ? candidate.plugins[pluginId]?.bindings : null) ?? {};
  const storedOverlays = (Object.hasOwn(candidate.plugins, pluginId) ? candidate.plugins[pluginId]?.overlays : null) ?? {};
  const ownerOf = new Map();
  for (const [pid, entry] of Object.entries(candidate.plugins)) {
    for (const installedId of Object.keys(entry?.bindings ?? {})) ownerOf.set(installedId, pid);
  }

  const sourceIds = Object.keys(fragment.definitions);
  const selected = selection === 'all' ? sourceIds : selection;
  if (!Array.isArray(selected)) throw codedError('invalid_argument', 'selection must be "all" or an array of binding IDs');
  assertFragmentSelection(fragment, selected);
  let asSource = null;
  if (asId !== null) {
    assertId(asId, '--as binding id');
    if (selected.length === 1) asSource = selected[0];
    else if (selected.length === 0 && sourceIds.length === 1) asSource = sourceIds[0];
    else {
      throw codedError(
        'as_requires_single_binding',
        `--as is only allowed with exactly one selected binding (this fragment has ${sourceIds.length}; select one with --binding <id>)`,
      );
    }
  }

  // installedId -> sourceId after this setup run, for this plugin.
  const targets = new Map();
  for (const [installedId, sourceId] of Object.entries(record)) targets.set(installedId, sourceId);
  if (asId !== null) {
    if (asId !== asSource && Object.hasOwn(fragment.definitions, asId)) {
      // `sap -b <asId>` in this plugin's skills would otherwise reach the wrong source's credential.
      throw codedError('binding_collision', `--as ${asId} names another binding of this fragment; choose an instance ID that is not a fragment binding ID`);
    }
    if (Object.hasOwn(record, asId) && record[asId] !== asSource) {
      throw codedError('binding_collision', `bindings.${asId} already belongs to plugin "${pluginId}" as an instance of "${record[asId]}"`);
    }
    targets.set(asId, asSource);
  } else {
    // `--all` skips sources installed under any ID. An explicit --binding names the source's own ID, which is what
    // the plugin's skills call with -b, so an --as instance alone does not satisfy it.
    const installedSources = new Set(Object.values(record));
    for (const sourceId of selected) {
      if (selection === 'all' ? installedSources.has(sourceId) : Object.hasOwn(record, sourceId) && record[sourceId] === sourceId) continue;
      if (Object.hasOwn(record, sourceId)) {
        // An --as instance of another source already uses this ID; installing here would silently repoint it.
        throw codedError(
          'binding_collision',
          `bindings.${sourceId} already belongs to plugin "${pluginId}" as an instance of "${record[sourceId]}"; install ${sourceId} with --binding ${sourceId} --as <otherId>`,
        );
      }
      targets.set(sourceId, sourceId);
    }
  }
  if (targets.size === 0) {
    throw codedError('invalid_argument', `Select at least one binding to install; fragment bindings: ${sourceIds.map(displaySafe).join(', ')}`);
  }

  const changes = [];
  const newRecord = {};
  const newOverlays = {};
  const keepOverlay = (installedId) => {
    if (Object.hasOwn(storedOverlays, installedId)) newOverlays[installedId] = storedOverlays[installedId];
  };
  for (const [installedId, sourceId] of targets) {
    const before = Object.hasOwn(candidate.bindings, installedId) ? candidate.bindings[installedId] : undefined;
    const isOwned = Object.hasOwn(record, installedId);
    if (!isOwned && before !== undefined) {
      const owner = ownerOf.get(installedId);
      throw codedError(
        'binding_collision',
        owner
          ? `bindings.${installedId} already belongs to plugin "${owner}"`
          : `bindings.${installedId} already exists as a personal binding; remove it or install with --as <otherId>`,
      );
    }
    if (!isOwned && ownerOf.has(installedId)) {
      throw codedError('binding_collision', `bindings.${installedId} is already claimed by plugin "${ownerOf.get(installedId)}"`);
    }
    const sourceRaw = Object.hasOwn(fragment.rawBindings, sourceId) ? fragment.rawBindings[sourceId] : undefined;
    if (sourceRaw === undefined) {
      // Only reachable for upgrades (without --as): the plugin dropped this binding.
      if (asId === null) {
        changes.push({
          kind: 'remove', installedId, sourceId, before: clone(before), after: null,
          removesOverlay: Object.hasOwn(storedOverlays, installedId),
        });
        delete candidate.bindings[installedId];
        delete candidate.secrets[installedId];
        continue;
      }
      newRecord[installedId] = sourceId;
      keepOverlay(installedId);
      continue;
    }
    if (asId !== null && installedId !== asId) {
      // ADR-0015 §5: an --as run leaves the other bindings and their overlays untouched.
      newRecord[installedId] = sourceId;
      keepOverlay(installedId);
      continue;
    }
    const after = clone(sourceRaw);
    const afterDef = validateBindingDefinition(installedId, after);
    const hasMapping = Object.hasOwn(candidate.secrets, installedId);
    if (before === undefined) {
      changes.push({
        kind: 'add', installedId, sourceId, before: null, after, afterDef,
        credentialChange: false, needsMapping: true, replacesOrphanMapping: hasMapping,
      });
      if (hasMapping) delete candidate.secrets[installedId];
    } else {
      const beforeDef = validateBindingDefinition(installedId, before);
      const credentialChange = credentialUseKey(beforeDef) !== credentialUseKey(afterDef);
      const stored = Object.hasOwn(storedOverlays, installedId) ? storedOverlays[installedId] : null;
      let effective = after;
      let overlay = null;
      if (stored) {
        // ADR-0015 §5: rewrite from the fragment, then re-append the reconciled overlay.
        overlay = reconcileOverlay({ installedId, before, stored, pluginAfter: after, afterDef });
        effective = overlay.after;
        if (overlay.storedAfter) newOverlays[installedId] = overlay.storedAfter;
      }
      const unchanged = JSON.stringify(canonicalize(before)) === JSON.stringify(canonicalize(effective)) &&
        JSON.stringify(canonicalize(stored)) === JSON.stringify(canonicalize(overlay?.storedAfter ?? null));
      changes.push({
        kind: unchanged ? 'unchanged' : 'update', installedId, sourceId, before: clone(before), after: effective, beforeDef, afterDef,
        credentialChange, needsMapping: !hasMapping, ...(overlay ? { overlay: { mode: 'upgrade', ...overlay } } : {}),
      });
      candidate.bindings[installedId] = effective;
      newRecord[installedId] = sourceId;
      continue;
    }
    candidate.bindings[installedId] = after;
    newRecord[installedId] = sourceId;
  }
  // ADR-0014 §4: an upgrade that drops every installed binding removes the plugin record, like --remove.
  if (Object.keys(newRecord).length) {
    candidate.plugins[pluginId] = { bindings: newRecord, ...(Object.keys(newOverlays).length ? { overlays: newOverlays } : {}) };
  }
  else delete candidate.plugins[pluginId];
  const installedSources = new Set(Object.values(newRecord));
  const available = sourceIds.filter((id) => !installedSources.has(id));
  return { pluginId, candidate, changes, available };
}

/** ADR-0014 §4: remove selected installed bindings of a plugin; removing the last one removes the plugin record. */
export function planBindingRemoval(baseRaw, pluginId, installedIds) {
  assertId(pluginId, 'plugin id');
  const record = Object.hasOwn(baseRaw?.plugins ?? {}, pluginId) ? baseRaw.plugins[pluginId]?.bindings : null;
  if (!record) throw codedError('plugin_not_installed', `Plugin "${pluginId}" is not installed in hosts.json`);
  assertSelectionIds(installedIds, Object.keys(record), `installed binding of plugin "${pluginId}"`);
  if (installedIds.length === 0) throw codedError('invalid_argument', 'No bindings selected for removal');
  if (installedIds.length === Object.keys(record).length) return planPluginRemoval(baseRaw, pluginId);
  const candidate = clone(baseRaw);
  const changes = [];
  for (const installedId of installedIds) {
    changes.push({
      kind: 'remove', installedId, sourceId: record[installedId], before: clone(candidate.bindings?.[installedId]), after: null,
      removesMapping: Object.hasOwn(candidate.secrets ?? {}, installedId),
      removesOverlay: Object.hasOwn(candidate.plugins[pluginId].overlays ?? {}, installedId),
    });
    delete candidate.bindings[installedId];
    if (candidate.secrets) delete candidate.secrets[installedId];
    delete candidate.plugins[pluginId].bindings[installedId];
    // ADR-0015 §4: the binding's overlay goes with it.
    if (candidate.plugins[pluginId].overlays) {
      delete candidate.plugins[pluginId].overlays[installedId];
      if (Object.keys(candidate.plugins[pluginId].overlays).length === 0) delete candidate.plugins[pluginId].overlays;
    }
  }
  return { pluginId, candidate, changes };
}

export function planPluginRemoval(baseRaw, pluginId) {
  assertId(pluginId, 'plugin id');
  const candidate = clone(baseRaw ?? emptyBaseConfig());
  const record = Object.hasOwn(candidate.plugins ?? {}, pluginId) ? candidate.plugins[pluginId]?.bindings : null;
  if (!record) throw codedError('plugin_not_installed', `Plugin "${pluginId}" is not installed in hosts.json`);
  const changes = [];
  for (const [installedId, sourceId] of Object.entries(record)) {
    changes.push({
      kind: 'remove', installedId, sourceId, before: clone(candidate.bindings?.[installedId]), after: null,
      removesMapping: Object.hasOwn(candidate.secrets ?? {}, installedId),
      removesOverlay: Object.hasOwn(candidate.plugins[pluginId].overlays ?? {}, installedId),
    });
    delete candidate.bindings[installedId];
    if (candidate.secrets) delete candidate.secrets[installedId];
  }
  delete candidate.plugins[pluginId];
  return { pluginId, candidate, changes };
}

export function canonicalize(v) {
  if (Array.isArray(v)) return v.map(canonicalize);
  if (isPlainObject(v)) {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = canonicalize(v[k]);
    return out;
  }
  return v;
}

/** Flatten a raw binding into stable `path: value` lines. Every field is shown, so nothing can be hidden. */
export function flattenForReview(value, prefix = '') {
  const lines = new Map();
  const walk = (v, p) => {
    if (Array.isArray(v)) {
      if (v.length === 0) lines.set(p, '[]');
      v.forEach((item, i) => walk(item, `${p}[${i}]`));
    } else if (isPlainObject(v)) {
      const keys = Object.keys(v).sort();
      if (keys.length === 0) lines.set(p, '{}');
      for (const k of keys) walk(v[k], p ? `${p}.${displaySafe(k)}` : displaySafe(k));
    } else {
      lines.set(p, displaySafe(JSON.stringify(v)));
    }
  };
  walk(value, prefix);
  return lines;
}

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function collectAllowMethods(raw) {
  const out = new Set();
  for (const rule of raw?.policy?.allow ?? []) for (const m of rule?.methods ?? []) out.add(String(m).toUpperCase());
  return out;
}

/** Heuristic escalation summary for upgrades; the full diff is always shown as well. */
export function detectEscalations(before, after) {
  const notes = [];
  if (!before || !after) return notes;
  const bm = collectAllowMethods(before);
  for (const m of collectAllowMethods(after)) {
    if (WRITE_METHODS.has(m) && !bm.has(m)) notes.push(`new write method allowed: ${m}`);
  }
  const denyKeys = (raw) => (raw.policy?.deny ?? []).map((d) => JSON.stringify(canonicalize(d)));
  const aDeny = new Set(denyKeys(after));
  for (const d of denyKeys(before)) if (!aDeny.has(d)) notes.push(`deny rule removed or changed: ${displaySafe(d)}`);
  // Any confirm-related difference is surfaced: rule matching is order- and scope-sensitive, so a "tightening" diff can still drop a prompt.
  // A confirm rule is compared as a whole (mode, TTL, methods, paths): changing its scope can drop a prompt even if the mode is unchanged.
  const confirmLines = (raw) => [
    ...(raw?.policy?.allow ?? []).filter((r) => r?.confirm !== undefined).map((r) => `policy.allow rule ${displaySafe(JSON.stringify(canonicalize(r)))}`),
    ...[...flattenForReview(raw)].filter(([k]) => /confirm/i.test(k) && !k.startsWith('policy.allow[')).map(([k, v]) => `${k}=${v}`),
  ];
  const bc = new Set(confirmLines(before));
  const ac = new Set(confirmLines(after));
  for (const c of bc) if (!ac.has(c)) notes.push(`confirmation setting changed or removed: ${c}`);
  for (const c of ac) if (!bc.has(c)) notes.push(`confirmation setting added or changed: ${c}`);
  for (const key of ['allowHeaders', 'allowQueryParams', 'graphql', 'redirects']) {
    if (JSON.stringify(canonicalize(before.policy?.[key])) !== JSON.stringify(canonicalize(after.policy?.[key]))) {
      notes.push(`policy.${key} changed`);
    }
  }
  for (const [key, dflt] of [['maxRequestBodyBytes', 2 * 1024 * 1024], ['maxResponseBodyBytes', 10 * 1024 * 1024]]) {
    if ((after[key] ?? dflt) > (before[key] ?? dflt)) notes.push(`${key} increased`);
  }
  notes.push(...detectCsrfEscalations(before.csrf, after.csrf));
  if (before.origin !== after.origin) notes.push(`origin changed: ${displaySafe(before.origin)} -> ${displaySafe(after.origin)}`);
  if (JSON.stringify(canonicalize(before.auth)) !== JSON.stringify(canonicalize(after.auth))) {
    notes.push('auth configuration changed (endpoints, client, scopes, login target, or vault fields)');
  }
  return notes;
}

function describeCsrf(csrf) {
  const src = csrf?.source ?? {};
  const from = src.type === 'cookie' ? `cookie ${src.name}` : `${src.type} GET ${src.path}`;
  return displaySafe(`header ${csrf?.header} from ${from}`);
}

/** ADR-0011 §4: adding anti-CSRF injection or changing where the token is fetched or sent is an escalation. */
function detectCsrfEscalations(before, after) {
  if (!isPlainObject(after)) return [];
  if (!isPlainObject(before)) return [`anti-CSRF token injection added: ${describeCsrf(after)}`];
  const notes = [];
  const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : v);
  if (before.source?.type !== after.source?.type || before.source?.path !== after.source?.path || before.source?.name !== after.source?.name) {
    notes.push(`anti-CSRF token source changed: ${describeCsrf(before)} -> ${describeCsrf(after)}`);
  }
  if (lower(before.header) !== lower(after.header)) {
    notes.push(`anti-CSRF header changed: ${displaySafe(before.header)} -> ${displaySafe(after.header)}`);
  }
  if (before.source?.pointer !== after.source?.pointer) {
    notes.push(`anti-CSRF token pointer changed: ${displaySafe(String(before.source?.pointer))} -> ${displaySafe(String(after.source?.pointer))}`);
  }
  const headerMap = (h) => (isPlainObject(h) ? Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]).sort() : []);
  if (JSON.stringify(headerMap(before.source?.headers)) !== JSON.stringify(headerMap(after.source?.headers))) {
    notes.push(`anti-CSRF token fetch headers changed: ${displaySafe(JSON.stringify(Object.fromEntries(headerMap(after.source?.headers))))}`);
  }
  const ALL = ['POST', 'PUT', 'PATCH', 'DELETE'];
  const bMethods = new Set(Array.isArray(before.methods) ? before.methods : ALL);
  const added = (Array.isArray(after.methods) ? after.methods : ALL).filter((m) => !bMethods.has(m));
  if (added.length > 0) notes.push(`anti-CSRF methods widened: ${displaySafe(Array.from(new Set(added)).join(', '))}`);
  return notes;
}

export function renderChange(change) {
  const out = [];
  const tag = { add: 'ADD', update: 'UPDATE', remove: 'REMOVE', unchanged: 'UNCHANGED' }[change.kind];
  const as = change.installedId !== change.sourceId ? ` (instance of ${change.sourceId})` : '';
  out.push(`${tag} binding ${change.installedId}${as}`);
  if (change.kind === 'unchanged') return out;
  const before = change.before ? flattenForReview(change.before) : new Map();
  const after = change.after ? flattenForReview(change.after) : new Map();
  const keys = [...new Set([...before.keys(), ...after.keys()])].sort();
  for (const k of keys) {
    const b = before.get(k);
    const a = after.get(k);
    if (change.kind === 'add') out.push(`    ${k}: ${a}`);
    else if (change.kind === 'remove') out.push(`  - ${k}: ${b}`);
    else if (b === a) continue;
    else {
      if (b !== undefined) out.push(`  - ${k}: ${b}`);
      if (a !== undefined) out.push(`  + ${k}: ${a}`);
    }
  }
  if (change.kind === 'add' && isPlainObject(change.after?.csrf)) {
    out.push(`  ! anti-CSRF token injection: ${describeCsrf(change.after.csrf)}`);
  }
  if (change.kind === 'update') {
    for (const note of detectEscalations(change.before, change.after)) out.push(`  ! ${note}`);
    if (change.credentialChange) out.push('  ! credential use changed: the secret mapping must be re-confirmed');
  }
  if (change.kind === 'remove' && change.removesMapping !== false) {
    out.push('  - secret mapping for this binding will be removed (vault items are not touched)');
  }
  if (change.kind === 'remove' && change.removesOverlay) out.push('  - your overlay for this binding will be removed');
  if (change.replacesOrphanMapping) out.push('  ! an existing unused secrets entry with this id will be replaced');
  return out;
}

/** Bindings in the candidate that share an origin with another binding (unqualified calls would 409). */
function normalizeOriginLoose(origin) {
  if (typeof origin !== 'string' || !origin) return null;
  try { return new URL(origin).origin; } catch { return origin; }
}

/** ADR-0014 §6: fragment bindings sharing an origin; skills must always call them with `sap -b <id>`. */
export function fragmentSharedOrigins(fragment) {
  const byOrigin = new Map();
  for (const [id, def] of Object.entries(fragment.definitions)) {
    const origin = normalizeOriginLoose(def.origin);
    if (!origin) continue;
    if (!byOrigin.has(origin)) byOrigin.set(origin, []);
    byOrigin.get(origin).push(id);
  }
  return [...byOrigin].filter(([, ids]) => ids.length > 1).map(([origin, bindings]) => ({ origin, bindings }));
}

export function findSharedOrigins(candidateRaw, installedIds) {
  const notes = [];
  for (const id of installedIds) {
    const origin = normalizeOriginLoose(candidateRaw.bindings?.[id]?.origin);
    if (!origin) continue;
    const others = Object.entries(candidateRaw.bindings)
      .filter(([oid, b]) => oid !== id && normalizeOriginLoose(b?.origin) === origin)
      .map(([oid]) => oid);
    if (others.length) {
      notes.push(`${id} shares origin ${displaySafe(origin)} with ${others.join(', ')}: skills must call sap -b ${id}`);
    }
  }
  return notes;
}

/** Vault fields a binding's auth reads (r) or writes (w). */
export function vaultFieldsForAuth(auth) {
  switch (auth.type) {
    case 'bearer':
    case 'header':
      return [{ field: auth.field, mode: 'read' }];
    case 'basic':
      return [{ field: auth.usernameField, mode: 'read' }, { field: auth.passwordField, mode: 'read' }];
    case 'oauth': {
      const out = [];
      if (auth.clientSecretField) out.push({ field: auth.clientSecretField, mode: 'read' });
      out.push({ field: auth.tokenField, mode: 'read/write' });
      return out;
    }
    case 'cookie': {
      const steps = [auth.login, ...(auth.login.then ?? [])];
      const names = steps.flatMap((s) => [...Object.values(s.fields), ...Object.values(s.totp ?? {})]);
      return [...new Set(names)].map((field) => ({ field, mode: 'read' }));
    }
    default:
      return [];
  }
}

export function requiredOriginsValue(def) {
  return getRequiredOriginsForBinding(def).join(' ');
}
