import { validateBindingDefinition, validatePolicyRules } from '../proxy/config.mjs';
import { BINDING_ID_RE } from '../proxy/url-guards.mjs';
import { patternCoveredBy, patternsIntersect } from '../shared/path-patterns.mjs';
import { credentialUseKey, detectEscalations, displaySafe, flattenForReview, renderChange } from './setup-plan.mjs';

// ADR-0015 §1–§6: user policy overlays for plugin bindings. Pure planning and rendering; no terminal I/O, no writes.

export const OVERLAY_TAG = '(your overlay)';
export const MAX_OVERLAY_BINDINGS = 32;
const ALLOWED_OVERLAY_FILE_KEYS = new Set(['overlayVersion', 'plugin', 'bindings']);
const ALLOWED_OVERLAY_ENTRY_KEYS = new Set(['allow', 'deny']);
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function codedError(code, message, remediation) {
  return Object.assign(new Error(message), { code, ...(remediation ? { remediation } : {}) });
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function clone(v) {
  return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

function canonicalize(v) {
  if (Array.isArray(v)) return v.map(canonicalize);
  if (isPlainObject(v)) {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = canonicalize(v[k]);
    return out;
  }
  return v;
}

const canonKey = (v) => JSON.stringify(canonicalize(v));

function assertOverlayId(id, label) {
  if (typeof id !== 'string' || !BINDING_ID_RE.test(id) || FORBIDDEN_JSON_KEYS.has(id)) {
    throw codedError('invalid_overlay', `${label} "${displaySafe(id)}" must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`);
  }
}

/** ADR-0015 §1: validate a parsed overlay file. Returns `{ plugin, bindings: { id: { allow?, deny? } } }`. */
export function validateOverlayFile(raw) {
  if (!isPlainObject(raw)) throw codedError('invalid_overlay', 'Overlay must be a JSON object');
  for (const k of Object.keys(raw)) {
    if (!ALLOWED_OVERLAY_FILE_KEYS.has(k)) throw codedError('invalid_overlay', `Unknown key "${displaySafe(k)}" in overlay`);
  }
  if (raw.overlayVersion !== 1) throw codedError('invalid_overlay', 'overlay.overlayVersion must be 1');
  assertOverlayId(raw.plugin, 'overlay.plugin');
  if (!isPlainObject(raw.bindings)) throw codedError('invalid_overlay', 'overlay.bindings must be an object');
  const ids = Object.keys(raw.bindings);
  if (ids.length === 0 || ids.length > MAX_OVERLAY_BINDINGS) {
    throw codedError('invalid_overlay', `overlay.bindings must contain 1..${MAX_OVERLAY_BINDINGS} bindings`);
  }
  const bindings = Object.create(null);
  for (const id of ids) {
    assertOverlayId(id, 'overlay binding id');
    const label = `overlay.bindings.${id}`;
    const entry = raw.bindings[id];
    if (!isPlainObject(entry)) throw codedError('invalid_overlay', `${label} must be an object`);
    for (const k of Object.keys(entry)) {
      if (!ALLOWED_OVERLAY_ENTRY_KEYS.has(k)) {
        throw codedError('invalid_overlay', `Unknown key "${displaySafe(k)}" in ${label}: overlays may only contain allow and deny`);
      }
    }
    for (const k of ['allow', 'deny']) {
      if (entry[k] !== undefined && !Array.isArray(entry[k])) throw codedError('invalid_overlay', `${label}.${k} must be an array`);
    }
    if (!(entry.allow?.length > 0) && !(entry.deny?.length > 0)) {
      throw codedError('invalid_overlay', `${label} must contain at least one allow or deny rule`);
    }
    try {
      validatePolicyRules({ allow: entry.allow ?? [], deny: entry.deny }, label);
    } catch (err) {
      throw codedError('invalid_overlay', displaySafe(err.message));
    }
    (entry.allow ?? []).forEach((rule, i) => {
      if (rule.methods.some((m) => WRITE_METHODS.has(m)) && rule.confirm !== 'dialog') {
        throw codedError(
          'invalid_overlay',
          `${label}.allow[${i}] allows a write method (${rule.methods.filter((m) => WRITE_METHODS.has(m)).join(', ')}) and must set confirm: "dialog"`,
        );
      }
    });
    bindings[id] = {
      ...(entry.allow?.length ? { allow: clone(entry.allow) } : {}),
      ...(entry.deny?.length ? { deny: clone(entry.deny) } : {}),
    };
  }
  return { plugin: raw.plugin, bindings };
}

export function overlayBasis(def) {
  return { origin: def.origin, credentialUse: credentialUseKey(def) };
}

function buildStored(allow, deny, basis) {
  if (!allow.length && !deny.length) return null;
  return { ...(allow.length ? { allow } : {}), ...(deny.length ? { deny } : {}), basis };
}

/** ADR-0015 §2: plugin allow/deny ++ overlay allow/deny. */
export function materialiseBinding(pluginRaw, overlay) {
  const out = clone(pluginRaw);
  if (!overlay) return out;
  out.policy = { ...out.policy, allow: [...(out.policy?.allow ?? []), ...clone(overlay.allow ?? [])] };
  if (overlay.deny?.length) out.policy.deny = [...(out.policy.deny ?? []), ...clone(overlay.deny)];
  return out;
}

function tailMatches(list, tail) {
  if (tail.length > list.length) return false;
  const start = list.length - tail.length;
  return tail.every((r, i) => canonKey(r) === canonKey(list[start + i]));
}

/** ADR-0015 §4: recover the plugin binding by removing the stored overlay rules from the end of the policy lists. */
export function stripOverlay(bindingRaw, overlay, installedId) {
  const out = clone(bindingRaw);
  if (!overlay) return out;
  const oa = overlay.allow ?? [];
  const od = overlay.deny ?? [];
  const allow = out?.policy?.allow ?? [];
  const deny = out?.policy?.deny ?? [];
  if (!tailMatches(allow, oa) || !tailMatches(deny, od)) {
    throw codedError(
      'overlay_out_of_sync',
      `bindings.${installedId}.policy does not end with the stored overlay rules (was hosts.json edited by hand?)`,
      'Re-run sap setup with the plugin\'s fragment to restore the plugin policy; your overlay is re-applied on top',
    );
  }
  out.policy.allow = allow.slice(0, allow.length - oa.length);
  if (od.length) {
    const rest = deny.slice(0, deny.length - od.length);
    if (rest.length) out.policy.deny = rest;
    else delete out.policy.deny;
  }
  return out;
}

/**
 * ADR-0015 §2: an overlay allow rule is tightening only if it has a `confirm` and the plugin policy (ignoring
 * plugin denies) already allows every (method, path) it matches. Anything unprovable is widening.
 */
export function classifyAllowRule(rule, pluginRaw) {
  if (rule.confirm === undefined) return 'widening';
  const pluginAllow = pluginRaw?.policy?.allow ?? [];
  for (const m of rule.methods) {
    const patterns = pluginAllow.filter((r) => r.methods.includes(m)).flatMap((r) => r.paths);
    for (const p of rule.paths) if (!patternCoveredBy(p, patterns)) return 'widening';
  }
  return 'tightening';
}

/** True if some request may match both the allow rule and the deny rule (string or object form). */
export function allowRuleIntersectsDeny(rule, deny) {
  const methods = typeof deny === 'string' || !deny.methods ? null : deny.methods;
  const paths = typeof deny === 'string' ? [deny] : deny.paths;
  if (methods && !rule.methods.some((m) => methods.includes(m))) return false;
  return rule.paths.some((p) => paths.some((q) => patternsIntersect(p, q)));
}

export function classifyOverlay(overlay, pluginRaw) {
  return [
    ...(overlay?.allow ?? []).map((rule, index) => ({ list: 'allow', index, rule, classification: classifyAllowRule(rule, pluginRaw) })),
    ...(overlay?.deny ?? []).map((rule, index) => ({ list: 'deny', index, rule, classification: 'tightening' })),
  ];
}

export function describeRule(list, rule) {
  if (list === 'deny') {
    if (typeof rule === 'string') return displaySafe(`deny * ${rule}`);
    return displaySafe(`deny ${rule.methods ? rule.methods.join(',') : '*'} ${rule.paths.join(' ')}`);
  }
  const confirm = rule.confirm === undefined
    ? ' (no confirmation)'
    : ` confirm=${rule.confirm}${rule.confirmTtlSeconds !== undefined ? ` ttl=${rule.confirmTtlSeconds}s` : ''}`;
  return displaySafe(`allow ${rule.methods.join(',')} ${rule.paths.join(' ')}${confirm}`);
}

function pluginRecord(raw, pluginId) {
  const entry = Object.hasOwn(raw?.plugins ?? {}, pluginId) ? raw.plugins[pluginId] : null;
  if (!entry?.bindings) throw codedError('plugin_not_installed', `Plugin "${displaySafe(pluginId)}" is not installed in hosts.json`);
  return entry;
}

function tagOffsets(bindingRaw, overlay) {
  return {
    allow: (bindingRaw?.policy?.allow ?? []).length - (overlay?.allow ?? []).length,
    deny: (bindingRaw?.policy?.deny ?? []).length - (overlay?.deny ?? []).length,
  };
}

/** ADR-0015 §4 `--overlay`: replace the stored overlay of each named binding and re-materialise it. */
export function planOverlayApply(baseRaw, overlay) {
  const candidate = clone(baseRaw);
  const pluginId = overlay.plugin;
  const entry = pluginRecord(candidate, pluginId);
  const installed = Object.keys(entry.bindings);
  for (const id of Object.keys(overlay.bindings)) {
    if (!Object.hasOwn(entry.bindings, id)) {
      throw codedError(
        'invalid_argument',
        `"${displaySafe(id)}" is not an installed binding of plugin "${displaySafe(pluginId)}"; valid IDs: ${installed.map(displaySafe).join(', ')}`,
      );
    }
  }
  const overlays = { ...(entry.overlays ?? {}) };
  const changes = [];
  for (const [id, ov] of Object.entries(overlay.bindings)) {
    const before = candidate.bindings[id];
    const stored = Object.hasOwn(overlays, id) ? overlays[id] : undefined;
    const pluginRaw = stripOverlay(before, stored, id);
    const pluginDef = validateBindingDefinition(id, pluginRaw);
    const storedAfter = { ...clone(ov), basis: overlayBasis(pluginDef) };
    const after = materialiseBinding(pluginRaw, storedAfter);
    try {
      validateBindingDefinition(id, after);
    } catch (err) {
      throw codedError('invalid_overlay', `Binding ${displaySafe(id)} with this overlay would be invalid: ${displaySafe(err.message)}`);
    }
    const unchanged = canonKey(before) === canonKey(after) && canonKey(stored) === canonKey(storedAfter);
    changes.push({
      kind: unchanged ? 'unchanged' : 'update',
      installedId: id,
      sourceId: entry.bindings[id],
      before: clone(before),
      after,
      overlay: {
        mode: 'apply',
        pluginBefore: pluginRaw,
        pluginAfter: pluginRaw,
        rules: classifyOverlay(storedAfter, pluginRaw),
        dropped: [],
        tagBefore: tagOffsets(before, stored),
        tagAfter: tagOffsets(after, storedAfter),
      },
    });
    candidate.bindings[id] = after;
    overlays[id] = storedAfter;
  }
  candidate.plugins[pluginId] = { ...entry, overlays };
  return { pluginId, candidate, changes };
}

/** ADR-0015 §4 `--remove-overlay`: restore the plugin policy for the selected (default: all) overlaid bindings. */
export function planOverlayRemoval(baseRaw, pluginId, installedIds = []) {
  const candidate = clone(baseRaw);
  const entry = pluginRecord(candidate, pluginId);
  const overlays = { ...(entry.overlays ?? {}) };
  const withOverlay = Object.keys(overlays);
  const seen = new Set();
  for (const id of installedIds) {
    if (!Object.hasOwn(entry.bindings, id)) {
      throw codedError(
        'invalid_argument',
        `"${displaySafe(id)}" is not an installed binding of plugin "${displaySafe(pluginId)}"; valid IDs: ${Object.keys(entry.bindings).map(displaySafe).join(', ')}`,
      );
    }
    if (!Object.hasOwn(overlays, id)) {
      throw codedError('invalid_argument', `Binding ${displaySafe(id)} has no overlay; bindings with overlays: ${withOverlay.map(displaySafe).join(', ') || '(none)'}`);
    }
    if (seen.has(id)) throw codedError('invalid_argument', `Duplicate --binding ${displaySafe(id)}`);
    seen.add(id);
  }
  const ids = installedIds.length ? installedIds : withOverlay;
  if (ids.length === 0) throw codedError('invalid_argument', `Plugin "${displaySafe(pluginId)}" has no overlays`);
  const changes = [];
  for (const id of ids) {
    const before = candidate.bindings[id];
    const stored = Object.hasOwn(overlays, id) ? overlays[id] : undefined;
    const after = stripOverlay(before, stored, id);
    changes.push({
      kind: 'update',
      installedId: id,
      sourceId: entry.bindings[id],
      before: clone(before),
      after,
      overlay: {
        mode: 'remove',
        pluginBefore: after,
        pluginAfter: after,
        rules: [],
        removed: classifyOverlay(stored, after),
        dropped: [],
        tagBefore: tagOffsets(before, stored),
        tagAfter: tagOffsets(after, null),
      },
    });
    candidate.bindings[id] = after;
    delete overlays[id];
  }
  const { overlays: _old, ...rest } = entry;
  candidate.plugins[pluginId] = Object.keys(overlays).length ? { ...rest, overlays } : rest;
  return { pluginId, candidate, changes };
}

/**
 * ADR-0015 §5: re-apply a stored overlay on top of a new plugin binding. Reclassifies every allow rule against
 * the new plugin policy, then drops widening rules on origin or credential-use change, on a new intersecting
 * plugin deny, or when the merged binding fails validation. Tightening rules and denies are kept.
 */
export function reconcileOverlay({ installedId, before, stored, pluginAfter, afterDef }) {
  let pluginBefore = null;
  try {
    pluginBefore = stripOverlay(before, stored, installedId);
  } catch (err) {
    if (err.code !== 'overlay_out_of_sync') throw err;
  }
  const basis = overlayBasis(afterDef);
  const allowRules = (stored.allow ?? []).map((rule, index) => ({
    list: 'allow',
    index,
    rule,
    classification: classifyAllowRule(rule, pluginAfter),
    previous: pluginBefore ? classifyAllowRule(rule, pluginBefore) : null,
  }));
  const denyRules = (stored.deny ?? []).map((rule, index) => ({ list: 'deny', index, rule, classification: 'tightening' }));

  let bulkReason = null;
  if (stored.basis?.origin !== basis.origin) {
    bulkReason = `origin changed (${displaySafe(stored.basis?.origin)} -> ${displaySafe(basis.origin)})`;
  } else if (stored.basis?.credentialUse !== basis.credentialUse) {
    bulkReason = 'credential use changed (auth configuration)';
  }
  // Without a recoverable old plugin policy, every plugin deny counts as new (fail safe).
  const oldDenies = new Set((pluginBefore?.policy?.deny ?? []).map(canonKey));
  const newDenies = (pluginAfter.policy?.deny ?? []).filter((d) => !oldDenies.has(canonKey(d)));

  const dropped = [];
  const reasonFor = (r, reason) => (r.previous === 'tightening' ? `no longer covered by the plugin policy (now widening); ${reason}` : reason);
  let keptAllow = [];
  for (const r of allowRules) {
    if (r.classification === 'widening') {
      if (bulkReason) {
        dropped.push({ ...r, reason: reasonFor(r, bulkReason) });
        continue;
      }
      const hit = newDenies.find((d) => allowRuleIntersectsDeny(r.rule, d));
      if (hit !== undefined) {
        dropped.push({ ...r, reason: reasonFor(r, `new plugin deny rule ${displaySafe(JSON.stringify(hit))} intersects it`) });
        continue;
      }
    }
    keptAllow.push(r);
  }
  const build = () => buildStored(keptAllow.map((r) => r.rule), denyRules.map((r) => r.rule), basis);
  let storedAfter = build();
  let after = materialiseBinding(pluginAfter, storedAfter);
  try {
    validateBindingDefinition(installedId, after);
  } catch (err) {
    const reason = `merged binding failed validation: ${displaySafe(err.message)}`;
    for (const r of keptAllow) if (r.classification === 'widening') dropped.push({ ...r, reason: reasonFor(r, reason) });
    keptAllow = keptAllow.filter((r) => r.classification !== 'widening');
    storedAfter = build();
    after = materialiseBinding(pluginAfter, storedAfter);
    try {
      validateBindingDefinition(installedId, after);
    } catch (err2) {
      throw codedError(
        'invalid_overlay',
        `bindings.${installedId} with your overlay's tightening rules would be invalid: ${displaySafe(err2.message)}`,
        `Remove the overlay with: sap setup --remove-overlay <pluginId> --binding ${installedId}`,
      );
    }
  }
  return {
    pluginBefore,
    pluginAfter,
    after,
    storedAfter,
    rules: [...keptAllow, ...denyRules],
    reclassified: keptAllow.filter((r) => r.previous === 'tightening' && r.classification === 'widening'),
    dropped,
    tagBefore: tagOffsets(before, stored),
    tagAfter: tagOffsets(after, storedAfter),
  };
}

function overlayTagFor(key, offsets) {
  const m = /^policy\.(allow|deny)\[(\d+)\]/.exec(key);
  return m && offsets && Number(m[2]) >= offsets[m[1]] ? ` ${OVERLAY_TAG}` : '';
}

function renderEffectiveDiff(before, after, tagBefore, tagAfter) {
  const out = [];
  const b = before ? flattenForReview(before) : new Map();
  const a = after ? flattenForReview(after) : new Map();
  for (const k of [...new Set([...b.keys(), ...a.keys()])].sort()) {
    const bv = b.get(k);
    const av = a.get(k);
    if (bv === av && overlayTagFor(k, tagBefore) === overlayTagFor(k, tagAfter)) continue;
    if (bv !== undefined) out.push(`  - ${k}: ${bv}${overlayTagFor(k, tagBefore)}`);
    if (av !== undefined) out.push(`  + ${k}: ${av}${overlayTagFor(k, tagAfter)}`);
  }
  return out;
}

function renderRules(rules) {
  return rules.map((r) => (r.classification === 'widening'
    ? `  ! widening ${OVERLAY_TAG}: ${describeRule(r.list, r.rule)} - grants requests the plugin policy does not allow`
    : `    tightening ${OVERLAY_TAG}: ${describeRule(r.list, r.rule)}`));
}

/** ADR-0015 §6 review text for a change that carries overlay information. */
export function renderOverlayChange(change) {
  const ov = change.overlay;
  const as = change.installedId !== change.sourceId ? ` (instance of ${change.sourceId})` : '';
  const out = [];
  if (ov.mode === 'apply' || ov.mode === 'remove') {
    const verb = ov.mode === 'apply' ? 'APPLY OVERLAY to' : 'REMOVE OVERLAY from';
    out.push(`${change.kind === 'unchanged' ? 'UNCHANGED' : verb} binding ${change.installedId}${as}`);
    if (change.kind === 'unchanged') return out;
    out.push(...renderEffectiveDiff(change.before, change.after, ov.tagBefore, ov.tagAfter));
    if (ov.mode === 'apply') out.push(...renderRules(ov.rules));
    else for (const r of ov.removed) out.push(`  - removed ${OVERLAY_TAG}: ${describeRule(r.list, r.rule)}`);
    for (const note of detectEscalations(change.before, change.after)) out.push(`  ! ${note}`);
    return out;
  }
  // Upgrade: plugin policy diff first, then the effective (combined) diff, so a plugin change is never hidden.
  out.push(`${change.kind === 'unchanged' ? 'UNCHANGED' : 'UPDATE'} binding ${change.installedId}${as}`);
  if (change.kind === 'unchanged') return out;
  out.push('  Plugin policy:');
  if (!ov.pluginBefore) {
    out.push('  ! the stored overlay did not match the end of bindings.' + change.installedId + '.policy; the previous hosts.json binding is shown as the old plugin policy');
  }
  const pluginChange = renderChange({
    ...change,
    kind: canonKey(ov.pluginBefore ?? change.before) === canonKey(ov.pluginAfter) ? 'unchanged' : 'update',
    before: ov.pluginBefore ?? change.before,
    after: ov.pluginAfter,
  });
  if (pluginChange[0].startsWith('UNCHANGED')) out.push('    (unchanged)');
  else out.push(...pluginChange.slice(1).map((l) => `  ${l}`));
  out.push(`  Effective policy (plugin + your overlay):`);
  const eff = renderEffectiveDiff(change.before, change.after, ov.tagBefore, ov.tagAfter);
  out.push(...(eff.length ? eff.map((l) => `  ${l}`) : ['    (unchanged)']));
  for (const r of ov.reclassified) {
    out.push(`  ! reclassified as widening ${OVERLAY_TAG}: ${describeRule(r.list, r.rule)} - the plugin no longer allows these requests itself`);
  }
  for (const r of ov.rules.filter((x) => x.classification === 'widening' && !ov.reclassified.includes(x))) {
    out.push(`  ! widening kept ${OVERLAY_TAG}: ${describeRule(r.list, r.rule)}`);
  }
  if (ov.dropped.length) {
    out.push(`  ! Dropped from your overlay:`);
    for (const r of ov.dropped) out.push(`  !   ${describeRule(r.list, r.rule)} - ${r.reason}`);
  }
  return out;
}
