import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { installHardened, resolveHardenedMarker } from '../src/cli/install.mjs';
import { hardenedInstallFromMarker, runSetup } from '../src/cli/setup.mjs';
import {
  allowRuleIntersectsDeny,
  classifyAllowRule,
  materialiseBinding,
  overlayBasis,
  planOverlayApply,
  planOverlayRemoval,
  reconcileOverlay,
  renderOverlayChange,
  stripOverlay,
  validateOverlayFile,
} from '../src/cli/setup-overlay.mjs';
import { evaluateGraphqlRequest } from '../src/proxy/graphql.mjs';
import { PROVIDERS } from '../src/proxy/providers/index.mjs';
import { evaluatePolicy, routeRequest, validateHostsConfig } from '../src/proxy/router.mjs';
import { currentUid } from '../src/shared/runtime.mjs';
import { patternCoveredBy, patternsIntersect } from '../src/shared/path-patterns.mjs';
import { runCli } from './helpers/common.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpBases = [];
test.after(() => {
  for (const b of tmpBases) fs.rmSync(b, { recursive: true, force: true });
});

function tmpCfg() {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-overlay-'));
  tmpBases.push(base);
  const cfgDir = path.join(base, 'cfg');
  return { base, cfgDir, configPath: path.join(cfgDir, 'hosts.json') };
}

function scripted(answers) {
  const queue = [...answers];
  const out = [];
  return {
    write: (t) => out.push(t),
    async ask(label, { defaultValue = '' } = {}) {
      if (!queue.length) throw Object.assign(new Error(`unexpected prompt: ${label}`), { code: 'test_prompt' });
      const a = queue.shift();
      return a === '' ? defaultValue : a;
    },
    async confirm(label) {
      if (!queue.length) throw Object.assign(new Error(`unexpected confirm: ${label}`), { code: 'test_prompt' });
      return queue.shift() === 'y';
    },
    remaining: () => queue.length,
    text: () => out.join(''),
  };
}

const ORIGIN = 'https://gitlab.example.com';
const GL = {
  origin: ORIGIN,
  auth: { type: 'bearer', field: 'token' },
  policy: {
    allow: [
      { methods: ['GET'], paths: ['/api/v4/projects/**'] },
      { methods: ['POST'], paths: ['/api/v4/projects/*/issues'] },
      { methods: ['POST'], paths: ['/legacy/*'] },
    ],
    deny: ['/api/v4/admin/**'],
  },
};
const WIKI = {
  origin: 'https://wiki.example.com',
  auth: { type: 'bearer', field: 'token' },
  policy: { allow: [{ methods: ['GET'], paths: ['/rest/**'] }] },
};

const WIDEN_GET = { methods: ['GET'], paths: ['/api/v4/groups/**'] };
const TIGHTEN_POST = { methods: ['POST'], paths: ['/api/v4/projects/*/issues'], confirm: 'dialog' };
const DENY_DELETE = { methods: ['DELETE'], paths: ['/**'] };

const fragment = (bindings = { gl: GL }) => ({ fragmentVersion: 1, plugin: 'acme', bindings });
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const read = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const mapping = (item) => ['a.1password.com', 'V', item];

function writeJson(dir, name, obj) {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, JSON.stringify(obj));
  return p;
}

async function run(opts, answers) {
  const prompter = scripted(answers);
  const result = await runSetup({ interactive: true, prompter, ...opts });
  assert.equal(prompter.remaining(), 0, 'all scripted answers consumed');
  return { result, prompter, text: prompter.text() };
}

/** Fresh config with plugin acme installed (gl, optionally wiki). */
async function installed(bindings = { gl: GL }) {
  const t = tmpCfg();
  const fragDir = t.cfgDir + '-f';
  const fragPath = writeJson(fragDir, 'frag.json', fragment(bindings));
  const ids = Object.keys(bindings);
  await run({ fragmentPath: fragPath, userConfigPath: t.configPath, all: true }, ['y', ...ids.flatMap((id) => mapping(id)), 'y']);
  return { ...t, fragDir, fragPath, overlayPath: (obj, name = 'overlay.json') => writeJson(fragDir, name, obj) };
}

const overlayDoc = (bindings, plugin = 'acme') => ({ overlayVersion: 1, plugin, bindings });

// ---------------------------------------------------------------------------------------------------------------
// 8. Pattern containment and intersection
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #8 containment: *, **, literals, case-sensitive; unprovable counts as widening', () => {
  assert.equal(patternCoveredBy('/a/b', ['/a/*']), true);
  assert.equal(patternCoveredBy('/a/*', ['/a/b']), false);
  assert.equal(patternCoveredBy('/a/*/c', ['/a/**']), true);
  assert.equal(patternCoveredBy('/a/**', ['/a/*']), false, '** includes zero and many segments');
  assert.equal(patternCoveredBy('/a', ['/a/**']), true, '** matches zero segments');
  assert.equal(patternCoveredBy('/a/**', ['/a', '/a/*/**']), true, 'union of patterns');
  assert.equal(patternCoveredBy('/a/*/**', ['/a/*', '/a/*/*/**']), true);
  assert.equal(patternCoveredBy('/**', ['/*', '/**/x']), false);
  assert.equal(patternCoveredBy('/Foo', ['/foo']), false, 'allow containment is case-sensitive');
  assert.equal(patternCoveredBy('/foo', ['/Foo/**']), false);
  assert.equal(patternCoveredBy('/x', []), false);
  // `foo*` is a literal segment in matchSegments, not a glob.
  assert.equal(patternCoveredBy('/foobar', ['/foo*']), false);
  // Budget exhaustion fails safe (false).
  const huge = '/' + Array.from({ length: 16 }, () => '**/a').join('/');
  assert.equal(typeof patternCoveredBy(huge, [huge.replace(/a/g, 'b'), '/**/a/**']), 'boolean');

  const plugin = { policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/p/**'] }], deny: ['/p/secret'] } };
  assert.equal(classifyAllowRule({ methods: ['POST'], paths: ['/p/x'], confirm: 'dialog' }, plugin), 'tightening');
  assert.equal(classifyAllowRule({ methods: ['POST'], paths: ['/p/x'] }, plugin), 'widening', 'no confirm');
  assert.equal(classifyAllowRule({ methods: ['PUT'], paths: ['/p/x'], confirm: 'dialog' }, plugin), 'widening', 'method not allowed');
  assert.equal(classifyAllowRule({ methods: ['GET'], paths: ['/P/x'], confirm: 'dialog' }, plugin), 'widening', 'case');
  assert.equal(classifyAllowRule({ methods: ['GET'], paths: ['/p/secret'], confirm: 'dialog' }, plugin), 'tightening', 'plugin deny ignored');
});

test('ADR-0015 #8 intersection: case-insensitive; string and method-less denies cover all methods', () => {
  assert.equal(patternsIntersect('/a/*', '/A/b'), true);
  assert.equal(patternsIntersect('/a/*', '/b/**'), false);
  assert.equal(patternsIntersect('/**', '/'), true);
  assert.equal(patternsIntersect('/a/b', '/a/b/**'), true);
  assert.equal(patternsIntersect('/a/*/c', '/a/b/d'), false);
  assert.equal(patternsIntersect('/a/**/c', '/**/b/**'), true);
  assert.equal(patternsIntersect('/X/*', '/x/y/z'), false);

  const rule = { methods: ['GET'], paths: ['/Data/*'] };
  assert.equal(allowRuleIntersectsDeny(rule, '/data/**'), true, 'string deny covers every method');
  assert.equal(allowRuleIntersectsDeny(rule, { paths: ['/DATA/1'] }), true, 'object deny without methods');
  assert.equal(allowRuleIntersectsDeny(rule, { methods: ['DELETE'], paths: ['/data/**'] }), false);
  assert.equal(allowRuleIntersectsDeny(rule, { methods: ['GET'], paths: ['/other/**'] }), false);
});

// ---------------------------------------------------------------------------------------------------------------
// 1, 3. Apply, validation, flag combinations
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #1 overlay is appended, stored with basis, other bindings untouched; cancel is byte-identical', async () => {
  const env = await installed({ gl: GL, wiki: WIKI });
  const before = fs.readFileSync(env.configPath);
  const beforeRaw = JSON.parse(before);
  const ov = env.overlayPath(overlayDoc({ gl: { allow: [WIDEN_GET, TIGHTEN_POST], deny: [DENY_DELETE] } }));

  for (const answers of [['n'], ['y', 'n']]) {
    await assert.rejects(run({ overlayPath: ov, userConfigPath: env.configPath }, answers), { code: 'setup_cancelled' });
    assert.deepEqual(fs.readFileSync(env.configPath), before);
  }

  const { result, text } = await run({ overlayPath: ov, userConfigPath: env.configPath }, ['y', 'y']);
  assert.equal(result.changed, true);
  assert.deepEqual(result.bindings, ['gl']);
  const raw = read(env.configPath);
  assert.deepEqual(raw.bindings.gl.policy.allow, [...GL.policy.allow, WIDEN_GET, TIGHTEN_POST]);
  assert.deepEqual(raw.bindings.gl.policy.deny, [...GL.policy.deny, DENY_DELETE]);
  assert.deepEqual(raw.plugins.acme.overlays.gl.allow, [WIDEN_GET, TIGHTEN_POST]);
  assert.deepEqual(raw.plugins.acme.overlays.gl.deny, [DENY_DELETE]);
  assert.equal(raw.plugins.acme.overlays.gl.basis.origin, ORIGIN);
  assert.equal(raw.plugins.acme.overlays.gl.basis.credentialUse, JSON.stringify({ origin: ORIGIN, auth: GL.auth }));
  assert.deepEqual(raw.bindings.wiki, beforeRaw.bindings.wiki);
  assert.deepEqual(raw.secrets, beforeRaw.secrets);
  assert.deepEqual(raw.plugins.acme.bindings, beforeRaw.plugins.acme.bindings);
  validateHostsConfig(raw);

  assert.match(text, /Applying your overlay to plugin "acme"/);
  assert.match(text, /policy\.allow\[3\]\.paths\[0\]: "\/api\/v4\/groups\/\*\*" \(your overlay\)/);
  assert.match(text, /! widening \(your overlay\): allow GET \/api\/v4\/groups\/\*\* \(no confirmation\)/);
  assert.match(text, /tightening \(your overlay\): allow POST \/api\/v4\/projects\/\*\/issues confirm=dialog/);
  assert.match(text, /tightening \(your overlay\): deny DELETE \/\*\*/);
  assert.match(text, /sap limits which requests are sent, not what the server lets this credential do/);
  assert.match(text, /sap restart/);
  assert.doesNotMatch(text, /sap doctor --vault/);

  // Same overlay again: nothing to change.
  const again = await run({ overlayPath: ov, userConfigPath: env.configPath }, []);
  assert.equal(again.result.changed, false);
});

test('ADR-0015 #3 invalid overlays and flag combinations are rejected', async () => {
  const env = await installed({ gl: GL, wiki: WIKI });
  const before = fs.readFileSync(env.configPath);
  const bad = [
    [{ ...overlayDoc({ gl: { allow: [{ methods: ['POST'], paths: ['/x'] }] } }) }, 'invalid_overlay', /must set confirm: "dialog"/],
    [overlayDoc({ gl: { allow: [{ methods: ['DELETE'], paths: ['/x'], confirm: 'notify' }] } }), 'invalid_overlay', /confirm: "dialog"/],
    [{ ...overlayDoc({ gl: { deny: ['/x'] } }), extra: 1 }, 'invalid_overlay', /Unknown key "extra"/],
    [{ ...overlayDoc({ gl: { deny: ['/x'] } }), overlayVersion: 2 }, 'invalid_overlay', /overlayVersion must be 1/],
    [overlayDoc({ gl: { deny: ['/x'], allowHeaders: ['X-A'] } }), 'invalid_overlay', /Unknown key "allowHeaders"/],
    [overlayDoc({ gl: { deny: ['/x'], graphql: {} } }), 'invalid_overlay', /Unknown key "graphql"/],
    [overlayDoc({ gl: { allow: [{ methods: ['GET'], paths: ['/x'], auth: 1 }] } }), 'invalid_overlay', /Unknown key "auth"/],
    [overlayDoc({ gl: { allow: [], deny: [] } }), 'invalid_overlay', /at least one allow or deny rule/],
    [overlayDoc({ gl: {} }), 'invalid_overlay', /at least one/],
    [overlayDoc({}), 'invalid_overlay', /1\.\.32 bindings/],
    [overlayDoc({ gl: { deny: ['no-slash'] } }), 'invalid_overlay', /invalid path pattern/],
    [overlayDoc({ gl: { deny: ['/x'] } }, 'other'), 'plugin_not_installed', /not installed/],
    [overlayDoc({ nope: { deny: ['/x'] } }), 'invalid_argument', /valid IDs: gl, wiki/],
  ];
  for (const [doc, code, re] of bad) {
    const p = env.overlayPath(doc, 'bad.json');
    await assert.rejects(run({ overlayPath: p, userConfigPath: env.configPath }, []), (err) => {
      assert.equal(err.code, code, JSON.stringify(doc));
      assert.match(err.message, re);
      return true;
    });
  }
  const good = env.overlayPath(overlayDoc({ gl: { deny: ['/x'] } }));
  for (const extra of [{ fragmentPath: env.fragPath }, { bindings: ['gl'] }, { all: true }, { asId: 'x' }, { removePlugin: 'acme' }, { removeOverlay: 'acme' }]) {
    await assert.rejects(run({ overlayPath: good, userConfigPath: env.configPath, ...extra }, []), { code: 'invalid_argument' });
  }
  for (const extra of [{ fragmentPath: env.fragPath }, { all: true }, { asId: 'x' }, { removePlugin: 'acme' }, { check: true }]) {
    await assert.rejects(run({ removeOverlay: 'acme', userConfigPath: env.configPath, ...extra }, []), { code: 'invalid_argument' });
  }
  await assert.rejects(runSetup({ interactive: false, overlayPath: good, userConfigPath: env.configPath }), { code: 'setup_requires_tty' });
  assert.deepEqual(fs.readFileSync(env.configPath), before);

  // CLI: combination errors (including --dialog with --check, ADR-0015 §10.1) are rejected before anything is read.
  for (const args of [
    ['setup', '--overlay', good, '--binding', 'gl'],
    ['setup', '--overlay', good, '--all'],
    ['setup', '--overlay', good, '--remove', 'acme'],
    ['setup', '--overlay', good, env.fragPath],
    ['setup', '--overlay', good, '--check', '--dialog'],
    ['setup', '--overlay', good, '--dialog', '--dialog'],
    ['setup', '--overlay'],
  ]) {
    const res = await runCli(args);
    assert.equal(res.status, 2, args.join(' '));
    assert.equal(res.stdout, '');
    assert.equal(JSON.parse(res.stderr).error, 'invalid_argument');
  }
  assert.deepEqual(validateOverlayFile(overlayDoc({ gl: { deny: ['/x'], allow: [] } })).bindings.gl, { deny: ['/x'] });
});

test('ADR-0015 #4 --overlay --check needs no TTY, writes nothing, and classifies each rule', async () => {
  const env = await installed();
  const before = fs.readFileSync(env.configPath);
  const ov = env.overlayPath(overlayDoc({ gl: { allow: [WIDEN_GET, TIGHTEN_POST], deny: ['/api/v4/runners/**'] } }));
  const res = await runSetup({ interactive: false, check: true, overlayPath: ov, userConfigPath: env.configPath });
  assert.deepEqual(res, {
    ok: true,
    checked: true,
    plugin: 'acme',
    configPath: env.configPath,
    bindings: [{
      binding: 'gl',
      rules: [
        { list: 'allow', index: 0, classification: 'widening', rule: WIDEN_GET },
        { list: 'allow', index: 1, classification: 'tightening', rule: TIGHTEN_POST },
        { list: 'deny', index: 0, classification: 'tightening', rule: '/api/v4/runners/**' },
      ],
    }],
  });
  assert.deepEqual(fs.readFileSync(env.configPath), before);
  const badPath = env.overlayPath(overlayDoc({ gl: { allow: [{ methods: ['PUT'], paths: ['/x'] }] } }), 'bad.json');
  await assert.rejects(runSetup({ interactive: false, check: true, overlayPath: badPath, userConfigPath: env.configPath }), { code: 'invalid_overlay' });
  await assert.rejects(
    runSetup({ interactive: false, check: true, overlayPath: ov, userConfigPath: path.join(env.base, 'none', 'hosts.json') }),
    { code: 'plugin_not_installed' },
  );
  assert.deepEqual(fs.readFileSync(env.configPath), before);
  assert.equal(fs.readdirSync(env.cfgDir).filter((f) => f.endsWith('.tmp') || f.startsWith('.setup.lock')).length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// 2, 17, 19. Router-level behaviour of the materialised policy
// ---------------------------------------------------------------------------------------------------------------

function stateWith(binding, overlay, id = 'b') {
  const materialised = materialiseBinding(binding, overlay);
  return validateHostsConfig({
    providers: { '1password': { account: 'a.1password.com' } },
    bindings: { [id]: materialised },
    secrets: { [id]: { ref: { vault: 'V', itemId: 'I' } } },
  });
}

test('ADR-0015 #2 an overlay allow cannot reach a plugin-denied path or remove a plugin dialog', () => {
  const plugin = {
    origin: ORIGIN,
    auth: { type: 'bearer', field: 'token' },
    policy: {
      allow: [{ methods: ['GET'], paths: ['/reports/*'], confirm: 'dialog' }, { methods: ['GET'], paths: ['/api/**'] }],
      deny: ['/api/admin/**'],
    },
  };
  const ov = validateOverlayFile(overlayDoc({ b: { allow: [{ methods: ['GET'], paths: ['/**'] }] } })).bindings.b;
  const state = stateWith(plugin, ov);
  const denied = routeRequest({ method: 'GET', url: '/api/Admin/users', headers: { 'x-sap-origin': ORIGIN } }, state);
  assert.equal(denied.ok, false);
  assert.equal(denied.error, 'policy_denied');
  const ev = evaluatePolicy(state.bindings.b.policy, 'GET', ['reports', '1']);
  assert.equal(ev.allowed, true);
  assert.equal(ev.confirm.mode, 'dialog', 'plugin dialog stays');
  // The overlay does widen elsewhere (that is what it is for).
  assert.equal(evaluatePolicy(state.bindings.b.policy, 'GET', ['other']).allowed, true);
  // An overlay deny always applies, even over a plugin allow.
  const tight = stateWith(plugin, { deny: [{ methods: ['GET'], paths: ['/api/private/**'] }] });
  assert.equal(evaluatePolicy(tight.bindings.b.policy, 'GET', ['api', 'private', 'x']).allowed, false);
  assert.equal(evaluatePolicy(tight.bindings.b.policy, 'GET', ['api', 'public']).allowed, true);
});

test('ADR-0015 #17 overlays cannot bypass GraphQL checks or the CSRF token-endpoint guard', async () => {
  const gqlPlugin = {
    origin: 'https://api.example.com',
    auth: { type: 'bearer', field: 'token' },
    policy: {
      allow: [{ methods: ['POST'], paths: ['/graphql'] }],
      graphql: { paths: ['/graphql'], allowOperations: ['query'] },
    },
  };
  const ov = validateOverlayFile(overlayDoc({ b: { allow: [{ methods: ['POST'], paths: ['/**'], confirm: 'dialog' }] } })).bindings.b;
  const state = stateWith(gqlPlugin, ov);
  assert.deepEqual(state.bindings.b.policy.graphql.allowOperations, ['query']);
  assert.throws(
    () => evaluateGraphqlRequest(Buffer.from(JSON.stringify({ query: 'mutation { deleteAll }' })), state.bindings.b.policy.graphql),
    (err) => /mutation|operation/i.test(err.message),
  );
  const getGql = routeRequest({ method: 'GET', url: '/graphql?query={a}', headers: { 'x-sap-origin': 'https://api.example.com' } }, state);
  assert.equal(getGql.error, 'graphql_method_not_allowed');

  const TOKEN_PATH = '/libs/granite/csrf/token.json';
  const aem = {
    origin: 'https://aem.example.com',
    auth: { type: 'bearer', field: 'token' },
    policy: { allow: [{ methods: ['GET', 'POST'], paths: ['/content/**'] }] },
    csrf: { source: { type: 'json', path: TOKEN_PATH, pointer: '/token' }, header: 'CSRF-Token' },
  };
  const ov2 = validateOverlayFile(overlayDoc({ b: { allow: [{ methods: ['GET'], paths: ['/libs/**'] }] } })).bindings.b;
  const aemState = stateWith(aem, ov2);
  const tok = routeRequest({ method: 'GET', url: TOKEN_PATH, headers: { 'x-sap-origin': 'https://aem.example.com' } }, aemState);
  assert.equal(tok.ok, false);
  assert.equal(tok.error, 'policy_denied');
  assert.match(tok.reason, /reserved for the anti-CSRF token fetch/);
  assert.equal(routeRequest({ method: 'GET', url: '/libs/other.json', headers: { 'x-sap-origin': 'https://aem.example.com' } }, aemState).ok, true);
});

test('ADR-0015 #19 confirmation TTL: plugin 0 stays 0; overlay write rules get the ADR-0005 defaults', () => {
  const plugin = {
    origin: ORIGIN,
    auth: { type: 'bearer', field: 'token' },
    policy: { allow: [{ methods: ['POST'], paths: ['/reports/*'], confirm: 'dialog', confirmTtlSeconds: 0 }] },
  };
  const ov = validateOverlayFile(overlayDoc({
    b: {
      allow: [
        { methods: ['POST'], paths: ['/reports/*'], confirm: 'dialog', confirmTtlSeconds: 600 },
        { methods: ['POST', 'DELETE'], paths: ['/items/*'], confirm: 'dialog' },
        { methods: ['PUT'], paths: ['/bulk/**'], confirm: 'dialog' },
      ],
    },
  })).bindings.b;
  const { policy } = stateWith(plugin, ov).bindings.b;
  assert.equal(evaluatePolicy(policy, 'POST', ['reports', '1']).confirm.effectiveTtlSeconds, 0);
  assert.equal(evaluatePolicy(policy, 'POST', ['items', '1']).confirm.effectiveTtlSeconds, 120);
  assert.equal(evaluatePolicy(policy, 'DELETE', ['items', '1']).confirm.effectiveTtlSeconds, 0);
  assert.equal(evaluatePolicy(policy, 'PUT', ['bulk', 'a', 'b']).confirm.effectiveTtlSeconds, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// 5, 6. Upgrades
// ---------------------------------------------------------------------------------------------------------------

async function withOverlay(entry, bindings = { gl: GL }) {
  const env = await installed(bindings);
  await run({ overlayPath: env.overlayPath(overlayDoc({ gl: entry })), userConfigPath: env.configPath }, ['y', 'y']);
  return env;
}

test('ADR-0015 #5 an upgrade without conflicts re-applies the overlay and shows plugin and effective diffs', async () => {
  const env = await withOverlay({ allow: [WIDEN_GET, TIGHTEN_POST], deny: [DENY_DELETE] });
  const gl2 = { ...GL, policy: { ...GL.policy, allow: [...GL.policy.allow, { methods: ['GET'], paths: ['/api/v4/user'] }] } };
  const frag2 = writeJson(env.fragDir, 'v2.json', fragment({ gl: gl2 }));
  const { result, text } = await run({ fragmentPath: frag2, userConfigPath: env.configPath }, ['y', 'y']);
  assert.equal(result.droppedOverlayRules, undefined);
  const raw = read(env.configPath);
  assert.deepEqual(raw.bindings.gl.policy.allow, [...gl2.policy.allow, WIDEN_GET, TIGHTEN_POST]);
  assert.deepEqual(raw.bindings.gl.policy.deny, [...GL.policy.deny, DENY_DELETE]);
  assert.deepEqual(raw.plugins.acme.overlays.gl.allow, [WIDEN_GET, TIGHTEN_POST]);
  const pluginIdx = text.indexOf('Plugin policy:');
  const effIdx = text.indexOf('Effective policy (plugin + your overlay):');
  assert.ok(pluginIdx > 0 && effIdx > pluginIdx, text);
  const pluginPart = text.slice(pluginIdx, effIdx);
  assert.match(pluginPart, /\+ policy\.allow\[3\]\.paths\[0\]: "\/api\/v4\/user"/);
  assert.doesNotMatch(pluginPart, /your overlay/, 'plugin diff never shows overlay rules');
  assert.match(text.slice(effIdx), /\+ policy\.allow\[4\]\.paths\[0\]: "\/api\/v4\/groups\/\*\*" \(your overlay\)/);
  assert.match(text, /widening kept \(your overlay\): allow GET \/api\/v4\/groups/);

  // Re-running the same fragment is a no-op.
  const again = await run({ fragmentPath: frag2, userConfigPath: env.configPath }, []);
  assert.equal(again.result.changed, false);
});

test('ADR-0015 #6 origin or credential-use change drops all widening rules and keeps tightening rules', async () => {
  for (const changed of [
    { ...GL, origin: 'https://gitlab.other.example.com' },
    { ...GL, auth: { type: 'bearer', field: 'pat' } },
  ]) {
    const env = await withOverlay({ allow: [WIDEN_GET, TIGHTEN_POST], deny: [DENY_DELETE] });
    const frag2 = writeJson(env.fragDir, 'v2.json', fragment({ gl: changed }));
    // continue, keep mapping for changed credential use, write
    const { result, text } = await run({ fragmentPath: frag2, userConfigPath: env.configPath }, ['y', 'y', 'y']);
    const raw = read(env.configPath);
    assert.deepEqual(raw.bindings.gl.policy.allow, [...GL.policy.allow, TIGHTEN_POST]);
    assert.deepEqual(raw.plugins.acme.overlays.gl.allow, [TIGHTEN_POST]);
    assert.deepEqual(raw.plugins.acme.overlays.gl.deny, [DENY_DELETE]);
    assert.equal(raw.plugins.acme.overlays.gl.basis.origin, changed.origin);
    assert.equal(raw.plugins.acme.overlays.gl.basis.credentialUse, JSON.stringify({ origin: changed.origin, auth: changed.auth }));
    assert.equal(result.droppedOverlayRules.length, 1);
    assert.deepEqual(result.droppedOverlayRules[0].rule, WIDEN_GET);
    assert.match(result.droppedOverlayRules[0].reason, changed.origin !== ORIGIN ? /origin changed/ : /credential use changed/);
    assert.match(text, /Dropped from your overlay:/);
    assert.match(text, /sap setup --overlay <file>/);
    validateHostsConfig(raw);
  }
});

test('ADR-0015 #6 a new intersecting plugin deny drops only that widening; reclassified dialog rule is dropped; drops are permanent', async () => {
  const WIDEN_OTHER = { methods: ['GET'], paths: ['/api/v4/users/*'] };
  const LEGACY_DIALOG = { methods: ['POST'], paths: ['/legacy/*'], confirm: 'dialog' };
  const env = await withOverlay({ allow: [WIDEN_GET, WIDEN_OTHER, LEGACY_DIALOG] });
  assert.equal(read(env.configPath).plugins.acme.overlays.gl.allow.length, 3);

  const gl2 = {
    ...GL,
    policy: {
      allow: GL.policy.allow.filter((r) => r.paths[0] !== '/legacy/*'),
      deny: [...GL.policy.deny, { methods: ['GET'], paths: ['/API/v4/groups/*/secrets'] }, { methods: ['POST'], paths: ['/legacy/archived'] }],
    },
  };
  const frag2 = writeJson(env.fragDir, 'v2.json', fragment({ gl: gl2 }));
  const { result, text } = await run({ fragmentPath: frag2, userConfigPath: env.configPath }, ['y', 'y']);
  const raw = read(env.configPath);
  assert.deepEqual(raw.plugins.acme.overlays.gl.allow, [WIDEN_OTHER]);
  assert.deepEqual(raw.bindings.gl.policy.allow, [...gl2.policy.allow, WIDEN_OTHER]);
  assert.deepEqual(result.droppedOverlayRules.map((d) => d.rule), [WIDEN_GET, LEGACY_DIALOG]);
  assert.match(result.droppedOverlayRules[0].reason, /new plugin deny rule .*groups.*intersects it/);
  assert.match(result.droppedOverlayRules[1].reason, /no longer covered by the plugin policy \(now widening\)/);
  // The plugin-policy diff shows the plugin removing its POST /legacy/* permission.
  const pluginPart = text.slice(text.indexOf('Plugin policy:'), text.indexOf('Effective policy'));
  assert.match(pluginPart, /- policy\.allow\[2\]\.paths\[0\]: "\/legacy\/\*"/);
  assert.match(text, /Dropped from your overlay:[\s\S]*allow POST \/legacy\/\* confirm=dialog/);

  // The next upgrade (back to the old plugin policy) does not bring dropped rules back.
  await run({ fragmentPath: env.fragPath, userConfigPath: env.configPath }, ['y', 'y']);
  const raw2 = read(env.configPath);
  assert.deepEqual(raw2.plugins.acme.overlays.gl.allow, [WIDEN_OTHER]);
  assert.deepEqual(raw2.bindings.gl.policy.allow, [...GL.policy.allow, WIDEN_OTHER]);
});

test('ADR-0015 #6 a dialog rule reclassified as widening without a conflict is kept and highlighted', async () => {
  const LEGACY_DIALOG = { methods: ['POST'], paths: ['/legacy/*'], confirm: 'dialog' };
  const env = await withOverlay({ allow: [LEGACY_DIALOG] });
  const gl2 = { ...GL, policy: { ...GL.policy, allow: GL.policy.allow.filter((r) => r.paths[0] !== '/legacy/*') } };
  const { result, text } = await run({ fragmentPath: writeJson(env.fragDir, 'v2.json', fragment({ gl: gl2 })), userConfigPath: env.configPath }, ['y', 'y']);
  assert.equal(result.droppedOverlayRules, undefined);
  assert.match(text, /! reclassified as widening \(your overlay\): allow POST \/legacy\/\*/);
  assert.deepEqual(read(env.configPath).plugins.acme.overlays.gl.allow, [LEGACY_DIALOG]);
});

test('ADR-0015 #6 a merged binding that fails validation drops widening rules; invalid tightening rules abort', () => {
  // Simulates a stored rule that newer validation rejects (here: a method outside the closed set).
  const stored = { allow: [{ methods: ['TRACE'], paths: ['/x'] }, TIGHTEN_POST], deny: [DENY_DELETE], basis: overlayBasis(GL) };
  const before = materialiseBinding(GL, stored);
  const r = reconcileOverlay({ installedId: 'gl', before, stored, pluginAfter: GL, afterDef: GL });
  assert.deepEqual(r.dropped.map((d) => d.rule), [stored.allow[0]]);
  assert.match(r.dropped[0].reason, /merged binding failed validation/);
  assert.deepEqual(r.storedAfter.allow, [TIGHTEN_POST]);
  assert.deepEqual(r.after.policy.allow, [...GL.policy.allow, TIGHTEN_POST]);

  const badTight = { allow: [{ ...TIGHTEN_POST, confirmTtlSeconds: -1 }], basis: overlayBasis(GL) };
  assert.throws(
    () => reconcileOverlay({ installedId: 'gl', before: materialiseBinding(GL, badTight), stored: badTight, pluginAfter: GL, afterDef: GL }),
    { code: 'invalid_overlay' },
  );
});

// ---------------------------------------------------------------------------------------------------------------
// 7, 16. Removal and stripping
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #7 removal paths remove the matching overlays; --remove-overlay restores the plugin policy', async () => {
  // --remove-overlay (all) restores the plugin policy byte-for-byte in bindings.<id>.
  {
    const env = await installed({ gl: GL, wiki: WIKI });
    const original = read(env.configPath);
    await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { allow: [WIDEN_GET], deny: [DENY_DELETE] }, wiki: { deny: ['/rest/admin/**'] } })), userConfigPath: env.configPath }, ['y', 'y']);
    const { text } = await run({ removeOverlay: 'acme', bindings: ['wiki'], userConfigPath: env.configPath }, ['y', 'y']);
    assert.match(text, /REMOVE OVERLAY from binding wiki/);
    assert.match(text, /removed \(your overlay\): deny \* \/rest\/admin\/\*\*/);
    let raw = read(env.configPath);
    assert.deepEqual(raw.bindings.wiki, original.bindings.wiki);
    assert.deepEqual(Object.keys(raw.plugins.acme.overlays), ['gl']);
    await run({ removeOverlay: 'acme', userConfigPath: env.configPath }, ['y', 'y']);
    raw = read(env.configPath);
    assert.deepEqual(raw, original);
    await assert.rejects(run({ removeOverlay: 'acme', userConfigPath: env.configPath }, []), /has no overlays/);
    await assert.rejects(run({ removeOverlay: 'acme', bindings: ['gl'], userConfigPath: env.configPath }, []), /has no overlay/);
    await assert.rejects(run({ removeOverlay: 'nope', userConfigPath: env.configPath }, []), { code: 'plugin_not_installed' });
  }
  // --remove --binding and --remove
  {
    const env = await installed({ gl: GL, wiki: WIKI });
    await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { deny: [DENY_DELETE] }, wiki: { deny: ['/rest/admin/**'] } })), userConfigPath: env.configPath }, ['y', 'y']);
    const { text } = await run({ removePlugin: 'acme', bindings: ['gl'], userConfigPath: env.configPath }, ['y', 'y']);
    assert.match(text, /your overlay for this binding will be removed/);
    let raw = read(env.configPath);
    assert.deepEqual(Object.keys(raw.plugins.acme.overlays), ['wiki']);
    validateHostsConfig(raw);
    await run({ removePlugin: 'acme', userConfigPath: env.configPath }, ['y', 'y']);
    raw = read(env.configPath);
    assert.equal(raw.plugins.acme, undefined);
  }
  // Binding removed from the fragment
  {
    const env = await installed({ gl: GL, wiki: WIKI });
    await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { deny: [DENY_DELETE] }, wiki: { deny: ['/rest/admin/**'] } })), userConfigPath: env.configPath }, ['y', 'y']);
    const { text } = await run({ fragmentPath: writeJson(env.fragDir, 'v2.json', fragment({ gl: GL })), userConfigPath: env.configPath }, ['y', 'y']);
    assert.match(text, /REMOVE binding wiki[\s\S]*your overlay for this binding will be removed/);
    const raw = read(env.configPath);
    assert.deepEqual(Object.keys(raw.plugins.acme.overlays), ['gl']);
    assert.equal(raw.bindings.wiki, undefined);
    validateHostsConfig(raw);
  }
});

test('ADR-0015 #16 stripping: identical rules, absent lists, replace round trip, out-of-sync and fragment recovery', async () => {
  // Identical plugin and overlay rules strip by position from the end.
  const plugin = { origin: ORIGIN, auth: GL.auth, policy: { allow: [TIGHTEN_POST] } };
  const ov = { allow: [TIGHTEN_POST], basis: {} };
  const mat = materialiseBinding(plugin, ov);
  assert.deepEqual(mat.policy.allow, [TIGHTEN_POST, TIGHTEN_POST]);
  assert.deepEqual(stripOverlay(mat, ov, 'b'), plugin);
  // Overlay without deny leaves an absent plugin deny absent; deny-only overlay restores an absent deny.
  assert.equal(materialiseBinding(plugin, ov).policy.deny, undefined);
  const denyOnly = { deny: ['/x'], basis: {} };
  assert.deepEqual(stripOverlay(materialiseBinding(plugin, denyOnly), denyOnly, 'b'), plugin);
  assert.deepEqual(stripOverlay(plugin, null, 'b'), plugin);
  assert.throws(() => stripOverlay(plugin, { deny: ['/x'] }, 'b'), { code: 'overlay_out_of_sync' });

  const env = await installed();
  const original = fs.readFileSync(env.configPath);
  // Replace: the second overlay replaces the first entirely.
  await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { allow: [WIDEN_GET], deny: [DENY_DELETE] } })), userConfigPath: env.configPath }, ['y', 'y']);
  const { text } = await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { allow: [TIGHTEN_POST] } }), 'o2.json'), userConfigPath: env.configPath }, ['y', 'y']);
  assert.match(text, /- policy\.allow\[3\]\.paths\[0\]: "\/api\/v4\/groups\/\*\*" \(your overlay\)/);
  let raw = read(env.configPath);
  assert.deepEqual(raw.bindings.gl.policy, { ...GL.policy, allow: [...GL.policy.allow, TIGHTEN_POST] });
  assert.deepEqual(raw.plugins.acme.overlays.gl.allow, [TIGHTEN_POST]);
  assert.equal(raw.plugins.acme.overlays.gl.deny, undefined);
  // Remove round trip restores the original file content.
  await run({ removeOverlay: 'acme', userConfigPath: env.configPath }, ['y', 'y']);
  assert.deepEqual(read(env.configPath), JSON.parse(original));

  // Hand edit -> overlay_out_of_sync for --overlay and --remove-overlay; re-running setup with the fragment recovers.
  await run({ overlayPath: env.overlayPath(overlayDoc({ gl: { allow: [WIDEN_GET] } }), 'o3.json'), userConfigPath: env.configPath }, ['y', 'y']);
  raw = read(env.configPath);
  raw.bindings.gl.policy.allow.pop();
  raw.bindings.gl.policy.allow.push({ methods: ['GET'], paths: ['/hand/edit'] });
  fs.writeFileSync(env.configPath, JSON.stringify(raw, null, 2) + '\n');
  const edited = fs.readFileSync(env.configPath);
  await assert.rejects(run({ overlayPath: env.overlayPath(overlayDoc({ gl: { deny: ['/x'] } }), 'o4.json'), userConfigPath: env.configPath }, []), (err) => {
    assert.equal(err.code, 'overlay_out_of_sync');
    assert.match(err.remediation, /fragment/);
    return true;
  });
  await assert.rejects(run({ removeOverlay: 'acme', userConfigPath: env.configPath }, []), { code: 'overlay_out_of_sync' });
  assert.deepEqual(fs.readFileSync(env.configPath), edited);
  const rec = await run({ fragmentPath: env.fragPath, userConfigPath: env.configPath }, ['y', 'y']);
  assert.match(rec.text, /stored overlay did not match/);
  raw = read(env.configPath);
  assert.deepEqual(raw.bindings.gl.policy.allow, [...GL.policy.allow, WIDEN_GET]);
  await run({ removeOverlay: 'acme', userConfigPath: env.configPath }, ['y', 'y']);
  assert.deepEqual(read(env.configPath), JSON.parse(original));
});

// ---------------------------------------------------------------------------------------------------------------
// 9. hosts.json schema
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #9 validateHostsConfig checks plugins.<id>.overlays', () => {
  const basis = { origin: ORIGIN, credentialUse: 'x' };
  const cfg = (overlays) => ({
    providers: { '1password': {} },
    bindings: { gl: GL, other: WIKI },
    secrets: { gl: { ref: { account: 'a.1password.com', vault: 'V', itemId: 'I' } }, other: { ref: { account: 'a.1password.com', vault: 'V', itemId: 'J' } } },
    plugins: { acme: { bindings: { gl: 'gl' }, overlays } },
  });
  const ok = validateHostsConfig(cfg({ gl: { deny: ['/x'], basis } }));
  assert.deepEqual(ok.plugins.acme.overlays.gl.deny, ['/x']);
  assert.throws(() => validateHostsConfig(cfg({ other: { deny: ['/x'], basis } })), /overlays\.other is not a binding of plugins\.acme\.bindings/);
  assert.throws(() => validateHostsConfig(cfg({ gl: { deny: ['/x'], basis, graphql: {} } })), /Unknown key "graphql"/);
  assert.throws(() => validateHostsConfig(cfg({ gl: { deny: ['/x'], basis: { ...basis, extra: 1 } } })), /Unknown key "extra"/);
  assert.throws(() => validateHostsConfig(cfg({ gl: { deny: ['/x'] } })), /basis must be an object/);
  assert.throws(() => validateHostsConfig(cfg({ gl: { basis } })), /at least one allow or deny rule/);
  assert.throws(() => validateHostsConfig(cfg({ gl: { allow: [{ methods: ['GET'] }], basis } })), /require methods\[\] and paths\[\]/);
  assert.throws(() => validateHostsConfig(cfg([])), /overlays must be an object/);
  assert.throws(() => validateHostsConfig({ ...cfg(undefined), plugins: { acme: { bindings: { gl: 'gl' }, extra: {} } } }), /Unknown key "extra"/);
});

// ---------------------------------------------------------------------------------------------------------------
// 18. --as instances
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #18 --as instances keep independent overlays; an --as run leaves the other overlays unchanged', async () => {
  const env = await installed({ gl: GL });
  await run({ fragmentPath: env.fragPath, bindings: ['gl'], asId: 'gl-2', userConfigPath: env.configPath }, ['y', ...mapping('gl2'), 'y']);
  await run({
    overlayPath: env.overlayPath(overlayDoc({ gl: { deny: [DENY_DELETE] }, 'gl-2': { allow: [WIDEN_GET] } })),
    userConfigPath: env.configPath,
  }, ['y', 'y']);
  const before = read(env.configPath);
  assert.deepEqual(before.plugins.acme.overlays.gl.deny, [DENY_DELETE]);
  assert.deepEqual(before.plugins.acme.overlays['gl-2'].allow, [WIDEN_GET]);

  const gl2 = { ...GL, policy: { ...GL.policy, allow: [...GL.policy.allow, { methods: ['GET'], paths: ['/api/v4/version'] }] } };
  const frag2 = writeJson(env.fragDir, 'v2.json', fragment({ gl: gl2 }));
  await run({ fragmentPath: frag2, bindings: ['gl'], asId: 'gl-2', userConfigPath: env.configPath }, ['y', 'y']);
  const after = read(env.configPath);
  assert.deepEqual(after.bindings.gl, before.bindings.gl, 'other instance untouched');
  assert.deepEqual(after.plugins.acme.overlays.gl, before.plugins.acme.overlays.gl);
  assert.deepEqual(after.bindings['gl-2'].policy.allow, [...gl2.policy.allow, WIDEN_GET]);
  assert.deepEqual(after.plugins.acme.overlays['gl-2'], before.plugins.acme.overlays['gl-2']);
  validateHostsConfig(after);
});

// ---------------------------------------------------------------------------------------------------------------
// 10. Hardened Profile
// ---------------------------------------------------------------------------------------------------------------

test('ADR-0015 #10 hardened: --overlay and --remove-overlay print the expect-base/expect-config command and apply cleanly', async () => {
  const base = fs.mkdtempSync(path.join(fs.realpathSync('/tmp'), 'sap10h-'));
  tmpBases.push(base);
  const cfgDir = path.join(base, 'cfg');
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  const sysbin = path.join(base, 'sysbin');
  fs.mkdirSync(sysbin, { mode: 0o755 });
  fs.chmodSync(sysbin, 0o755);
  const nodeBin = path.join(sysbin, 'node');
  fs.writeFileSync(nodeBin, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`, { mode: 0o755 });
  fs.chmodSync(nodeBin, 0o755);
  const home = path.join(base, 'h');
  fs.mkdirSync(home, { mode: 0o755 });
  const prefix = path.join(base, 'pfx');
  const plistDir = path.join(base, 'plists');
  const destHosts = path.join(prefix, 'etc/skill-auth-proxy/hosts.json');
  const uid = currentUid();
  const providers = Object.assign(Object.create(null), PROVIDERS, {
    '1password': Object.freeze({ ...PROVIDERS['1password'], doctorCheck: () => ({ binary: '/usr/local/bin/op' }) }),
  });
  const opts = (extra = {}) => ({
    prefix,
    plistDir,
    sourceEntryPath: path.join(ROOT, 'bin/sap'),
    isBundledSource: false,
    targetUserInfo: { username: os.userInfo().username, uid, gid: os.userInfo().gid, homedir: home },
    expectedRootUid: uid,
    currentUidImpl: () => uid,
    platform: 'darwin',
    providers,
    nodeBinDirs: [sysbin],
    launchctlImpl: () => ({ status: 1, stdout: '', stderr: 'not logged in' }),
    probeHealthImpl: async () => null,
    ...extra,
  });
  const initial = path.join(cfgDir, 'a.json');
  fs.writeFileSync(initial, JSON.stringify({ providers: { '1password': {} }, bindings: {}, secrets: {} }), { mode: 0o600 });
  await installHardened(opts({ configSourcePath: initial }));
  const meta = resolveHardenedMarker(path.join(prefix, 'lib/skill-auth-proxy/bin/sap'), { expectedRootUid: uid, platform: 'darwin', isBundled: false });
  const hardenedInstall = hardenedInstallFromMarker(meta);
  const userConfigPath = path.join(base, 'my cfg', 'hosts.json');
  const fragPath = writeJson(base, 'frag.json', fragment({ gl: GL }));
  const ovPath = writeJson(base, 'ov.json', overlayDoc({ gl: { allow: [WIDEN_GET], deny: [DENY_DELETE] } }));

  const step = async (answers, extra) => {
    const prompter = scripted(answers);
    const result = await runSetup({
      interactive: true, prompter, hardened: true, hardenedConfigPath: destHosts, hardenedInstall, userConfigPath,
      expectedRootUid: uid, platform: 'darwin', ...extra,
    });
    const expectBase = sha(fs.readFileSync(destHosts));
    assert.equal(result.expectBase, expectBase);
    const cmd = result.nextSteps[0];
    assert.ok(cmd.startsWith(`sudo ${path.join(prefix, 'bin/sap')} install --hardened --user ${hardenedInstall.targetUser} `), cmd);
    assert.ok(cmd.endsWith(`--expect-base ${expectBase} --expect-config ${result.expectConfig}`), cmd);
    const applied = await installHardened(opts({ configSourcePath: userConfigPath, expectBaseHash: expectBase, expectConfigHash: result.expectConfig }));
    assert.equal(applied.configHash, result.expectConfig);
    return JSON.parse(fs.readFileSync(destHosts, 'utf8'));
  };

  let root = await step(['y', ...mapping('gl'), 'y'], { fragmentPath: fragPath });
  const pluginOnly = root.bindings.gl;
  root = await step(['y', 'y'], { overlayPath: ovPath });
  assert.deepEqual(root.bindings.gl.policy.allow, [...GL.policy.allow, WIDEN_GET]);
  assert.deepEqual(root.plugins.acme.overlays.gl.deny, [DENY_DELETE]);
  // --overlay --check reads the root config in the Hardened Profile.
  const checked = await runSetup({ interactive: false, check: true, overlayPath: ovPath, hardened: true, hardenedConfigPath: destHosts, userConfigPath, expectedRootUid: uid, platform: 'darwin' });
  assert.equal(checked.configPath, destHosts);
  root = await step(['y', 'y'], { removeOverlay: 'acme' });
  assert.deepEqual(root.bindings.gl, pluginOnly);
  assert.equal(root.plugins.acme.overlays, undefined);
});

test('Overlay regression: removing or weakening an overlay emits ! escalation lines, and Object.prototype IDs do not collide', () => {
  const baseRaw = {
    providers: { '1password': {} },
    bindings: { gl: GL, toString: GL },
    secrets: {
      gl: { provider: '1password', ref: { vault: 'Eng', itemId: 'gl' } },
      toString: { provider: '1password', ref: { vault: 'Eng', itemId: 'ts' } },
    },
    plugins: { acme: { bindings: { gl: 'gl', toString: 'toString' } } },
  };

  // 1. Prototype property name "toString" as a binding ID must not hit Object.prototype.toString.
  const protoPlan = planOverlayApply(baseRaw, { plugin: 'acme', bindings: { toString: { deny: [DENY_DELETE] } } });
  assert.equal(protoPlan.changes.length, 1);
  assert.equal(protoPlan.changes[0].kind, 'update');
  assert.equal(protoPlan.changes[0].installedId, 'toString');

  // 2. Removing an overlay with deny + confirm=dialog emits ! escalation lines.
  const applied = planOverlayApply(baseRaw, {
    plugin: 'acme',
    bindings: { gl: { allow: [TIGHTEN_POST], deny: [DENY_DELETE] } },
  });
  const removed = planOverlayRemoval(applied.candidate, 'acme', ['gl']);
  const removeLines = renderOverlayChange(removed.changes[0]);
  assert.ok(removeLines.some((l) => /^\s*!\s+deny rule removed or changed:/.test(l)), removeLines.join('\n'));
  assert.ok(removeLines.some((l) => /^\s*!\s+confirmation setting changed or removed:/.test(l)), removeLines.join('\n'));

  // 3. Replacing a stricter overlay with a weaker overlay (dropping deny + confirm=dialog) emits ! escalation lines.
  const weakened = planOverlayApply(applied.candidate, {
    plugin: 'acme',
    bindings: { gl: { allow: [WIDEN_GET] } },
  });
  const weakenLines = renderOverlayChange(weakened.changes[0]);
  assert.ok(weakenLines.some((l) => /^\s*!\s+deny rule removed or changed:/.test(l)), weakenLines.join('\n'));
  assert.ok(weakenLines.some((l) => /^\s*!\s+confirmation setting changed or removed:/.test(l)), weakenLines.join('\n'));
});
