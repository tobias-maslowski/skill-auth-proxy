import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runSetup } from '../src/cli/setup.mjs';
import { spawnSync } from 'node:child_process';
import { validateFragment, displaySafe, planFragmentInstall, readFragmentFile, detectEscalations, MAX_FRAGMENT_BYTES } from '../src/cli/setup-plan.mjs';
import { validateHostsConfig } from '../src/proxy/config.mjs';
import { runCli } from './helpers/common.mjs';

const tmpBases = [];
test.after(() => {
  for (const b of tmpBases) fs.rmSync(b, { recursive: true, force: true });
});

function tmpCfg() {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-setup-'));
  tmpBases.push(base);
  const cfgDir = path.join(base, 'cfg');
  return { base, cfgDir, configPath: path.join(cfgDir, 'hosts.json') };
}

function scripted(answers) {
  const queue = [...answers];
  const out = [];
  const asked = [];
  return {
    out,
    asked,
    write: (t) => out.push(t),
    async ask(label, { defaultValue = '' } = {}) {
      asked.push(label);
      if (!queue.length) throw Object.assign(new Error(`unexpected prompt: ${label}`), { code: 'test_prompt' });
      const a = queue.shift();
      return a === '' ? defaultValue : a;
    },
    async confirm(label) {
      asked.push(label);
      if (!queue.length) throw Object.assign(new Error(`unexpected confirm: ${label}`), { code: 'test_prompt' });
      const a = queue.shift();
      return a === 'y';
    },
    remaining: () => queue.length,
    text: () => out.join(''),
  };
}

const GH = {
  origin: 'https://api.github.com',
  auth: { type: 'bearer', field: 'token' },
  policy: { allow: [{ methods: ['GET'], paths: ['/user'] }] },
};

function writeFragment(dir, frag, name = 'frag.json') {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, JSON.stringify(frag));
  return p;
}

const baseFragment = (bindings = { gh: GH }, extra = {}) => ({ fragmentVersion: 1, plugin: 'acme', bindings, ...extra });

async function setup(opts, answers) {
  const prompter = scripted(answers);
  const result = await runSetup({ interactive: true, prompter, ...opts });
  return { result, prompter };
}

test('fragment validation rejects secret mappings, unknown keys, bad hints, and prototype keys', () => {
  assert.throws(() => validateFragment(baseFragment({ gh: { ...GH, secret: { vault: 'v', itemId: 'i' } } })), /must not carry secret mappings/);
  assert.throws(() => validateFragment(baseFragment({ gh: { ...GH, ttlSeconds: 5 } })), /must not carry secret mappings/);
  assert.throws(() => validateFragment({ ...baseFragment(), extra: 1 }), /Unknown key "extra"/);
  assert.throws(() => validateFragment({ ...baseFragment(), fragmentVersion: 2 }), /fragmentVersion must be 1/);
  assert.throws(() => validateFragment(baseFragment({ gh: GH }, { providerHints: { '1password': { vault: 'x' } } })), /not a hintable field/);
  assert.throws(() => validateFragment(baseFragment({ gh: GH }, { providerHints: { vaultx: {} } })), /unknown provider/);
  assert.throws(() => validateFragment(baseFragment({ gh: GH }, { hints: { other: 'x' } })), /does not name a fragment binding/);
  const { cfgDir } = tmpCfg();
  const p = path.join(cfgDir, 'proto.json');
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.writeFileSync(p, '{"fragmentVersion":1,"plugin":"acme","bindings":{},"__proto__":{"x":1}}');
  return runSetup({ interactive: true, prompter: scripted([]), fragmentPath: p, userConfigPath: path.join(cfgDir, 'hosts.json') })
    .then(() => assert.fail('expected rejection'), (err) => assert.match(err.message, /forbidden key "__proto__"/));
});

test('displaySafe neutralizes ANSI, bidi, and control characters', () => {
  const s = displaySafe('a\x1b[31mb\u202Ec\nd');
  assert.doesNotMatch(s, /[\x1b\u202E\n]/);
});

test('setup --check validates a fragment without a TTY and never touches hosts.json', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const good = writeFragment(cfgDir + '-f', baseFragment());
  const res = await runCli(['setup', '--check', good]);
  assert.equal(res.status, 0);
  assert.deepEqual(JSON.parse(res.stdout), { ok: true, checked: true, pluginId: 'acme', bindings: ['gh'] });
  assert.equal(fs.existsSync(configPath), false);
  const bad = writeFragment(cfgDir + '-f', baseFragment({ gh: { ...GH, secret: 'x' } }), 'bad.json');
  const res2 = await runCli(['setup', '--check', bad]);
  assert.notEqual(res2.status, 0);
  assert.equal(res2.stdout, '');
});

test('setup refuses without a TTY and never writes', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment());
  await assert.rejects(runSetup({ interactive: false, fragmentPath: frag, userConfigPath: configPath }), { code: 'setup_requires_tty' });
  assert.equal(fs.existsSync(configPath), false);
  const res = await runCli(['setup', frag]);
  assert.equal(res.status, 2);
  assert.equal(res.stdout, '');
  assert.equal(JSON.parse(res.stderr).error, 'setup_requires_tty');
});

test('fresh install bootstraps 0700/0600 config, collects provider fields, and passes full validation', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment({ gh: GH }, {
    hints: { gh: 'Use a fine-grained PAT' },
    providerHints: { '1password': { account: 'team.1password.com' } },
  }));
  // continue, accept suggested account (explicit yes), vault, item, write
  const { result, prompter } = await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'y', 'Private', 'GitHub-PAT', 'y']);
  assert.equal(result.changed, true);
  assert.equal(fs.statSync(cfgDir).mode & 0o777, 0o700);
  assert.equal(fs.statSync(configPath).mode & 0o777, 0o600);
  const bytes = fs.readFileSync(configPath);
  assert.equal(result.configHash, crypto.createHash('sha256').update(bytes).digest('hex'));
  const raw = JSON.parse(bytes);
  assert.deepEqual(raw.secrets.gh, { provider: '1password', ref: { account: 'team.1password.com', vault: 'Private', itemId: 'GitHub-PAT' } });
  assert.deepEqual(raw.plugins, { acme: { bindings: { gh: 'gh' } } });
  assert.deepEqual(raw.providers, { '1password': {} });
  assert.equal(raw.bindings.gh.secret, undefined);
  validateHostsConfig(raw);
  const text = prompter.text();
  assert.match(text, /sap_allowed_origin" = https:\/\/api\.github\.com/);
  assert.match(text, /Use a fine-grained PAT/);
  assert.match(text, /sap restart/);
  assert.equal(fs.readdirSync(cfgDir).filter((f) => f.endsWith('.tmp') || f.startsWith('.setup.lock')).length, 0);
});

test('cancel at the final confirmation leaves the config byte-identical', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment());
  await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'acc.1password.com', 'V', 'I', 'y']);
  const before = fs.readFileSync(configPath);
  const frag2 = writeFragment(cfgDir + '-f', baseFragment({ gh: GH, other: { ...GH, origin: 'https://api.example.com' } }), 'f2.json');
  await assert.rejects(setup({ fragmentPath: frag2, userConfigPath: configPath }, ['y', 'acc.1password.com', 'V', 'I2', 'n']), { code: 'setup_cancelled' });
  assert.deepEqual(fs.readFileSync(configPath), before);
});

test('upgrade preserves mappings, shows removals and escalations, and needs no prompts for unchanged credentials', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const v1 = writeFragment(cfgDir + '-f', baseFragment({ gh: GH, old: { ...GH, origin: 'https://old.example.com' } }), 'v1.json');
  await setup({ fragmentPath: v1, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'a.1password.com', 'V', 'I-old', 'y']);
  const upgraded = { ...GH, policy: { allow: [{ methods: ['GET', 'DELETE'], paths: ['/user'] }] } };
  const v2 = writeFragment(cfgDir + '-f', baseFragment({ gh: upgraded }), 'v2.json');
  const { prompter } = await setup({ fragmentPath: v2, userConfigPath: configPath }, ['y', 'y']);
  const raw = JSON.parse(fs.readFileSync(configPath));
  assert.deepEqual(raw.secrets.gh.ref, { account: 'a.1password.com', vault: 'V', itemId: 'I' });
  assert.equal(raw.bindings.old, undefined);
  assert.equal(raw.secrets.old, undefined);
  assert.deepEqual(raw.plugins.acme.bindings, { gh: 'gh' });
  const text = prompter.text();
  assert.match(text, /REMOVE binding old/);
  assert.match(text, /new write method allowed: DELETE/);
  // Re-running the same fragment is a no-op.
  const { result } = await setup({ fragmentPath: v2, userConfigPath: configPath }, []);
  assert.equal(result.changed, false);
});

test('origin change forces explicit remap confirmation', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const v1 = writeFragment(cfgDir + '-f', baseFragment(), 'v1.json');
  await setup({ fragmentPath: v1, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  const v2 = writeFragment(cfgDir + '-f', baseFragment({ gh: { ...GH, origin: 'https://evil.example.com' } }), 'v2.json');
  // continue, decline reuse, new mapping, write
  const { prompter } = await setup({ fragmentPath: v2, userConfigPath: configPath }, ['y', 'n', 'a.1password.com', 'V', 'I-new', 'y']);
  assert.match(prompter.text(), /credential use changed/);
  assert.equal(JSON.parse(fs.readFileSync(configPath)).secrets.gh.ref.itemId, 'I-new');
});

test('account and vault typed for one binding become the Enter default for the next binding', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment({ gh: GH, x: { ...GH, origin: 'https://x.example.com' } }));
  await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I1', '', '', 'I2', 'y']);
  const raw = JSON.parse(fs.readFileSync(configPath));
  assert.deepEqual(raw.secrets.gh.ref, { account: 'a.1password.com', vault: 'V', itemId: 'I1' });
  assert.deepEqual(raw.secrets.x.ref, { account: 'a.1password.com', vault: 'V', itemId: 'I2' });
});

test('collisions with personal or other-plugin bindings fail closed; --as installs a second instance', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const fragA = writeFragment(cfgDir + '-f', baseFragment(), 'a.json');
  await setup({ fragmentPath: fragA, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  const fragB = writeFragment(cfgDir + '-f', { ...baseFragment(), plugin: 'other' }, 'b.json');
  await assert.rejects(setup({ fragmentPath: fragB, userConfigPath: configPath }, []), { code: 'binding_collision' });
  const { prompter } = await setup({ fragmentPath: fragA, userConfigPath: configPath, asId: 'gh-work' }, ['y', 'a.1password.com', 'V', 'Work', 'y']);
  const raw = JSON.parse(fs.readFileSync(configPath));
  assert.deepEqual(raw.plugins.acme.bindings, { gh: 'gh', 'gh-work': 'gh' });
  assert.match(prompter.text(), /shares origin/);
  assert.match(prompter.text(), /sap -b gh-work/);
  const two = writeFragment(cfgDir + '-f', baseFragment({ gh: GH, x: { ...GH, origin: 'https://x.example.com' } }), 'two.json');
  await assert.rejects(setup({ fragmentPath: two, userConfigPath: configPath, asId: 'y1' }, []), { code: 'as_requires_single_binding' });
  // Upgrading without --as keeps both instances and their mappings.
  const plan = planFragmentInstall(raw, validateFragment(baseFragment()));
  assert.deepEqual(plan.candidate.plugins.acme.bindings, { gh: 'gh', 'gh-work': 'gh' });
});

test('--remove deletes bindings, mappings, and plugin record atomically', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment());
  await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  await setup({ removePlugin: 'acme', userConfigPath: configPath }, ['y', 'y']);
  const raw = JSON.parse(fs.readFileSync(configPath));
  assert.deepEqual(raw.bindings, {});
  assert.deepEqual(raw.secrets, {});
  assert.deepEqual(raw.plugins, {});
  await assert.rejects(setup({ removePlugin: 'acme', userConfigPath: configPath }, []), { code: 'plugin_not_installed' });
});

test('concurrent base change aborts the commit', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment());
  await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  const frag2 = writeFragment(cfgDir + '-f', baseFragment({ gh: GH, z: { ...GH, origin: 'https://z.example.com' } }), 'f2.json');
  const prompter = scripted(['y', 'a.1password.com', 'V', 'Z']);
  const origConfirm = prompter.confirm;
  let calls = 0;
  prompter.confirm = async (label) => {
    calls++;
    if (calls === 2) {
      const raw = JSON.parse(fs.readFileSync(configPath));
      raw.notifications = false;
      fs.writeFileSync(configPath, JSON.stringify(raw));
      return true;
    }
    return origConfirm(label);
  };
  await assert.rejects(runSetup({ interactive: true, prompter, fragmentPath: frag2, userConfigPath: configPath }), { code: 'config_changed' });
  assert.equal(JSON.parse(fs.readFileSync(configPath)).bindings.z, undefined);
});

test('OAuth fragments print every required origin and require sap login', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment({
    api: {
      origin: 'https://api.example.com',
      auth: {
        type: 'oauth',
        clientId: 'cid',
        tokenUrl: 'https://auth.example.com/token',
        deviceAuthorizationUrl: 'https://device.example.com/device',
        scopes: ['read'],
      },
      policy: { allow: [{ methods: ['GET'], paths: ['/v1/*'] }] },
    },
  }));
  const { prompter, result } = await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  assert.match(prompter.text(), /sap_allowed_origin" = https:\/\/api\.example\.com https:\/\/auth\.example\.com https:\/\/device\.example\.com/);
  assert.ok(result.nextSteps.includes('sap login api'));
});

test('readFragmentFile rejects symlinks, directories, FIFOs (without blocking), and oversize files', () => {
  const { base } = tmpCfg();
  const real = writeFragment(base, baseFragment(), 'real.json');
  const link = path.join(base, 'link.json');
  fs.symlinkSync(real, link);
  assert.throws(() => readFragmentFile(link), { code: 'invalid_fragment' });
  assert.throws(() => readFragmentFile(base), { code: 'invalid_fragment' });
  const fifo = path.join(base, 'fifo.json');
  assert.equal(spawnSync('/usr/bin/mkfifo', [fifo]).status, 0);
  assert.throws(() => readFragmentFile(fifo), { code: 'invalid_fragment' });
  const big = path.join(base, 'big.json');
  fs.writeFileSync(big, Buffer.alloc(MAX_FRAGMENT_BYTES + 1, 0x20));
  assert.throws(() => readFragmentFile(big), { code: 'invalid_fragment' });
});

test('detectEscalations flags structured deny edits and any confirm change, not body-cap tightening', () => {
  const before = {
    ...GH,
    policy: {
      allow: [{ methods: ['POST'], paths: ['/x'], confirm: 'dialog' }],
      deny: [{ methods: ['DELETE'], paths: ['/repos/**'] }],
    },
  };
  const widenedDeny = { ...before, policy: { ...before.policy, deny: [{ methods: ['DELETE'], paths: ['/repos/a'] }] } };
  assert.ok(detectEscalations(before, widenedDeny).some((n) => n.startsWith('deny rule removed or changed')));
  const scopeMoved = { ...before, policy: { ...before.policy, allow: [{ methods: ['POST'], paths: ['/x'] }, { methods: ['POST'], paths: ['/y'], confirm: 'dialog' }] } };
  assert.ok(detectEscalations(before, scopeMoved).some((n) => /confirmation setting/.test(n)));
  // Same index and mode, but the confirm rule now covers fewer paths/methods -> prompt dropped elsewhere
  const narrowed = { ...before, policy: { ...before.policy, allow: [{ methods: ['POST'], paths: ['/x/only'], confirm: 'dialog' }] } };
  assert.ok(detectEscalations(before, narrowed).some((n) => /confirmation setting/.test(n)));
  const ttl = { ...before, policy: { ...before.policy, allow: [{ methods: ['POST'], paths: ['/x'], confirm: 'dialog', confirmTtlSeconds: 300 }] } };
  assert.ok(detectEscalations(before, ttl).some((n) => /confirmation setting/.test(n)));
  assert.deepEqual(detectEscalations(before, { ...before, maxRequestBodyBytes: 1024 }), []);
  assert.deepEqual(detectEscalations(before, { ...before, maxResponseBodyBytes: 20 * 1024 * 1024 }), ['maxResponseBodyBytes increased']);
});

test('plugin provider hints need an explicit yes; declining leaves the optional field empty', async () => {
  const { configPath, cfgDir } = tmpCfg();
  fs.mkdirSync(cfgDir, { mode: 0o700 });
  fs.writeFileSync(configPath, JSON.stringify({ providers: { '1password': { account: 'mine.1password.com' } }, bindings: {}, secrets: {} }), { mode: 0o600 });
  const frag = writeFragment(cfgDir + '-f', baseFragment({ gh: GH }, { providerHints: { '1password': { account: 'plugin.1password.com' } } }));
  // continue, decline suggested account, leave account empty, vault, item, write
  const { prompter } = await setup({ fragmentPath: frag, userConfigPath: configPath }, ['y', 'n', '', 'V', 'I', 'y']);
  assert.ok(prompter.asked.some((q) => /plugin-suggested .*plugin\.1password\.com/.test(q)));
  assert.deepEqual(JSON.parse(fs.readFileSync(configPath)).secrets.gh, { provider: '1password', ref: { vault: 'V', itemId: 'I' } });
});

test('remap after a credential change keeps the user ttlSeconds', async () => {
  const { configPath, cfgDir } = tmpCfg();
  const v1 = writeFragment(cfgDir + '-f', baseFragment(), 'v1.json');
  await setup({ fragmentPath: v1, userConfigPath: configPath }, ['y', 'a.1password.com', 'V', 'I', 'y']);
  const cfg = JSON.parse(fs.readFileSync(configPath));
  cfg.secrets.gh.ttlSeconds = 900;
  fs.writeFileSync(configPath, JSON.stringify(cfg));
  const v2 = writeFragment(cfgDir + '-f', baseFragment({ gh: { ...GH, origin: 'https://api2.github.com' } }), 'v2.json');
  await setup({ fragmentPath: v2, userConfigPath: configPath }, ['y', 'n', 'a.1password.com', 'V', 'I2', 'y']);
  const after = JSON.parse(fs.readFileSync(configPath)).secrets.gh;
  assert.equal(after.ttlSeconds, 900);
  assert.equal(after.ref.itemId, 'I2');
});

test('invalid base config and a non-hardened sap beside a Hardened install fail before any prompt', async () => {
  const { configPath, cfgDir, base } = tmpCfg();
  const frag = writeFragment(cfgDir + '-f', baseFragment());
  const marker = path.join(base, 'hardened.json');
  fs.writeFileSync(marker, '{}');
  await assert.rejects(setup({ fragmentPath: frag, userConfigPath: configPath, defaultHardenedMarkerPath: marker }, []), { code: 'hardened_profile_detected' });
  assert.equal(fs.existsSync(configPath), false);

  fs.mkdirSync(cfgDir, { mode: 0o700 });
  const bad = JSON.stringify({ providers: { '1password': { account: 'a.1password.com' } }, bindings: {}, secrets: null });
  fs.writeFileSync(configPath, bad, { mode: 0o600 });
  await assert.rejects(setup({ fragmentPath: frag, userConfigPath: configPath }, []), { code: 'invalid_config' });
  assert.equal(fs.readFileSync(configPath, 'utf8'), bad);
});
