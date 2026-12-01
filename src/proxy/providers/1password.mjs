import { execFile, execFileSync } from 'node:child_process';
import { buildCleanEnv, CONTROL_RE, resolveSystemBinary } from '../../shared/runtime.mjs';
import { compareSemver, parseSemver } from '../../shared/version.mjs';
import { VaultError } from '../vault-error.mjs';

const OP_BIN = 'op';
const OP_TIMEOUT_MS = 45_000;
const MIN_OP_WRITE_VERSION = '2.23.0';
const ALLOWED_PROVIDER_KEYS = new Set(['account']);
const ALLOWED_SECRET_KEYS = new Set(['account', 'vault', 'itemId']);

function classifyOpError(err, stderr) {
  if (err.code === 'ABORT_ERR' || err.killed || err.signal === 'SIGTERM') {
    return {
      message: '1Password CLI timed out',
      remediation: 'Unlock 1Password Desktop App and run: sap unlock',
    };
  }
  const lower = typeof stderr === 'string' ? stderr.toLowerCase() : '';
  if (/more than one item|multiple items/.test(lower)) {
    return {
      message: '1Password CLI matched multiple items for the configured identifier',
      remediation: 'Use the unique 1Password item UUID in hosts.json.',
    };
  }
  if (/isn't an item|item .*not found/.test(lower)) {
    return {
      message: '1Password item not found in configured vault',
      remediation: 'Verify the configured 1Password itemId and vault in hosts.json.',
    };
  }
  if (/isn't a vault|vault .*not found/.test(lower)) {
    return {
      message: '1Password vault not found',
      remediation: 'Verify the configured 1Password vault in hosts.json.',
    };
  }
  if (/isn't an account|account .*not found|no account|shorthand/.test(lower)) {
    return {
      message: '1Password account not found',
      remediation: 'Verify the configured 1Password account in hosts.json.',
    };
  }
  if (/not (?:currently )?signed in|sign in|no active session|session expired|account is not signed in/.test(lower)) {
    return {
      message: '1Password CLI is not signed in',
      remediation: 'Unlock 1Password Desktop App or sign in, then run: sap unlock',
    };
  }
  if (/desktop app|could not connect|biometric|authorization|cancelled|canceled|denied|touch id/.test(lower)) {
    return {
      message: '1Password Desktop App authorization failed or was cancelled',
      remediation: 'Unlock 1Password Desktop App and approve the prompt, then run: sap unlock',
    };
  }
  return {
    message: `1Password CLI failed (code ${err.code ?? 'unknown'})`,
    remediation: 'Unlock 1Password Desktop App and run: sap unlock',
  };
}

function assertPlainObject(val, label) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`${label} must be an object`);
  }
}

function assertNoUnknownKeys(obj, allowed, label) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`${label} contains unknown key "${key}"`);
    }
  }
}

function assertSafeOpArg(val, label) {
  if (typeof val !== 'string' || !val || val.startsWith('-') || CONTROL_RE.test(val)) {
    throw new Error(`Invalid ${label}: must be non-empty and not start with '-'`);
  }
}

export function defaultOpExecutor(
  args,
  { signal, strictRoot = false, stdin = null, execFileImpl = execFile, resolveBinaryImpl = resolveSystemBinary } = {},
) {
  return new Promise((resolve, reject) => {
    let opBin;
    try {
      opBin = resolveBinaryImpl(OP_BIN, { strictRoot });
    } catch (err) {
      return reject(
        new VaultError(
          'op_not_found',
          err.message,
          502,
          'Install 1Password CLI (op) in /opt/homebrew/bin or /usr/local/bin.',
        ),
      );
    }

    const child = execFileImpl(
      opBin,
      args,
      { env: buildCleanEnv(), timeout: OP_TIMEOUT_MS, maxBuffer: 1024 * 1024, signal },
      (err, stdout, stderr) => {
        if (err) {
          const { message, remediation } = classifyOpError(err, stderr);
          return reject(new VaultError('op_failed', message, 502, remediation));
        }
        try {
          resolve(JSON.parse(stdout));
        } catch {
          reject(new VaultError('op_invalid_json', '1Password CLI returned invalid JSON', 502));
        }
      },
    );

    if (stdin !== null && stdin !== undefined && child?.stdin) {
      // Ignore EPIPE if op exits early before consuming the stdin JSON payload.
      child.stdin.on('error', () => {});
      child.stdin.end(stdin);
    }
  });
}

export function normalizeOpItem(rawItem) {
  if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
    throw new VaultError('op_invalid_json', '1Password CLI returned malformed item payload', 502);
  }
  const rawFields = Array.isArray(rawItem.fields) ? rawItem.fields : [];
  const explicitOriginValues = [];
  const fields = [];
  let writeSafety = Array.isArray(rawItem.files) && rawItem.files.length > 0
    ? {
        ok: false,
        code: 'op_unsafe_item_template',
        reason: '1Password item contains file attachments that cannot be safely updated via JSON template',
      }
    : { ok: true };

  for (const f of rawFields) {
    if (!f || typeof f !== 'object') continue;
    const fType = typeof f.type === 'string' ? f.type.toUpperCase() : '';
    if (writeSafety.ok && (fType === 'PASSKEY' || fType === 'UNKNOWN')) {
      writeSafety = {
        ok: false,
        code: 'op_unsafe_item_template',
        reason: `1Password item contains unsupported ${fType} field that cannot be safely updated via JSON template`,
      };
    }
    if (writeSafety.ok && f.value === '[concealed]') {
      writeSafety = {
        ok: false,
        code: 'op_concealed_field',
        reason: `1Password item contains unrevealed "[concealed]" field "${f.label || f.id || 'unknown'}"`,
      };
    }
    if (f.label === 'sap_allowed_origin') {
      // Unconditionally preserve presence (even when .value is missing/null/empty) so vault.mjs fails closed.
      explicitOriginValues.push(typeof f.value === 'string' ? f.value : '');
      continue;
    }
    fields.push({
      id: typeof f.id === 'string' ? f.id : undefined,
      label: typeof f.label === 'string' ? f.label : undefined,
      value: typeof f.value === 'string' ? f.value : '',
    });
  }

  const rawUrls = Array.isArray(rawItem.urls) ? rawItem.urls : [];
  const fallbackUrls = [];
  for (const u of rawUrls) {
    if (u && typeof u.href === 'string') fallbackUrls.push(u.href);
  }

  return { explicitOriginValues, fallbackUrls, fields, writeSafety };
}

export const onePasswordProvider = Object.freeze({
  id: '1password',
  mayPromptUser: true,

  // Static, I/O-free descriptor consumed by `sap setup` (ADR-0009 §3). Keys must match validateSecretConfig().
  setup: Object.freeze({
    itemLabel: '1Password item',
    fields: Object.freeze([
      Object.freeze({ key: 'account', label: '1Password account (sign-in address or ID)', required: false, hintable: true, reusable: true }),
      Object.freeze({ key: 'vault', label: 'Vault name or ID', required: true, hintable: false, reusable: true }),
      Object.freeze({ key: 'itemId', label: 'Item name or ID', required: true, hintable: false }),
    ]),
  }),

  validateProviderConfig(rawCfg, label = 'providers.1password') {
    assertPlainObject(rawCfg, label);
    assertNoUnknownKeys(rawCfg, ALLOWED_PROVIDER_KEYS, label);
    if (rawCfg.account !== undefined) {
      assertSafeOpArg(rawCfg.account, `${label}.account`);
      return Object.freeze({ account: rawCfg.account });
    }
    return Object.freeze({});
  },

  validateSecretConfig(rawSecret, providerCfg, label = 'secret', _context = {}) {
    assertPlainObject(rawSecret, label);
    assertNoUnknownKeys(rawSecret, ALLOWED_SECRET_KEYS, label);
    const account = rawSecret.account !== undefined ? rawSecret.account : providerCfg.account;
    assertSafeOpArg(account, `${label}.account`);
    assertSafeOpArg(rawSecret.vault, `${label}.vault`);
    assertSafeOpArg(rawSecret.itemId, `${label}.itemId`);
    return Object.freeze({
      provider: '1password',
      account,
      vault: rawSecret.vault,
      itemId: rawSecret.itemId,
    });
  },

  doctorCheck(_providerCfg, opts = {}) {
    const {
      requiresWrite = false,
      strictRoot = false,
      expectedRootUid = 0,
      resolveBinaryImpl = resolveSystemBinary,
      execFileSyncImpl = execFileSync,
    } = opts;
    const binary = resolveBinaryImpl(OP_BIN, { strictRoot, expectedRootUid });
    if (!requiresWrite) return { binary };

    const rawOutput = execFileSyncImpl(binary, ['--version'], {
      env: buildCleanEnv(),
      encoding: 'utf8',
      timeout: 2_000,
    });
    const match = typeof rawOutput === 'string' ? rawOutput.trim().match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/) : null;
    const version = match?.[1] ?? '';
    if (!parseSemver(version) || compareSemver(version, MIN_OP_WRITE_VERSION) < 0) {
      throw new Error(
        `1Password CLI ${binary} is v${version || 'unknown'}; OAuth writeItem requires op >= ${MIN_OP_WRITE_VERSION}`,
      );
    }
    return { binary, version };
  },

  getLockKeys(secretCfg) {
    return {
      authKey: secretCfg.account,
      itemKey: `${secretCfg.account}\0${secretCfg.vault}\0${secretCfg.itemId}`,
    };
  },

  async fetchItem(secretCfg, { executor = defaultOpExecutor, signal, strictRoot = false } = {}) {
    const args = [
      'item', 'get', secretCfg.itemId,
      '--vault', secretCfg.vault,
      '--account', secretCfg.account,
      '--format', 'json',
      '--reveal',
    ];
    const rawItem = await executor(args, { secret: secretCfg, signal, strictRoot });
    return normalizeOpItem(rawItem);
  },

  async writeItem(secretCfg, patch, { verifyBeforeWrite, executor = defaultOpExecutor, signal, strictRoot = false } = {}) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch) || !patch.fields || typeof patch.fields !== 'object' || Array.isArray(patch.fields)) {
      throw new VaultError('vault_error', 'writeItem patch must include a fields object', 502);
    }
    const patchEntries = Object.entries(patch.fields);
    if (patchEntries.length === 0) {
      throw new VaultError('vault_error', 'writeItem patch.fields must be non-empty', 502);
    }
    for (const [fieldName, value] of patchEntries) {
      if (fieldName === 'sap_allowed_origin') {
        throw new VaultError('vault_forbidden_field', 'Cannot modify reserved field "sap_allowed_origin"', 502);
      }
      if (typeof value !== 'string') {
        throw new VaultError('vault_error', `writeItem field "${fieldName}" value must be a string`, 502);
      }
    }

    const getArgs = [
      'item', 'get', secretCfg.itemId,
      '--vault', secretCfg.vault,
      '--account', secretCfg.account,
      '--format', 'json',
      '--reveal',
    ];
    const rawItem = await executor(getArgs, { secret: secretCfg, signal, strictRoot });
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      throw new VaultError('op_invalid_json', '1Password CLI returned malformed item payload', 502);
    }
    try {
      assertSafeOpArg(rawItem.id, 'rawItem.id');
    } catch {
      throw new VaultError('op_invalid_json', '1Password CLI item payload missing valid id', 502);
    }

    const normalized = normalizeOpItem(rawItem);
    if (typeof verifyBeforeWrite === 'function') {
      verifyBeforeWrite(normalized);
    }
    if (!normalized.writeSafety.ok) {
      throw new VaultError(
        normalized.writeSafety.code,
        normalized.writeSafety.reason,
        502,
        'Use a dedicated 1Password API Credential or Password item without passkeys or file attachments.',
      );
    }

    const rawFields = Array.isArray(rawItem.fields) ? rawItem.fields : [];
    const nextFields = rawFields.map((f) => (f && typeof f === 'object' ? { ...f } : f));
    for (const [fieldName, value] of patchEntries) {
      const matchIndices = [];
      for (let i = 0; i < nextFields.length; i++) {
        const f = nextFields[i];
        if (f && typeof f === 'object' && (f.label === fieldName || f.id === fieldName)) {
          matchIndices.push(i);
        }
      }
      if (matchIndices.some((idx) => nextFields[idx].id === 'sap_allowed_origin' || nextFields[idx].label === 'sap_allowed_origin')) {
        throw new VaultError('vault_forbidden_field', 'Cannot modify reserved field "sap_allowed_origin"', 502);
      }
      if (matchIndices.length > 1) {
        throw new VaultError('ambiguous_field', `Multiple fields match "${fieldName}" in vault item`, 502);
      }
      if (matchIndices.length === 1) {
        const existing = nextFields[matchIndices[0]];
        nextFields[matchIndices[0]] = {
          ...existing,
          value,
          ...(!existing.purpose ? { type: 'CONCEALED' } : {}),
        };
      } else {
        nextFields.push({
          id: fieldName,
          label: fieldName,
          type: 'CONCEALED',
          value,
        });
      }
    }

    const jsonBuf = Buffer.from(JSON.stringify({ ...rawItem, fields: nextFields }), 'utf8');
    // Pin immutable rawItem.id UUID (never mutable title) and pass JSON solely via stdin pipe.
    const editArgs = [
      'item', 'edit', rawItem.id,
      '--vault', secretCfg.vault,
      '--account', secretCfg.account,
      '--format', 'json',
    ];
    const editedRaw = await executor(editArgs, { secret: secretCfg, stdin: jsonBuf, signal, strictRoot });
    return normalizeOpItem(editedRaw);
  },

  originRemediation(binding, requiredOrigins = [binding.origin]) {
    const origins = Array.isArray(requiredOrigins) && requiredOrigins.length > 0 ? requiredOrigins : [binding.origin];
    return `Set custom field sap_allowed_origin="${origins.join(', ')}" on the 1Password item.`;
  },
});
