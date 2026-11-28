import { execFile } from 'node:child_process';
import { buildCleanEnv, CONTROL_RE, resolveSystemBinary } from '../../shared/runtime.mjs';
import { VaultError } from '../vault-error.mjs';

const OP_BIN = 'op';
const OP_TIMEOUT_MS = 45_000;
const ALLOWED_PROVIDER_KEYS = new Set(['account']);
const ALLOWED_SECRET_KEYS = new Set(['provider', 'account', 'vault', 'itemId']);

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
  { signal, strictRoot = false, execFileImpl = execFile, resolveBinaryImpl = resolveSystemBinary } = {},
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

    execFileImpl(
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
  });
}

export function normalizeOpItem(rawItem) {
  if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
    throw new VaultError('op_invalid_json', '1Password CLI returned malformed item payload', 502);
  }
  const rawFields = Array.isArray(rawItem.fields) ? rawItem.fields : [];
  const explicitOriginValues = [];
  const fields = [];

  for (const f of rawFields) {
    if (!f || typeof f !== 'object') continue;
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

  return { explicitOriginValues, fallbackUrls, fields };
}

export const onePasswordProvider = Object.freeze({
  id: '1password',
  mayPromptUser: true,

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
    const binary = resolveSystemBinary(OP_BIN, opts);
    return { binary };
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

  originRemediation(binding) {
    return `Set custom field sap_allowed_origin="${binding.origin}" on the 1Password item.`;
  },
});
