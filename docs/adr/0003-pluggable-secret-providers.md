# ADR 0003: Pluggable Secret Provider Abstraction

- **Status:** Accepted (Implemented in `v0.1.2`)
- **Date:** 2026-11-28
- **Supersedes (in part):** `ADR-0001` §3 & `ADR-0002` §4 (`hosts.json` top-level `op` and flat binding `account`/`vault`/`itemId` fields)
- **Superseded in part by:** `ADR-0009` (`v0.6.0`): per-binding `secret`/`secretTtlSeconds` moved to the provider-neutral top-level `secrets.<id> = { provider?, ttlSeconds?, ref }` section; provider resolution, origin binding, and singleflight rules below are unchanged.

## Context and Problem Statement
Through `v0.1.1`, `skill-auth-proxy` (`sap`) kept its daemon transport, routing, forwarding, and byte-scrubbing core provider-agnostic, while hardcoding 1Password (`op`) in three places:
1. **`hosts.json` schema (`src/proxy/router.mjs`):** Top-level `op.account` and flat per-binding `account`, `vault`, and `itemId` fields.
2. **Secret resolution (`src/proxy/vault.mjs`):** Direct `op item get` execution, 1Password JSON field parsing, and 1Password-specific error messages.
3. **Diagnostics (`bin/sap`):** Unconditional `resolveSystemBinary('op')` check in `sap doctor`.

Upcoming roadmap milestones (`v0.2` vault linting & pre-prompt notifications, `v0.4` OAuth refresh-token persistence, `v0.5` Hardened Profile `strictRoot` binary checks) would deepen this 1Password coupling unless a clean provider boundary is introduced first.

An independent Pro-tier (Gemini 4 Carbon) architectural and security review evaluated this design against **Lightweight**, **Security**, and **Convenience**, catching key edge cases—including provider-echoed origin bypasses, empty `sap_allowed_origin` fallback traps, userinfo in fallback URLs, lock-key collision/timeout unwinding, `null ??` config fallbacks, prototype keys, and `op` error argv leakage—all of which are incorporated below.

## Decision Drivers
* **Lightweight:** Zero npm runtime dependencies, closed static built-in provider modules, and a strictly read-only provider interface in `v0.1.2` (with `1password` as the sole built-in provider for now).
* **Security:** Preserve 100% of `ADR-0001` and `ADR-0002` invariants: no dynamic `import()` or user-supplied shell commands, centralized unconditional vault-carried origin verification, strict `ALLOWED_ENV_KEYS`, `resolveSystemBinary()` verification (with `strictRoot` plumbing for `v0.5`), and centralized singleflight + timeout management.
* **Convenience:** Follow `ADR-0002`'s clean-break precedent with explicit, fail-closed `v0.1.1 -> v0.1.2` migration errors while keeping single-provider configs boilerplate-free.

## Decision Outcome

### 1. Clean-Break `hosts.json` Schema & Unambiguous Provider Defaulting
```json
{
  "providers": {
    "1password": {
      "account": "my.1password.com"
    }
  },
  "bindings": {
    "github-personal": {
      "origin": "https://api.github.com",
      "secret": {
        "vault": "Private",
        "itemId": "GitHub-PAT"
      },
      "secretTtlSeconds": 600,
      "auth": {
        "type": "bearer",
        "field": "token"
      },
      "policy": {
        "allow": [
          { "methods": ["GET"], "paths": ["/user", "/user/repos", "/repos/*/**"] }
        ],
        "deny": ["/gists/**"]
      }
    }
  }
}
```
* **`providers` object (required, non-empty):** Every key must be an own property of the closed built-in `PROVIDERS` registry (`Object.create(null)`). Unknown provider IDs and prototype keys (`__proto__`, `constructor`, `toString`) fail closed at config load. Each provider validates its own block and rejects unknown keys. For `1password`, `providers.1password: {}` is valid when every `1password` binding specifies `secret.account`.
* **Per-binding `secret` object (required):**
  - If `secret.provider !== undefined`: must be a non-empty string present in both `PROVIDERS` and `hosts.json`'s `providers` block (never silently falling back on `""` or `null`).
  - If `secret.provider === undefined`: resolves unambiguously to the sole configured provider when `Object.keys(providers).length === 1`; **fails closed** when `> 1` providers are configured (consistent with `ADR-0002`'s rejection of silent defaults and JSON key-order ambiguity).
  - Provider-specific config validation (`validateSecretConfig`) strictly rejects unknown keys and checks `!== undefined` before applying provider-level defaults (preventing `null ??` silent fallback).
  - `binding.auth` is validated before `binding.secret`, and `{ auth: normalizedAuth }` is passed as an optional context argument to `validateSecretConfig()` so future single-secret or OAuth providers can validate compatibility at config load.
* **Fail-Closed `v0.1.1 -> v0.1.2` Migration Guards:** `validateHostsConfig()` explicitly rejects top-level `op`, flat `bindings.<id>.(vault|itemId|account)` (both with and without top-level `op`), and misplaced `bindings.<id>.provider` with actionable migration messages, while retaining `v0.1 -> v0.1.1` guards (`routeSources`, `basePath`, `ceiling`, `default`).

### 2. Closed Static Provider Registry & Contract (`src/proxy/providers/`)
* `src/proxy/providers/index.mjs` exports a frozen `Object.create(null)` registry (`PROVIDERS`) containing built-in adapters (`1password` in `v0.1.2`). Dynamic module paths and user-defined commands in `hosts.json` are forbidden.
* Each provider exports a frozen object:
  - `id`: canonical provider string (`'1password'`)
  - `mayPromptUser`: boolean hint for `v0.2` pre-prompt notifications (`true` for `1password`)
  - `validateProviderConfig(rawCfg, label)`: validates `providers.<id>`, rejects unknown keys, returns frozen normalized config
  - `validateSecretConfig(rawSecret, providerCfg, label, context)`: validates `bindings.<id>.secret`, rejects unknown keys, returns frozen normalized config including `provider: id`
  - `doctorCheck(providerCfg, opts)`: throws `Error` on failure; returns non-sensitive detail (e.g., `{ binary }`, never `account`) on success; forwards `{ strictRoot }` to `resolveSystemBinary()`
  - `getLockKeys(secretCfg)`: returns provider-local `{ authKey: string | null, itemKey: string }`; `itemKey` MUST include every field of `secretCfg` that affects `fetchItem()` output; `authKey: null` skips auth-queue serialization for non-prompting providers
  - `fetchItem(secretCfg, { executor, signal, strictRoot })`: fetches and returns a normalized `VaultItem`
  - `originRemediation(binding)` (optional): provider-specific remediation string for `origin_mismatch` errors

### 3. Centralized Security Boundary & `VaultItem` Invariants (`src/proxy/vault.mjs`)
* **Normalized `VaultItem`:** `{ explicitOriginValues: string[], fallbackUrls: string[], fields: Array<{ id?: string, label?: string, value: string }> }`.
* **Normative Origin-Metadata Invariant:** `explicitOriginValues` and `fallbackUrls` MUST be extracted exclusively from **stored backend item metadata**, never echoed from `binding.origin` or `secretCfg`.
* **No Silent Fallback on Empty `sap_allowed_origin`:** `1password.mjs` unconditionally pushes `typeof f.value === 'string' ? f.value : ''` for every field labeled `sap_allowed_origin` (never filtering out missing/null/empty values). `verifyVaultItemOrigin()` remains centralized and unconditional in `vault.mjs`, and `parseCanonicalHttpsOrigin()` unconditionally rejects userinfo (`u.username || u.password`) even on `fallbackUrls` (`allowPath: true`).
* **Ambiguous Field Rejection:** `extractFieldValue()` fails closed with `502 ambiguous_field` when more than one field matches `fieldName` (preventing silent shadowing across sections).
* **Centralized Lock Namespacing & Timeout:** `vault.mjs` centrally prepends `${providerId}\0` to `authKey` and `itemKey` (preventing cross-provider collisions), performs provider lookup and `getLockKeys()` before incrementing `pendingLocks`, and enforces a centralized 45s `AbortController` timeout around `provider.fetchItem()` so singleflight locks and idle auto-shutdown always unwind cleanly.
* **Sanitized Provider Errors:** When `op` fails with empty `stderr` (e.g., timeout or signal kill), `1password.mjs` synthesizes a safe error summary instead of falling back to Node's `err.message`, preventing `vault`/`itemId`/`account` CLI arguments from leaking into HTTP 502 responses.
* **Allowlist Environment & Hardened Profile:** `ALLOWED_ENV_KEYS` remains unchanged; future providers must not weaken it. `createVaultResolver({ strictRoot })` forwards `strictRoot` to `provider.fetchItem()` for `v0.5` Hardened Profile compliance.

### 4. CLI Diagnostics & Observability
* **`sap doctor` (`bin/sap`):** Runs `node_binary`, `socket_path`, `hosts_permissions`, and `config_schema` independently; if `config_schema` succeeds, runs `provider_<id>` checks via `provider.doctorCheck(cfg)` for every configured provider (no hardcoded `op_binary` check).
* **`GET /__health` & `sap doctor`:** Report `{ id, origin, provider }` per binding (never leaking `vault`, `itemId`, or `account`).
