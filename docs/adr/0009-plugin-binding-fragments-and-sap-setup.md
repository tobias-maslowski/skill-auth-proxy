# ADR 0009: Plugin Binding Fragments, Provider-Neutral Secret Mappings, & `sap setup`

- **Status:** Accepted (Implemented in `v0.6.0`)
- **Date:** 2026-11-30
- **Builds On:** `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0004` (Embeddable Single-File Distribution), `ADR-0005` (Write Confirmation & Vault Diagnostics), `ADR-0007` (OAuth 2.1 + PKCE & Device Grant), `ADR-0008` (Hardened Profile & Cookie Sessions)
- **Supersedes (in part):** `ADR-0003` §1 (inline `bindings.<id>.secret` and binding-level `secretTtlSeconds`), `docs/EMBEDDING.md` §4 (manual `hosts.json` merge)

## Context and Problem Statement
Through `v0.5.0`, each `hosts.json` binding mixes two owners:

| Binding content | Owner | Same for every user? |
| :--- | :--- | :--- |
| `origin`, `auth`, `policy` (incl. GraphQL, redirects, `confirm`), body caps, OAuth client, cookie login | Consumer-plugin author | Yes |
| `secret` (`provider`, `account`, `vault`, `itemId`), `secretTtlSeconds` | Individual user | No |

Consumer plugins therefore ship an `AUTH.md` that asks every user to hand-merge JSON (`docs/EMBEDDING.md` §4) with hard-coded vault coordinates the user must then edit. Every plugin upgrade that tightens or widens `policy` requires another manual merge, which is error-prone and gives the user no reviewable diff of what changed.

The goal is: **plugins ship and update their bindings without the user hand-editing JSON, user-specific secret mappings survive upgrades, and every policy change is explicitly reviewed by a human.**

## Decision Drivers
* **Security:** Preserve every `ADR-0001`–`ADR-0008` invariant, in particular unconditional vault-carried origin verification (incl. OAuth endpoint origins), the closed provider registry, fail-closed unknown keys, and the Hardened Profile's single root-owned, Seatbelt-read-denied config file. A prompt-injected agent must never be the party that installs or widens a policy.
* **Provider neutrality:** User mappings must not be 1Password-shaped; any future `ADR-0003` provider must fit without schema changes.
* **Lightweight:** No new runtime files read by the daemon, no new runtime dependencies, no discovery of config from plugin directories (`ADR-0002`).
* **Clean break accepted:** There are no external users yet; compatibility with `<= v0.5.x` configs and vendored bundles is explicitly **not** required.

## Considered Options
1. **`hosts.d/<plugin>.json` fragments + separate `secrets.json`, assembled by the daemon at startup.** Rejected: the Seatbelt profile read-denies only the literal `hosts.json` path (`src/cli/hardened-templates.mjs`), so new files would be readable by sandboxed agents; the installer, `hardened.json`, LaunchAgent `--config`, `configHash` drift detection, and `doctor` are all single-file; multi-file updates cannot be made atomic.
2. **Vault-carried `sap_binding` field (provider discovers the item).** Rejected: requires `op item list`-style enumeration across accounts/vaults (prompt storms, slow cold start), enables shadowing in shared vaults, and does not generalise to all providers.
3. **One file, mappings under `providers.<id>.items`.** Rejected: still a manual merge and couples binding selection to provider configuration.
4. **Unchanged `hosts.json` schema + setup-only state file.** Viable only if old-bundle compatibility were mandatory; unnecessary under a clean break and leaves the per-user mapping interleaved with plugin policy.
5. **One `hosts.json` with owner-separated sections, written only by a built-in, human-run `sap setup` (chosen).**

## Decision Outcome

### 1. `hosts.json` Schema (Clean Break)
The daemon keeps reading exactly **one** file (`~/.config/skill-auth-proxy/hosts.json` in Standard Profile; root-owned `/usr/local/etc/skill-auth-proxy/hosts.json` in Hardened Profile). Allowed top-level keys become `providers`, `notifications`, `bindings`, `secrets`, `plugins` (plus `tls`, added in `v0.8.0`); unknown keys still fail closed.

```json
{
  "providers": { "1password": {} },
  "notifications": true,
  "bindings": {
    "acme-github": {
      "origin": "https://api.github.com",
      "auth": { "type": "bearer", "field": "token" },
      "policy": { "allow": [{ "methods": ["GET"], "paths": ["/user", "/repos/acme/**"] }] }
    }
  },
  "secrets": {
    "acme-github": {
      "provider": "1password",
      "ttlSeconds": 600,
      "ref": { "account": "acme.1password.com", "vault": "Private", "itemId": "GitHub-PAT" }
    }
  },
  "plugins": {
    "acme": { "bindings": { "acme-github": "acme-github" } }
  }
}
```

* **`bindings.<id>`:** `origin`, `auth`, `policy`, `maxRequestBodyBytes`, `maxResponseBodyBytes`. Inline `secret` and `secretTtlSeconds` are **rejected** with an actionable migration message (same pattern as the `v0.1.1 -> v0.1.2` guards).
* **`secrets.<id>` (provider-neutral envelope):**
  - `provider` (optional): resolved exactly as in `ADR-0003` §1 (must exist in `PROVIDERS` and `providers`; defaults only when exactly one provider is configured; fails closed otherwise).
  - `ttlSeconds` (optional): validated by `config.mjs` with the same bounds and semantics as the former `secretTtlSeconds` (including the cookie-session TTL ceiling).
  - `ref` (required object): passed **verbatim** to `provider.validateSecretConfig(ref, providerCfg, label, { auth })`. `config.mjs` never inspects provider-specific keys, so a provider can never see or collide with envelope keys. For `1password`, `ref` is today's `{ account?, vault, itemId }`.
  - Unknown envelope keys fail closed.
* **Join rules (load time):** every binding MUST have a `secrets.<id>` (fail closed: `secret_mapping_missing`). A `secrets.<id>` without a binding is still schema-validated but only produces a startup warning and a `doctor` warning (`secret_mapping_orphaned`); it is never attached to anything.
* **`plugins.<pluginId>`:** `{ bindings: { "<installedBindingId>": "<fragmentBindingId>" } }`. Pure setup bookkeeping (ownership for upgrade/removal), not a trust store. Every listed installed ID must exist in `bindings`; a binding may belong to at most one plugin. Bindings not listed in any plugin are personal bindings, edited by hand.
* **Runtime shape unchanged:** `validateHostsConfig()` normalizes the join back into the existing internal binding object (`secret`, `secretTtlSeconds`), so router, vault, OAuth, and cookie modules are untouched.

### 2. Plugin Fragment Format
Consumer plugins ship a fragment inside their package (e.g., `auth/acme.sap.json`). `sap` never reads it except when a human passes its path to `sap setup`.

```json
{
  "fragmentVersion": 1,
  "plugin": "acme",
  "bindings": {
    "acme-github": {
      "origin": "https://api.github.com",
      "auth": { "type": "bearer", "field": "token" },
      "policy": { "allow": [{ "methods": ["GET"], "paths": ["/user", "/repos/acme/**"] }] }
    }
  },
  "hints": { "acme-github": "Create a fine-grained token with read-only repository access." },
  "providerHints": { "1password": { "account": "acme.1password.com" } }
}
```

* Strict schema: unknown keys rejected; `plugin` and binding IDs match `BINDING_ID_RE`; `fragmentVersion === 1`; bindings use the binding schema of §1 and MUST NOT contain `secret`, `secretTtlSeconds`, or `ttlSeconds`; `hints` keys must name fragment bindings; bounded file size (`256 KiB`), binding count, and hint length.
* `providerHints.<providerId>` may only contain keys declared in that provider's `setup.fields` with `hintable: true`; hints for providers not in `PROVIDERS` are rejected. Hints also apply when the provider is first configured by this setup run (bootstrap), but each hinted value is **suggested, never pre-filled**: `sap setup` asks an explicit `[y/N]` per value, and declining leaves the field empty for the user to fill or omit.
* Read once via `O_RDONLY | O_NOFOLLOW`, regular file only, JSON parsed with prototype keys (`__proto__`, `constructor`, `prototype`) rejected.

### 3. Provider Contract Extension (`ADR-0003` §2)
Each provider adds a static, frozen, I/O-free `setup` descriptor; all terminal I/O stays in `sap setup`:

```js
setup: Object.freeze({
  itemLabel: '1Password item',
  fields: Object.freeze([
    { key: 'account', label: '1Password account (sign-in address)', required: false, hintable: true },
    { key: 'vault', label: 'Vault name or ID', required: true, hintable: false },
    { key: 'itemId', label: 'Item name or ID', required: true, hintable: false },
  ]),
})
```

The collected values form `ref` and are validated with the existing `validateSecretConfig()`. For `auth.type: "oauth"`, `sap setup` offers only providers with `writeItem` (matching the existing load-time check).

### 4. `sap setup` (Built-In, Human-Run)
```
sap setup <path/to/fragment.json> [--as <bindingId>]
sap setup --remove <pluginId>
```

1. **Human-only guard:** requires `process.stdin.isTTY && process.stderr.isTTY`; no `--yes`/`--force`. This prevents *accidental* non-interactive agent use; it is **not** a security boundary against a same-UID agent (see §7).
2. **Base & bootstrap:** always edits the **user** file `~/.config/skill-auth-proxy/hosts.json` (never the Hardened `defaults.configPath`). If absent, creates the directory (`0700`) and file (`0600`) with the selected provider's `providers.<id>: {}`. In Hardened Profile the base is the active root-owned config (see §6).
3. **Validate fragment** (§2) and compute the candidate:
   - *New plugin:* fragment bindings are added; an installed-ID collision with any existing binding fails closed (no adoption of personal bindings in `v0.6`).
   - *Upgrade* (`plugins.<pluginId>` exists): bindings are replaced by fragment content via the recorded ID map; `secrets.<id>` is preserved; bindings absent from the new fragment are shown as removals.
   - `--as <bindingId>` installs a second instance; allowed only when the fragment contains exactly one binding, recorded in `plugins.<pluginId>.bindings`.
4. **Collect mappings** for every new binding using the provider's `setup.fields`, with `providerHints` offered only through the explicit per-value acceptance of §2. Existing mappings are reused unless a **credential-use change** is detected: `origin`, `auth` (type, fields, OAuth endpoints/`clientId`/scopes/issuer, cookie `login` target and fields). Credential-use changes require explicit remap confirmation; OAuth changes additionally require a fresh `sap login <id>` before use; this is enforced at runtime: stored token bundles carry `cfg`, a SHA-256 of the issuing OAuth parameters (`clientId`, authorization/token/device endpoints, `issuer`, `scopes`, `clientSecretField`, `tokenEndpointAuthMethod`; not the binding origin or `tokenField`, so bindings sharing a token slot stay compatible), and a missing or different `cfg` fails with `auth_required` before any use or refresh. The stamp is attached when tokens are obtained (login or refresh) and travels with the bundle, so a pending rotation flushed through another binding on the same token slot keeps its original `cfg`.
5. **Full validation:** the complete candidate is run through `validateHostsConfig()` **after** mappings are collected and **before** approval.
6. **Review & approve:** render a stable semantic view (new) or before/after diff (upgrade) of every security-relevant field: origins, methods/paths, `deny`, `allowHeaders`, `allowQueryParams` (absent vs. empty), GraphQL (operations, trusted documents, mutations), `redirects`, `confirm`, body caps, OAuth endpoints/client/scopes, cookie `login` (`url`, `extraParams`, `headers`, `requiredCookies`), and vault fields read/written. Escalations (new write methods, removed `deny`, any change to a `confirm` rule, compared as a whole (mode, TTL, methods, paths), new origins/endpoints, newly written vault fields, removed allowlists) are highlighted; new bindings sharing an origin with an existing binding are flagged (unqualified calls will `409 ambiguous_binding`). All fragment-sourced text is stripped of C0/C1/ANSI/Unicode formatting controls before display and in errors.
7. **Commit (all-or-nothing):** `acquireLock()` (atomic `mkdir`, never `flock`); verify the config dir/file with the existing private-path checks; re-read the base and abort if its hash changed since step 2; write an `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` temp file in the same directory (looping until every byte is written, and unlinking it on any failure); `fsync` file; `rename`; `fsync` directory. The current base is also validated before any prompt. Cancel at any step leaves the file unchanged. The validated raw candidate is persisted, never runtime-normalized objects.
8. **Item instructions & next steps:** per binding, print the provider's `itemLabel`, the fields `auth` will read/write, and **one** `sap_allowed_origin` value listing every origin from `getRequiredOriginsForBinding()` (API origin plus OAuth token/device endpoint origins, space-separated); note that the absent-field URL fallback of `ADR-0003` still applies. Then: `sap restart` → confirm `health.configHash` equals the committed hash (written ≠ active) → `sap login <id>` for OAuth bindings → `sap doctor --vault` scoped to the affected IDs. Print the `-b <id>` invocation for `--as` instances.
9. **`--remove <pluginId>`:** shows the bindings, mappings, and plugin record to be removed, then removes all three atomically (no partial removal; removing config never deletes vault items or revokes tokens).

### 5. `sap doctor` & `/__health`
* `doctor` reports `secret_mapping_missing` (load error), `secret_mapping_orphaned` (warning), installed plugins with their binding IDs, and `config_not_active` when the on-disk hash differs from `health.configHash`. `doctor --vault` refuses before calling `/__verify` when the daemon's hash differs or is missing. In the Hardened Profile the remediation is to re-run `sap setup` and use its exact printed command.
* `doctor --vault` refuses to treat a stale daemon as verification of a fresh setup, and refuses **before** calling `/__verify` (no vault unlocks for the old config).
* `/__health` and `doctor` keep reporting only `{ id, origin, provider }` per binding (never `ref` contents).

### 6. Hardened Profile Apply Path
`sap setup` stays unprivileged. When `hardened.json` is present it uses the root-owned `/usr/local/etc/skill-auth-proxy/hosts.json` (readable outside the Seatbelt sandbox) as its base, writes the approved candidate to the user path, and prints the exact, shell-quoted apply command using the absolute hardened binary (plus `--prefix`/`--plist-dir` when non-default), the base hash, and the reviewed candidate hash:

```bash
sudo /usr/local/bin/sap install --hardened --user <targetUser> --config ~/.config/skill-auth-proxy/hosts.json --expect-base <sha256> --expect-config <sha256>
```

`install --hardened` gains `--expect-base <sha256>` and `--expect-config <sha256>` (both require `--config`): it refuses if the candidate's hash differs from the reviewed one (`config_candidate_mismatch`, so a same-UID edit after review cannot be applied) or if the active root config's hash differs (`config_base_mismatch`, preventing a stale user copy from erasing root-side changes). The printed command pins `--user` to the marker's `targetUser`, so running it from another sudo account cannot retarget the install. Every install, including the first one and restarts without `--config`, is serialized by an atomic `mkdir` lock (`<prefix>/etc/skill-auth-proxy/.install.lock`, `install_in_progress` when held), taken only after the symlink/ancestor checks and after the root-owned etc directory chain is created and verified. Under the lock the base hash is re-checked right before the write, and a restart without `--config` re-checks that the root config it read is unchanged (`config_changed`). It then validates the candidate, installs it via the existing atomic root-owned write, restarts the LaunchAgent, and verifies the daemon's `configHash`: if a GUI session exists and the daemon does not report the installed hash within 5 s, the command fails with `config_not_active` (written but not verified active). Without `--config`, `install --hardened` keeps reusing the existing root config (unchanged `v0.5` behaviour). The file layout, Seatbelt profile, plist, and `hardened.json` are unchanged; only the trusted, root-installed `/usr/local/bin/sap` may perform the apply (never a plugin-vendored bundle). A non-hardened `sap setup` refuses with `hardened_profile_detected` when `/usr/local/lib/skill-auth-proxy/hardened.json` exists, so a vendored wrapper cannot silently edit a file the Hardened daemon never reads (installs under a non-default `--prefix` are not detected).

### 7. Threat Model Statement
In Standard Profile, a prompt-injected same-UID agent can still write `hosts.json` directly or fake a TTY; the human-only `sap setup` flow is a process rule that removes the need to *ask* the agent to edit config, not an enforcement boundary. In Hardened Profile, enforcement remains root ownership of the active config plus the Seatbelt read/write denials of `ADR-0008`. Fragments are untrusted input until approved by the human in §4.6.

### 8. Version Skew & Migration
* `SAP_PROTOCOL_VERSION` is unchanged (wire protocol); config compatibility is a separate concern. A `<= v0.5.x` bundle that cold-starts a daemon against a `v0.6` file fails closed on the unknown `secrets`/`plugins` keys with structured `stderr` and `0` stdout bytes. Consumer plugins MUST vendor `>= v0.6.0`.
* `v0.5` files fail closed with a migration message naming each offending `bindings.<id>.secret` / `secretTtlSeconds` and the target `secrets.<id>` shape. No automatic migration command is provided (no external users).

## Out of Scope (`v0.6`)
* Per-user tenant origin templating (e.g., `https://<org>.atlassian.net`). A later version may allow a single-DNS-label placeholder resolved by `sap setup` into a concrete origin; the daemon stays template-free.
* User-side policy overrides surviving upgrades (monotonic tightening only, e.g., extra `deny` or `confirm`).
* Adoption of existing personal bindings into a plugin.
* Trust/hash stores and vault-side item discovery.

## Consequences
* **Positive:** No manual JSON merges; user mappings survive upgrades; every policy change is reviewed as a diff; secret mappings are provider-neutral; the daemon, Seatbelt profile, and Hardened file layout stay single-file.
* **Negative:** Clean schema break for all existing configs and vendored bundles; `sap setup` adds a substantial interactive CLI surface that must itself be hardened (§4.7) and tested; Hardened users need an extra `sudo` apply step.

## Test Requirements
* Schema: inline `secret`/`secretTtlSeconds` rejected with migration message; missing mapping fails closed; orphan mapping warns; unknown envelope keys fail; `ref` reaches the provider verbatim; provider defaulting per `ADR-0003`; `plugins` referencing unknown or doubly-owned bindings fails.
* Fragments: unknown keys, `secret`/TTL in bindings, oversize, symlink, non-regular file (including a FIFO, without blocking), prototype keys, bad IDs, unknown `providerHints` keys all rejected.
* `sap setup`: non-TTY refusal; collision refusal; `--as` on multi-binding fragment refused; upgrade preserves `secrets.<id>`; credential-use change forces remap; removed bindings shown and removed with their mappings; cancel leaves file byte-identical; concurrent base modification aborts commit; ANSI/control characters in fragment text neutralised; `sap_allowed_origin` instructions include OAuth endpoint origins.
* Hardened: `--expect-base` / `--expect-config` mismatch refuses; a held install lock refuses (also on a first install); a symlinked etc directory is refused before any lock is created; the printed command includes `--user`; matching hashes apply and daemon `configHash` matches, otherwise `config_not_active` fails the apply; `sap setup` never writes the root path and prints the exact apply command.
* OAuth: a token bundle without `cfg` or with a different issuing-config fingerprint fails with `auth_required` without calling the token endpoint; bindings sharing a token slot with identical issuing config keep working; a pending rotation flushed by another binding keeps the issuing binding's `cfg`.
* Version skew: a `v0.5` daemon given a `v0.6` file fails closed with `0` stdout bytes.
