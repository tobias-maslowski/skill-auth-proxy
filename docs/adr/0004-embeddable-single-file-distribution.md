# ADR 0004: Embeddable Single-File Distribution & Multi-Plugin Coexistence

- **Status:** Accepted (Implemented in `v0.1.3`)
- **Date:** 2026-11-28
- **Builds On:** `ADR-0001` (UDS & Host-Pinned Auth), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers)

## Context and Problem Statement
Through `v0.1.2`, `skill-auth-proxy` (`sap`) was packaged as a standalone Agent Plugin (`plugin.json`, `hooks.json`) backed by a multi-file source tree (`bin/sap` + `src/{cli,proxy,shared}/`). After `ADR-0002` removed `route.json` and all `sap -> skills` coupling, `sap` no longer has any plugin-specific runtime behavior—it is purely a local CLI client and UDS authentication daemon.

Requiring colleagues to install two separate plugins (`skill-auth-proxy` + a consumer work-skills plugin) creates unnecessary installation friction. Instead, `sap` should be delivered as a **standalone tool and embeddable single-file runtime (`dist/sap.mjs`)** that consumer plugins can vendor cleanly alongside tailored setup documentation, while coexisting safely when multiple consumer plugins vendor different versions of `sap` on the same machine.

An independent Pro-tier (Carbon) architectural and security review evaluated this design against **Lightweight**, **Security**, and **Convenience**, catching critical edge cases—including top-level `server.mjs` `isMain` execution in bundled mode, `ensureProxy()` `import.meta.url` source-mode resolution and missing parent-directory trust checks, `$PWD` code execution via `./bin/sap`, silent unknown-key bypass in `router.mjs`, and `sendWithAutoStart()` bypassing version checks—all of which are incorporated below.

## Decision Drivers
* **Lightweight:** Zero npm **runtime** dependencies; consumer plugins vendor one file (`vendor/sap.mjs`) plus a thin wrapper and tailored setup docs.
* **Security & Auditability:** Preserve 100% of `ADR-0001`–`0003` invariants; ship an **unminified**, human-auditable, deterministically reproducible ESM bundle; fail closed on unknown `hosts.json` keys and incompatible UDS protocol versions.
* **Convenience & Coexistence:** Seamless multi-plugin coexistence on `~/.skill-auth-proxy/proxy.sock` with zero PATH collisions, zero daemon thrashing, and clean upgrade paths to global/Homebrew or `v0.5` Hardened Profile installations.

## Decision Outcome

### 1. Standalone Tool Positioning & Consumer Embedding Pattern
* Move `plugin.json` and `hooks.json` from the repository root to `examples/standalone-plugin/` as an optional reference; `skill-auth-proxy` is a standalone CLI/daemon tool and embeddable runtime first.
* Document the canonical consumer-plugin embedding contract in `docs/EMBEDDING.md`:
  * Vendor `dist/sap.mjs` internally at `vendor/sap.mjs` (never export conflicting `bin.sap` in consumer `plugin.json` and never invoke `./bin/sap` relative to `$PWD`).
  * Invoke via a plugin-anchored wrapper (`scripts/sap`) resolving `/usr/local/bin/sap` (`v0.5` Hardened Profile) → global `sap` on `$PATH` (verified outside `$PWD`) → `exec "$(dirname "$0")/../vendor/sap.mjs" "$@"`.
  * Teach `hosts.json` **merging** (never `cp` overwriting existing user config), plugin-namespaced binding IDs, and per-binding `secret.account` for corporate 1Password accounts.

### 2. Unminified Single-File ESM Bundle (`dist/sap.mjs`)
* Use a pinned **build-time** `devDependency` (`esbuild`, `--bundle --platform=node --format=esm --minify=false --define:__SAP_BUNDLED__=true`) in `scripts/build.mjs` with committed `package-lock.json`. Runtime remains 100% `node:*` built-ins with zero `node_modules`.
* Keep `dist/sap.mjs` **unminified** (no `--minify` option) for security-boundary auditability, clean diffs in consumer plugins, and legible stack traces.
* Enforce byte-0 `#!/usr/bin/env node\n`, timestamp-free deterministic header banner (version + protocol version + source git SHA), companion `dist/sap.mjs.sha256`, `SAP_VERSION === package.json.version`, and zero residual relative dynamic `import()` or `createRequire` shims (all `bin/sap` imports converted to static top-level imports).

### 3. Side-Effect-Free Daemon Module & `__serve` Self-Spawn
* Extract `createProxyServer`, `parseServeArgs`, and `runProxyDaemon` into side-effect-free `src/proxy/daemon.mjs`; keep `if (isMain)` only in thin `src/proxy/server.mjs` (which `bin/sap` never imports), preventing top-level `isMain` execution in `dist/sap.mjs`.
* Dispatch `runProxyDaemon(process.argv.slice(3))` in `bin/sap` strictly when `process.argv[2] === '__serve'` (exact, case-sensitive, before Phase 1 CLI parsing, `SKILL_AUTH_PROXY_SOCK`, and `main().catch()`), preserving exit `78` (`unsafe_environment`) / `1` (`startup_failed`). Harden `parseServeArgs` against empty values and duplicate flags.
* Have `bin/sap` pass `serverEntry: fs.realpathSync(fileURLToPath(import.meta.url))` + `useServeSubcommand: true` explicitly to `ensureProxy()`; validate **both** `selfRealPath` (`isFile()`) and `path.dirname(selfRealPath)` (`isDirectory()`) via `verifyTrustedScriptPath()` (`isTrustedModeAndOwner()`, supporting `strictRoot` for `v0.5`).

### 4. Strict Unknown-Key Rejection & Shared-Daemon Version Skew
* Add `assertNoUnknownKeys` to `validateHostsConfig()` (top-level, `bindings.<id>`, `auth`) and `validatePolicy()` (`policy`, `allow[]`, object `deny[]`) in `src/proxy/router.mjs` so older daemons fail closed instead of silently bypassing future `v0.2+` policy fields.
* Advertise `version`, `protocolVersion`, and `busy` (`inFlightRequests > 1 || vault.getPendingCount() > 0`) in `GET /__health`, and add `sap --version` / `sap version`.
* Probe `GET /__health` in `sendWithAutoStart()` before dispatching:
  * **Protocol mismatch:** Fail closed (`protocol_mismatch`, 0 stdout bytes, non-zero exit).
  * **Same protocol, `daemon.version >= cli.version`:** Reuse silently (never downgrade, zero thrashing).
  * **Same protocol, `cli.version > daemon.version`:** Perform a **one-way upward auto-restart** inside `proxy.lock` (re-probing inside the lock, waiting briefly while `busy === true`, handling `EPERM` gracefully for `v0.5` root-owned daemons). Treat legacy `v0.1.2` payloads without `version`/`protocolVersion` as `0.1.2` / `1` and compare using integer semver.
* Surface version/protocol skew in `sap doctor`.
