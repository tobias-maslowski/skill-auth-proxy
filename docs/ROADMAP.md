# `skill-auth-proxy` (`sap`) Roadmap

To keep the security core small, auditable, and empirically verified (~2,300 LOC across runtime `bin/` + `src/` in `v0.1.4`, zero runtime dependencies), implementation is split into focused phases. Each phase past `v0.1` gets its own dedicated ADR before code is written.

---

## Phase 1: `v0.1` — Hardened Core Proxy, Vault-Origin Binding, & `sap` UDS Client (`ADR-0001`)
**Goal:** A zero-dependency Node.js Unix Domain Socket reverse proxy + `node:http` `sap` CLI client supporting 1Password credentials (`bearer`, `basic`, `header`) with unconditional vault-origin verification, singleflight locking, RFC 3986 constructive URL validation, and multi-encoding byte scrubbing.

### Deliverables
- [x] **Atomic Lock Launcher & Socket Hygiene (`src/proxy/server.mjs`, `src/cli/ensure-proxy.mjs`):**
  - `0700` directory verification (`lstat` with `(st.mode & 0o777) === 0o700`, `realpathSync(dir) === dir`), `Buffer.byteLength(sockPath) <= 103`, `process.umask(0o177)` before `listen`, and inode-verified unlink on shutdown.
  - Portable Node atomic startup locking via `fs.mkdirSync(lockDir, { mode: 0o700 })` with stale-PID recovery and pre-unlink `/__health` probe.
  - OS-verified allowlist launch (`HOME`/`USER` from `os.userInfo()`, OS-verified `TMPDIR`, hardcoded system `node` & `op` paths verified for non-group/world-writable and `uid === 0 || uid === user` in Standard/Sandbox profiles, `--socket`/`--config` via CLI args, `env -i` passing only `{ HOME, USER, LOGNAME, TMPDIR, LANG, XDG_RUNTIME_DIR }`, `--disable-sigusr1`, and hard abort in `server.mjs` if any extra env var is present).
  - `GET /__health` and `POST /__unlock` internal endpoints; idle auto-shutdown timer (15 min, gated on zero in-flight requests/auth locks) and secret TTL eviction (10 min).
- [x] **1Password Vault-Origin Resolver & Singleflight (`src/proxy/vault.mjs`):**
  - `op item get <itemId> --vault <vault> --account <account> --format json --reveal` with CLI option-injection guards (no leading `-`).
  - Unconditional verification that the item's `sap_allowed_origin` custom field (failing closed if present and empty/malformed; falling back to `urls[].href` only when absent) canonicalizes to `binding.origin` with strict `https:` scheme.
  - Two-level singleflight mutex (`account` + `account:vault:itemId`) with 45s timeout decoupled from client socket disconnect, 30s negative-cache backoff, and at-most-once `401` eviction per 60s window.
- [x] **Construct-Don't-Filter Router & Policy Engine (`src/proxy/router.mjs`):**
  - Trusted `~/.config/skill-auth-proxy/hosts.json` bindings (`origin`, `auth`, `policy`; *initial `v0.1` `route.json`/`basePath`/`ceiling`/quarantine design was superseded by `ADR-0002` in `v0.1.1`*).
  - Closed HTTP method allowlist (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`), `GET`/`HEAD` body rejection, single-decode segment validator (rejecting `.`, `..`, `/ \ ; %`, ASCII/C1 controls, `U+2028`/`U+2029`), and RFC 3986 `pchar` segment encoder (minus `;`) preserving `:` and `@`.
  - `URLSearchParams` query rebuilding (case-insensitive auth/override denylist + optional `allowQueryParams`) and immutable forbidden header stripping.
- [x] **Decompression-Safe Forwarder & Multi-Encoding Byte Scrubber (`src/proxy/forward.mjs`):**
  - `fetch()` with `redirect: "manual"`, stream-enforced decompressed `maxResponseBodyBytes`, stripping of `Content-Encoding`, `Transfer-Encoding`, `Set-Cookie`, and `Set-Cookie2`, and recomputed `Content-Length`.
  - Byte-level redaction (`[REDACTED]`) of secrets (`>= 8` bytes) across raw, `base64`, unpadded `base64url`, `encodeURIComponent`, JSON-escaped (`\/`, `\"`, `\\`, `\u0026`), and composite Basic `base64(user:pass)` wire forms.
  - Structured JSONL audit logger (`~/.skill-auth-proxy/audit.jsonl`, `O_APPEND | O_NOFOLLOW`, `0600`) logging `pathname` + `queryKeys` only.
- [x] **`bin/sap` Node.js UDS Client & Example Skill (`bin/sap`, `skills/example-github/`):**
  - Zero-dependency `node:http` (`{ socketPath }`) client supporting `sap <method> <path>`, `sap unlock`, `sap doctor`, `sap status`, `sap stop`, and `sap restart`.
  - Zero-stdout error contract: on HTTP `>= 300`, emits 0 bytes to `stdout`, writes structured JSON to `stderr` (`upstream_redirect` with scrubbed `Location` on `3xx`; `X-Skill-Proxy-Error` on `>= 400`), and exits non-zero (causing `| jq -e` to exit `4`).
- [x] **`v0.1` Adversarial Test Suite (`test/`):**
  - Table-driven corpus covering `.%09.`, `%2e%2E`, `\..\`, `..;/`, `/api-admin` prefix collisions, trailing-slash deny rules, `:customVerb` and `@` segment preservation, absolute-form `req.url`, `GET`-with-body rejection, header/query smuggling (`%5fmethod`, `X-Original-URL`), empty/malformed `sap_allowed_origin` fail-closed precedence, Basic auth 3-byte quantum-shifted base64 scrubbing, gzip-decompressed `Content-Length` integrity, `kill -USR1` immunity, socket `0600` mode, `sap | jq -e` non-zero failure on 3xx/4xx/5xx, colliding `route.json` quarantine, and concurrent startup locking.

---

## Phase 1.1: `v0.1.1` — Host-Direct Routing & Elimination of `route.json` (`ADR-0002`)
**Goal:** Eliminate the inverted `sap -> skills` dependency and all proprietary skill protocol boilerplate (`route.json`, `routeSources`, `basePath`, prefix-quarantine machinery) by routing directly via standard `https://` API URLs and optional `-b <binding>` disambiguation.

### Deliverables
- [x] **Grammar-First Host-Direct CLI (`bin/sap`):**
  - Accept standard `https://` URLs directly (`sap get 'https://api.github.com/user/repos?per_page=20' | jq -e ...`) with grammar-first splitting (`^[\x21-\x7E]+$`, `#` rejection, raw authority extraction before `new URL('https://' + rawAuthority)`, `:443` and uppercase hostname normalization, verbatim raw path/query passthrough).
  - Single sequential flag-aware parser supporting `-b`/`--binding` and `--socket` before and after the HTTP verb, rejecting duplicate/empty `-b`, `-b` on non-HTTP subcommands, and user `-H 'X-SAP-*'` headers.
- [x] **UDS Origin/Binding Router & Fail-Closed Migration (`src/proxy/router.mjs`, `src/proxy/server.mjs`):**
  - Remove `route.json`, `routeSources`, `discoverRoutes`, `compileRoutes`, `quarantined`, and `basePath`; rename `ceiling` to `policy`; validate binding IDs (`/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`), `Object.create(null)` binding map, and strict policy path patterns (leading `/`, no `? # // .. \ % ;` or controls).
  - Fail closed with actionable migration errors if legacy `v0.1` keys (`routeSources`, `basePath`, `ceiling`) are present in `hosts.json`.
  - Add `x-sap-*` to `isForbiddenHeader()` and `auth.headerName` validation; gate `/__health` and `/__unlock` on absent `x-sap-*` headers; enforce `X-SAP-Origin` + optional `X-SAP-Binding` resolution with strict `409 ambiguous_binding` (no `default: true` fallback).
- [x] **Observability, Docs, & Pure `SKILL.md` Example:**
  - Replace `routePrefix` with `origin` in `audit.jsonl` (`src/proxy/forward.mjs`) and update `/__health`, `sap doctor`, `hosts.example.json`, `AGENTS.md`, `README.md`, and `skills/example-github/SKILL.md` (deleting `skills/example-github/route.json`).
- [x] **`v0.1.1` Adversarial Test Suite (`test/`):**
  - Cover `:443` and uppercase hosts, `https://@host` / `https://:@host`, trailing `#`, `\t`/`\` authority attacks, non-ASCII `latin1` rejection, `X-SAP-Binding: ""`, `-H 'X-SAP-*'` spoofing, upstream `/__health` with `X-SAP-Origin`, `409 ambiguous_binding`, `-b` placement (before/after verb and `-d '-b'` safety), strict `validatePolicy` path rejection, and `v0.1` config migration errors.

---

## Phase 1.2: `v0.1.2` — Pluggable Secret Provider Abstraction (`ADR-0003`)
**Goal:** Decouple the proxy core, `hosts.json` schema, and `sap doctor` from hardcoded 1Password (`op`) assumptions via a closed static provider registry and normalized `VaultItem` contract—shipping with `1password` as the sole built-in provider while preserving 100% of `ADR-0001`/`ADR-0002` security invariants.

### Deliverables
- [x] **Closed Static Provider Registry & `1password` Adapter (`src/proxy/providers/`):**
  - Built-in `Object.create(null)` provider registry (`src/proxy/providers/index.mjs`) with zero dynamic `import()` or user-supplied shell commands.
  - `src/proxy/providers/1password.mjs` implementing `validateProviderConfig`, `validateSecretConfig`, `doctorCheck`, `getLockKeys`, `fetchItem`, and `originRemediation`, preserving empty/missing `sap_allowed_origin` values for fail-closed handling and sanitizing CLI timeout/error messages so `vault`/`itemId`/`account` never leak in HTTP 502 responses.
- [x] **Centralized `vault.mjs` Security Boundary & Clean-Break `hosts.json` Schema (`src/proxy/vault.mjs`, `src/proxy/router.mjs`):**
  - Clean break to `providers.<id>` + per-binding `secret` (unambiguously defaulting when exactly 1 provider is configured; failing closed when `> 1` providers are configured; explicit `v0.1.1 -> v0.1.2` migration guards; strict unknown-key and `!== undefined` validation).
  - Centralized `${providerId}\0` singleflight lock namespacing, centralized 45s `AbortController` timeout, `strictRoot` forwarding for `v0.5`, unconditional userinfo rejection in `parseCanonicalHttpsOrigin`, and fail-closed `ambiguous_field` on duplicate matching credential fields.
- [x] **Provider-Aware Diagnostics & Adversarial Tests (`bin/sap`, `src/proxy/server.mjs`, `test/`):**
  - `sap doctor` dynamically checks configured providers instead of hardcoding `op`; `GET /__health` and `sap doctor` report `{ id, origin, provider }` without leaking secret coordinates.
  - Adversarial tests covering `v0.1.1 -> v0.1.2` migration guards, multi-provider ambiguity, `null ??` and prototype-key rejection, empty `sap_allowed_origin` / userinfo `urls[]` / duplicate-field rejection, cross-provider lock isolation, centralized timeout unwinding, and sanitized `op` errors.

---

## Phase 1.3: `v0.1.3` — Embeddable Single-File Distribution & Multi-Plugin Coexistence (`ADR-0004`)
**Goal:** Reposition `sap` as a standalone CLI/daemon runtime and buildable unminified single-file ESM artifact (`dist/sap.mjs`) that consumer plugins can vendor cleanly without PATH collisions, daemon thrashing, or silent policy downgrades.

### Deliverables
- [x] **Unminified Single-File ESM Bundle (`scripts/build.mjs`, `dist/sap.mjs`):**
  - Pinned build-time `esbuild` devDependency emitting a zero-runtime-dependency, human-auditable `dist/sap.mjs` (byte-0 `#!/usr/bin/env node\n`, timestamp-free deterministic header, `dist/sap.mjs.sha256`, zero residual dynamic `import()` or `createRequire` shims).
  - Move `plugin.json` and `hooks.json` to `examples/standalone-plugin/` and add `docs/EMBEDDING.md` with plugin-anchored wrapper, `hosts.json` merge guide, and per-binding `secret.account` template.
- [x] **Side-Effect-Free Daemon Module & `__serve` Self-Spawn (`src/proxy/daemon.mjs`, `bin/sap`, `src/cli/ensure-proxy.mjs`):**
  - Extract `runProxyDaemon` into side-effect-free `src/proxy/daemon.mjs` (keeping `if (isMain)` only in thin `src/proxy/server.mjs`); dispatch `bin/sap` `__serve` strictly at `process.argv[2] === '__serve'` before CLI parsing; validate both `selfRealPath` and its parent directory via `verifyTrustedScriptPath()`.
- [x] **Strict Unknown-Key Rejection & Shared-Daemon Version Skew (`src/proxy/router.mjs`, `src/shared/version.mjs`, `src/cli/doctor.mjs`):**
  - Add `assertNoUnknownKeys` to `validateHostsConfig()` and `validatePolicy()`; expose `version`, `protocolVersion`, and `busy` in `GET /__health`; add `sap --version` / `sap version`.
  - Probe `/__health` before dispatch in `sendWithAutoStart()` with fail-closed `protocol_mismatch` and one-way upward auto-restart inside `proxy.lock` (waiting on `busy`, `EPERM`-safe for `v0.5`).
- [x] **Bundle & Distribution Adversarial Tests (`test/`):**
  - Parameterize `SAP_BIN` (`npm run test:bundle` runs full suite against `dist/sap.mjs`), plus tests for `__serve` env/arg hardening, symlink + untrusted-dir rejection, version-skew/protocol-mismatch handling, router unknown-key guards, and bundle integrity.

---

## Phase 1.4: `v0.1.4` — Pre-`v0.2` Hardening & Hygiene Patch
**Goal:** Close security, correctness, and diagnostic gaps surfaced during the final `v0.1.3` Carbon review before starting `v0.2`.

### Deliverables
- [x] **UDS Validation & Unicode/Case Policy Hardening (`bin/sap`, `src/cli/doctor.mjs`, `src/proxy/router.mjs`, `src/proxy/providers/1password.mjs`):**
  - Validate existing socket parent directory (`0700`, no symlinks) in `bin/sap` before `probeHealth()`/`udsRequest()` and catch dangling symlinks in `sap doctor`.
  - Reject Unicode `\p{Cf}` (bidi/zero-width) and `\p{Cs}` (lone surrogates) with `/u` regexes across paths, policy patterns, query keys, headers, and provider args (preserving ZWNJ/ZWJ in query values), and evaluate `policy.deny` with ASCII-only case-insensitivity.
- [x] **Node `>= 22.14` Alignment, Wrapper Hardening, & SemVer 2.0 Prerelease Ordering (`package.json`, `docs/EMBEDDING.md`, `src/shared/version.mjs`):**
  - Align `engines.node` (`>=22.14.0 <23.0.0 || >=23.7.0`), `esbuild` target, and `sap doctor` runtime version check; remove `$PATH`/`NODE_OPTIONS` trust from the `docs/EMBEDDING.md` wrapper; enforce SemVer 2.0 prerelease ordering and never auto-upgrade stable daemons to prerelease CLIs.
- [x] **Sanitized `op` Errors, Lock Recovery, Persistent Daemon Stderr, & Upstream Diagnostics (`src/proxy/providers/1password.mjs`, `src/cli/ensure-proxy.mjs`, `src/proxy/forward.mjs`, `scripts/build.mjs`):**
  - Replace raw `op` stderr interpolation with static safe error classes (zero coordinate leakage); harden `acquireLock` stale-lock break against `ENOTEMPTY` and no-owner races; persist capped `daemon.err.log`; surface scrubbed `upstream_timeout` / `err.cause.code`; append `-dirty` to bundle banner when git tree is dirty.

---

## Phase 2: `v0.2` — Out-of-Band Write Confirmation & Vault Diagnostics (`ADR-0005`)
**Goal:** Add human-in-the-loop native macOS write confirmation dialogs and deep vault-linting diagnostics.

### Deliverables
- [x] **Native Write Confirmation (`confirm: "dialog" | "notify"`):**
  - Out-of-band macOS confirmation dialog (`osascript`) displaying binding, HTTP method, and canonical path before forwarding state-changing requests, with short-lived per-template approval caching.
  - Pre-prompt notification banner before cold interactive/biometric provider requests (`provider.mayPromptUser === true`) so users can correlate TouchID/unlock prompts with binding intent.
- [x] **Enhanced `sap doctor` & `sap unlock --all`:**
  - Verifies vault items across configured providers have valid `sap_allowed_origin` / URL entries matching `hosts.json`, checks directory/file permissions and ancestor symlinks, and optionally probes upstream readiness.

---

## Phase 3: `v0.3` — GraphQL Policy & Trusted Documents (`ADR-0006`)
**Goal:** Safe read/write separation for GraphQL APIs (e.g., Linear, GitHub GraphQL) where all operations use `POST`.

### Deliverables
- [x] **Zero-Dependency GraphQL Lexer & Operation Classifier (`src/proxy/graphql.mjs`):**
  - Reject GraphQL-over-GET (`405`), query-string GraphQL params (`400`), batched arrays (`400`), non-`application/json` or duplicate `Content-Type` (`415` via `req.rawHeaders`), request `Content-Encoding` (`415`), `extensions` APQ smuggling (`400`), lone surrogates (`\p{Cs}`), and `"__proto__"` keys in `variables`.
  - Spec-compliant lexer & bounded executable-document parser handling comments, single-line & block strings (`\"""` vs `\\"""`), inline/named fragments ($O(V+E)$ iterative cycle & DAG validation), and multi-operation documents (`operationName` resolution) to distinguish `query` from `mutation` / `subscription` and block introspection (`__*` except `__typename`).
- [x] **JSON Re-Serialization, Trusted Documents Mode, & Mutation Confirmation:**
  - Re-serialize validated JSON payloads (`JSON.stringify`) before forwarding to eliminate duplicate-key parser differentials.
  - Support mutation root-field allowlists/denylists (`allowMutations`/`denyMutations`), pre-parse SHA-256 `trustedDocuments` mode, per-mutation-field macOS `confirmMutations` (`dialog`/`notify`) integration, whitelisted `audit.jsonl` GraphQL metadata, and `sap doctor` checks.

---

## Phase 4: `v0.4` — Human-Initiated OAuth 2.1 + PKCE & Device Grant (`ADR-0007`)
**Goal:** Support OAuth-only services without ever popping open unexpected browser windows from background agent requests.

### Deliverables
- [x] **Human-Only Interactive Login (`sap login <binding>`):**
  - Agent requests to unauthenticated OAuth bindings fail immediately with `401 {"error": "auth_required", "remediation": "Run: sap login <binding>"}`.
  - Ephemeral/fixed loopback listener bound strictly to literal `127.0.0.1` (never `localhost`), 256-bit single-use `state`, `S256` PKCE, RFC 9207 `iss` validation, and 120s hard close timeout.
  - RFC 8628 Device Authorization Grant fallback for headless/SSH environments.
- [x] **Vault-Backed Refresh Token Persistence & Singleflight Rotation:**
  - Add optional `writeItem` capability to secret providers (failing closed at config load if an OAuth binding targets a read-only provider) and persist rotated refresh tokens with per-binding singleflight refresh locking.

---

## Phase 5: `v0.5` — Hardened Profile Installer & Declarative Cookie Sessions (`ADR-0008`)
**Goal:** Root-owned deployment profile + OS sandbox templates for T2 prompt-injection resistance, plus declarative cookie-jar sessions and bounded same-origin redirects for legacy internal endpoints.

### Deliverables
- [x] **Hardened Profile Installer & Runtime (`src/cli/install.mjs`, `src/proxy/daemon.mjs`, `src/shared/runtime.mjs`):**
  - `sap install --hardened` and `sap uninstall --hardened` (`--prefix`, `--config`, `--plist-dir`, `--seatbelt-out`, `--user`, `--purge-config`, `--dry-run`) provisioning `0755 root:wheel` `/usr/local/lib/skill-auth-proxy` (`#!<rootNodeBin>`-pinned entrypoint + `hardened.json`), `/usr/local/bin/sap` symlink, and `0644 root:wheel` `/usr/local/etc/skill-auth-proxy/hosts.json` via `O_CREAT | O_EXCL | O_NOFOLLOW` atomic writes and `O_DIRECTORY | O_NOFOLLOW` descriptor ownership checks.
  - Strict `uid === 0` (`strictRoot: true`) verification across `node`, provider binaries (`op` with search-dir and symlink-target-parent checks), `osascript`, daemon entrypoint, and `O_RDONLY | O_NOFOLLOW` `hosts.json`; `hardened.json` marker enforcement ignoring `SKILL_AUTH_PROXY_SOCK` and rejecting `--socket` overrides; `ensureProxy()` hardened-daemon reuse guard; `sap stop`/`restart` (`launchctl kickstart -k` / `EPERM`) and `sap doctor --hardened` (`expectedOwnerUid` cross-UID `sudo` support).
  - `/Library/LaunchAgents/com.skill-auth-proxy.daemon.plist` (`LimitLoadToSessionType = Aqua`, `/usr/bin/env -i` wrapper, `--target-uid`, `KeepAlive: { SuccessfulExit: false }`, bounded `darwin` `__CF_USER_TEXT_ENCODING`) and empirically verified macOS XNU Seatbelt profile (`/usr/local/etc/skill-auth-proxy/agent-sandbox.sb`) confining agent network egress strictly to `proxy.sock` while blocking `login.token`/`hosts.json`/Keychain/1Password reads, AppleEvents, 1Password Mach XPC, external signals, and `op`/`launchctl`/`security`/`osascript` copy-or-exec.
- [x] **Declarative Cookie Jar & Same-Origin Redirect Policy (`src/proxy/cookies.mjs`, `src/proxy/vault.mjs`, `src/proxy/forward.mjs`, `src/proxy/router.mjs`):**
  - `auth.type: "cookie"` (`login` POST config in `json` or `form` format, same-origin `login.url`, `extraParams`, `headers`, `successStatuses`, `requiredCookies`) with unconditional vault-origin verification, 2-tier singleflight session locking, `401` re-auth, and `>= 8`-byte session cookie enforcement.
  - Host-only in-memory cookie jar partitioned strictly by `${bindingId}\0${origin}` (`res.headers.getSetCookie()`, mandatory `Secure`, duplicate-attribute and case-insensitive `__Host-`/`__Secure-` checks, no `Domain` widening, RFC 6265 §5.1.4 slash-boundary `Path` matching, `hasValidSession()` mid-TTL re-login, `secretTtlSeconds` ceiling, and `4096B` / `32`-cookie / `8192B` caps) plus multi-encoding scrubbing of active/retired/rejected `Set-Cookie` values, `name=value` composites, and login-response JSON tokens.
  - Opt-in `policy.redirects` (`mode: "same-origin"`, `maxHops: 1..5`) with grammar-first `Location` parsing, pre-seeded loop detection, RFC 9110 `301`/`302`/`303`/`307`/`308` transitions (blocking `PUT`/`PATCH`/`DELETE` replay on `301`/`302`), full per-hop RFC 3986 + `policy` + GraphQL + `confirm: "dialog"` cache validation, and fail-closed cross-origin `upstream_redirect` handling (`test/v05-hardened.test.mjs`, `test/v05-cookies.test.mjs`).

---

## Phase 6: `v0.6` — Plugin Binding Fragments, Provider-Neutral Secret Mappings, & `sap setup` (`ADR-0009`)
**Goal:** Consumer plugins ship reviewable binding fragments that a human installs and upgrades with `sap setup`, while per-user secret mappings live in a provider-neutral `secrets` section that survives upgrades. Clean `hosts.json` schema break.

### Deliverables
- [x] **Schema (`src/proxy/config.mjs`):** top-level `secrets` (`{ provider?, ttlSeconds?, ref }`, `ref` passed verbatim to the provider) and `plugins` ownership records; fail-closed rejection of inline `secret`/`secretTtlSeconds`; `secret_mapping_missing` (fail) / `secret_mapping_orphaned` (warn).
- [x] **Provider contract (`src/proxy/providers/`):** static, I/O-free `setup` descriptor (`itemLabel`, `fields` with `required`/`hintable`).
- [x] **`sap setup` (`src/cli/`):** strict fragment validation, TTY-only flow, provider-driven prompts, credential-use remap detection, complete semantic diff with escalation highlighting and control-character neutralisation, all-or-nothing locked commit with base-hash recheck, `--as` (single-binding fragments), `--remove`, OAuth `sap login` and `-b` guidance.
- [x] **Hardened apply (`src/cli/install.mjs`):** `--expect-base` / `--expect-config <sha256>` guards, root-side apply lock, and post-apply daemon `configHash` verification (fails with `config_not_active`).
- [x] **Diagnostics & docs:** `doctor` plugin/mapping/`config_not_active` reporting; `docs/EMBEDDING.md` §4 rewritten around fragments and `sap setup`; `hosts.example.json` migrated.

## Phase 7: `v0.7` — Binding Readiness Pre-Flight, Anti-CSRF Token Injection, & Full Request Review (`ADR-0010`, `ADR-0011`, `ADR-0012`)
**Goal:** Multi-step skills can check up front, without prompts or network calls, that a binding is usable, and write operations on CSRF-protected session APIs (e.g. AEM) become migratable without exposing tokens to the agent. Write confirmation shows what is actually sent (body content and query values), and docs and `sap setup` state that the credential's server-side permissions, not `policy`, are the authorization boundary.

### Deliverables
- [x] **`sap ready` (`ADR-0010`):** cache-only `GET /__ready` control endpoint reusing router binding resolution and `vaultResolver.peekReadiness()`, plus an in-memory `loginRequired` marker so OAuth `auth_required` outlives the 30s negative cache; `warm`/`cold` on stdout, existing error codes and remediation on stderr; `daemon_upgrade_required` for older daemons; §6 snippet pre-flight guidance in `docs/EMBEDDING.md`.
- [x] **`binding.csrf` (`ADR-0011`):** fragment-installable `json`/`header`/`cookie` token sources; per-binding forbidden caller header; post-policy, post-confirmation singleflight fetch; one-shot refresh-and-replay without re-confirmation; multi-encoding scrubbing; `sap setup` escalation rendering; `sap doctor --probe` CSRF check.
- [x] **Full request review (`ADR-0012`):** immutable review snapshot (encoded URL, forwarded headers, body); best-effort lossless rendering (lexical JSON, form, multipart, `⚠ NOT REVIEWABLE` labels) in a delimited untrusted section; single dialog (`Deny` · `View Request…` · `Allow`) with a `0`-default `confirmTtlSeconds` field, message passed via file not `argv`; awaited Quick Look viewer with defined lifecycle; 180s decision deadline incl. queue and 330s CLI timeout; `bodySha256`/`bodyBytes`/`reviewOpened` audit fields with reviewed vs final target; `sap setup` least-privilege notice for every added or changed binding.
- [x] **Tests:** the Test Requirements in `ADR-0010`, `ADR-0011`, and `ADR-0012`, including against `dist/sap.mjs` (`npm run test:bundle`).
- [x] **Manual verification (not covered by the automated suite; passed 2026-12-01 against AEM UAT):** the real macOS `osascript` dialog (layout, TTL field, `View Request…` round-trip) and the Quick Look (`qlmanage`) viewer on a desktop session, and a live AEM author write through `csrf` (token fetch, injection, `403` refresh). Tests use stub `osascript`/`qlmanage` binaries and a local stub upstream.

## Phase 9: `v0.9` — Selective Binding Install (`ADR-0014`)
**Goal:** Users of multi-service plugins install only the bindings they use, and plugin upgrades never add a credential or policy surface without an explicit choice.

### Deliverables
- [x] **`sap setup` selection (`src/cli/`):** repeatable `--binding <id>` (additive), `--all`, a no-default TTY chooser on first install, upgrades that update every installed binding and list new ones as *available, not installed* (with a rename note), `--remove <plugin> --binding <id>` partial removal, `--as` with one selected binding; selection derived from `plugins.<id>.bindings` (no `hosts.json` schema change).
- [x] **`--check`:** `--binding` ID validation and `sharedOrigins` groups.
- [x] **Docs:** `docs/EMBEDDING.md` §0 checklist, §4 `AUTH.md` template, and §6 per-service remediation.
- [x] **Tests:** the Test Requirements in `ADR-0014`, including a Hardened selective install/add/partial-removal apply; version skew (requirement 8) is checked manually (see the ADR's Implementation Notes).

## Phase 10: `v0.10` — User Policy Overlays for Plugin Bindings (`ADR-0015` §1–§9)
**Goal:** Users add their own `allow`/`deny` rules to installed plugin bindings without a second credential or a plugin release, and upgrades never carry a widening across an origin or credential change without a new review.

### Deliverables
- [x] **Overlay files & storage (`src/cli/setup-overlay.mjs`, `src/proxy/config.mjs`):** `overlayVersion: 1` files with `allow`/`deny` only (overlay writes need `confirm: "dialog"`), appended to the plugin policy and stored with a setup-written `basis` under `plugins.<id>.overlays`.
- [x] **Pattern analysis (`src/shared/path-patterns.mjs`):** sound containment (case-sensitive allow) and intersection (case-insensitive deny) over the `matchSegments` grammar for tightening/widening classification.
- [x] **CLI:** `sap setup --overlay <file>`, `--overlay <file> --check` (agent-safe, reads `hosts.json`, never writes), `--remove-overlay <plugin> [--binding <id>]...`; `--remove`/`--remove --binding`/fragment removal drop matching overlays; Hardened Profile uses the unchanged `--expect-base`/`--expect-config` apply.
- [x] **Upgrades:** reclassification against the new plugin policy, the §5 drop table, plugin-policy then effective-policy diff, and a *Dropped from your overlay* section.
- [x] **Tests:** `ADR-0015` Test Requirements 1–10 and 16–19 (`test/v10-overlay.test.mjs`).
- [x] **`--dialog` apply (`ADR-0015` §10):** delivered in `v0.11` (Phase 11).

## Phase 11: `v0.11` — Dialog Apply for `sap setup` (`ADR-0015` §10)
**Goal:** In the Standard Profile on macOS, an agent prepares an overlay, removal or mapping-free plugin upgrade, and the human approves it in a native dialog after reading the full review, with no commands to copy and no manual restart.

### Deliverables
- [x] **Plan → review → approve → commit (`src/cli/setup.mjs`):** one pipeline with a TTY approver (unchanged output) and a dialog approver; `--dialog` limited to `--overlay`, `--remove-overlay`, `--remove [--binding]` and fragment upgrades needing no mapping, chooser or `--as` (`setup_requires_tty` otherwise); not with `--check`.
- [x] **Dialog (`src/cli/setup-dialog.mjs`):** static AppleScripts with a `0600` message file, sanitised text, `Cancel` default; no blind Apply (`Apply` only after the Quick Look review was opened); one 180 s deadline; `confirmation_unavailable`, `dialog_unavailable_hardened`, `setup_busy` refusals before any dialog.
- [x] **Activation (`src/cli/daemon-control.mjs`):** stop/restart logic shared with `sap restart`; a running Standard daemon is restarted after `Apply` and its `/__health` `configHash` verified; §10.5 result contract and `type: "setup"` audit records.
- [x] **Tests:** `ADR-0015` Test Requirements 11–15 (`test/v11-dialog.test.mjs`) with injected dialog, viewer and daemon fakes.
