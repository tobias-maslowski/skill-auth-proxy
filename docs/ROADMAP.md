# `skill-auth-proxy` (`sap`) Roadmap

To keep the security core small, auditable, and empirically verified (< 900 LOC for `v0.1`), implementation is split into focused phases. Each phase past `v0.1` gets its own dedicated ADR before code is written.

---

## Phase 1: `v0.1` — Hardened Core Proxy, Vault-Origin Binding, & `sap` UDS Client (`ADR-0001`)
**Goal:** A zero-dependency Node.js Unix Domain Socket reverse proxy + `node:http` `sap` CLI client supporting 1Password credentials (`bearer`, `basic`, `header`) with unconditional vault-origin verification, singleflight locking, RFC 3986 constructive URL validation, and multi-encoding byte scrubbing.

### Deliverables
- [ ] **Atomic Lock Launcher & Socket Hygiene (`src/proxy/server.mjs`, `src/cli/ensure-proxy.mjs`):**
  - `0700` directory verification (`lstat` with `(st.mode & 0o777) === 0o700`, `realpathSync(dir) === dir`), `Buffer.byteLength(sockPath) <= 103`, `process.umask(0o177)` before `listen`, and inode-verified unlink on shutdown.
  - Portable Node atomic startup locking via `fs.mkdirSync(lockDir, { mode: 0o700 })` with stale-PID recovery and pre-unlink `/__health` probe.
  - OS-verified allowlist launch (`HOME`/`USER` from `os.userInfo()`, OS-verified `TMPDIR`, hardcoded system `node` & `op` paths verified for non-group/world-writable and `uid === 0 || uid === user` in Standard/Sandbox profiles, `--socket`/`--config` via CLI args, `env -i` passing only `{ HOME, USER, LOGNAME, TMPDIR, LANG, XDG_RUNTIME_DIR }`, `--disable-sigusr1`, and hard abort in `server.mjs` if any extra env var is present).
  - `GET /__health` and `POST /__unlock` internal endpoints; idle auto-shutdown timer (15 min, gated on zero in-flight requests/auth locks) and secret TTL eviction (10 min).
- [ ] **1Password Vault-Origin Resolver & Singleflight (`src/proxy/vault.mjs`):**
  - `op item get <itemId> --vault <vault> --account <account> --format json --reveal` with CLI option-injection guards (no leading `-`).
  - Unconditional verification that the item's `sap_allowed_origin` custom field (failing closed if present and empty/malformed; falling back to `urls[].href` only when absent) canonicalizes to `binding.origin` with strict `https:` scheme.
  - Two-level singleflight mutex (`account` + `account:vault:itemId`) with 45s timeout decoupled from client socket disconnect, 30s negative-cache backoff, and at-most-once `401` eviction per 60s window.
- [ ] **Construct-Don't-Filter Router & Conjunctive Policy Engine (`src/proxy/router.mjs`):**
  - Trusted `~/.config/skill-auth-proxy/hosts.json` bindings (`origin`, `basePath`, `auth`, `ceiling`) and untrusted `route.json` discovery with runtime conjunctive evaluation (`evalCeiling(req) && evalRoute(req)`) and colliding-prefix quarantine (surfaced in `sap doctor`).
  - Closed HTTP method allowlist (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`), `GET`/`HEAD` body rejection, single-decode segment validator (rejecting `.`, `..`, `/ \ ; %`, ASCII/C1 controls, `U+2028`/`U+2029`), and RFC 3986 `pchar` segment encoder (minus `;`) preserving `:` and `@`.
  - `URLSearchParams` query rebuilding (case-insensitive auth/override denylist + optional `allowQueryParams`) and immutable forbidden header stripping.
- [ ] **Decompression-Safe Forwarder & Multi-Encoding Byte Scrubber (`src/proxy/forward.mjs`):**
  - `fetch()` with `redirect: "manual"`, stream-enforced decompressed `maxResponseBodyBytes`, stripping of `Content-Encoding`, `Transfer-Encoding`, `Set-Cookie`, and `Set-Cookie2`, and recomputed `Content-Length`.
  - Byte-level redaction (`[REDACTED]`) of secrets (`>= 8` bytes) across raw, `base64`, unpadded `base64url`, `encodeURIComponent`, JSON-escaped (`\/`, `\"`, `\\`, `\u0026`), and composite Basic `base64(user:pass)` wire forms.
  - Structured JSONL audit logger (`~/.skill-auth-proxy/audit.jsonl`, `O_APPEND | O_NOFOLLOW`, `0600`) logging `pathname` + `queryKeys` only.
- [ ] **`bin/sap` Node.js UDS Client & Example Skill (`bin/sap`, `skills/example-github/`):**
  - Zero-dependency `node:http` (`{ socketPath }`) client supporting `sap <method> <path>`, `sap unlock`, `sap doctor`, `sap status`, `sap stop`, and `sap restart`.
  - Zero-stdout error contract: on HTTP `>= 300`, emits 0 bytes to `stdout`, writes structured JSON to `stderr` (`upstream_redirect` with scrubbed `Location` on `3xx`; `X-Skill-Proxy-Error` on `>= 400`), and exits non-zero (causing `| jq -e` to exit `4`).
- [ ] **`v0.1` Adversarial Test Suite (`test/`):**
  - Table-driven corpus covering `.%09.`, `%2e%2E`, `\..\`, `..;/`, `/api-admin` prefix collisions, trailing-slash deny rules, `:customVerb` and `@` segment preservation, absolute-form `req.url`, `GET`-with-body rejection, header/query smuggling (`%5fmethod`, `X-Original-URL`), empty/malformed `sap_allowed_origin` fail-closed precedence, Basic auth 3-byte quantum-shifted base64 scrubbing, gzip-decompressed `Content-Length` integrity, `kill -USR1` immunity, socket `0600` mode, `sap | jq -e` non-zero failure on 3xx/4xx/5xx, colliding `route.json` quarantine, and concurrent startup locking.

---

## Phase 2: `v0.2` — Out-of-Band Write Confirmation & Vault Diagnostics (`ADR-0002`)
**Goal:** Add human-in-the-loop native macOS write confirmation dialogs and deep vault-linting diagnostics.

### Deliverables
- [ ] **Native Write Confirmation (`confirm: "dialog" | "notify"`):**
  - Out-of-band macOS confirmation dialog (`osascript`) displaying binding, HTTP method, and canonical path before forwarding state-changing requests, with short-lived per-template approval caching.
  - Pre-prompt notification banner before cold 1Password biometric requests so users can correlate TouchID prompts with binding intent.
- [ ] **Enhanced `sap doctor` & `sap unlock --all`:**
  - Verifies 1Password items have valid `sap_allowed_origin` / `urls[]` entries matching `hosts.json`, checks directory/file permissions and ancestor symlinks, and optionally probes upstream readiness.

---

## Phase 3: `v0.3` — GraphQL Policy & Trusted Documents (`ADR-0003`)
**Goal:** Safe read/write separation for GraphQL APIs (e.g., Linear, GitHub GraphQL) where all operations use `POST`.

### Deliverables
- [ ] **Zero-Dependency GraphQL Lexer & Operation Classifier:**
  - Reject GraphQL-over-GET, batched arrays, non-`application/json` content types, and request `Content-Encoding`.
  - Parse comments, string literals, fragments, and multi-operation documents (`operationName` resolution) to distinguish `query` from `mutation` / `subscription`.
- [ ] **JSON Re-Serialization & Trusted Documents Mode:**
  - Re-serialize validated JSON payloads (`JSON.stringify`) before forwarding to eliminate duplicate-key parser differentials.
  - Support mutation root-field allowlists and SHA-256 `trusted-documents` mode.

---

## Phase 4: `v0.4` — Human-Initiated OAuth 2.1 + PKCE & Device Grant (`ADR-0004`)
**Goal:** Support OAuth-only services without ever popping open unexpected browser windows from background agent requests.

### Deliverables
- [ ] **Human-Only Interactive Login (`sap login <binding>`):**
  - Agent requests to unauthenticated OAuth bindings fail immediately with `401 {"error": "auth_required", "remediation": "Run: sap login <binding>"}`.
  - Ephemeral/fixed loopback listener bound strictly to literal `127.0.0.1` (never `localhost`), 256-bit single-use `state`, `S256` PKCE, RFC 9207 `iss` validation, and 120s hard close timeout.
  - RFC 8628 Device Authorization Grant fallback for headless/SSH environments.
- [ ] **Vault-Backed Refresh Token Persistence & Singleflight Rotation:**
  - Persist rotated refresh tokens back to 1Password with per-binding singleflight refresh locking.

---

## Phase 5: `v0.5` — Hardened Profile Installer & Declarative Cookie Sessions (`ADR-0005`)
**Goal:** Root-owned deployment profile + OS sandbox templates for T2 prompt-injection resistance, plus declarative cookie-jar sessions for legacy internal endpoints.

### Deliverables
- [ ] **`sap install --hardened`:** Sets up root-owned `/usr/local/lib/skill-auth-proxy`, `/usr/local/etc/skill-auth-proxy/hosts.json`, strict `uid === 0` binary verification, `/Library/LaunchAgents` plist (accounting for `launchd`-injected `__CF_USER_TEXT_ENCODING`), and agent Seatbelt (`.sb`) sandbox profile snippets.
- [ ] **Declarative Cookie Jar & Same-Origin Redirect Policy:** Host-only in-memory cookie jar partitioned by `(bindingId, origin)` with login-response token scrubbing.
