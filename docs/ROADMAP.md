# `skill-auth-proxy` (`sap`) Roadmap

To keep the security core small, auditable, and empirically verified, implementation is split into focused phases. Each phase past `v0.1` gets its own dedicated ADR before code is written.

---

## Phase 1: `v0.1` — Hardened Core Proxy & `sap` CLI (Governing ADR: `ADR-0001`)
**Goal:** A ~350-line, zero-dependency Unix Domain Socket reverse proxy + POSIX `sap` CLI wrapper supporting static 1Password credentials (`bearer`, `basic`, `header`) with constructive URL validation and response secret scrubbing.

### Deliverables
- [ ] **Daemon Launch & Socket Hygiene (`src/proxy/server.mjs`, `src/cli/ensure-proxy.sh`):**
  - `0700` directory verification (`lstat`, no symlinks), `process.umask(0o177)` before `listen`, `flock` single-instance lock.
  - Scrubbed startup (`env -i`, absolute `node` & `op` paths, `--disable-sigusr1`, rejection of `NODE_OPTIONS`, `*_PROXY`, `NODE_TLS_*`, `OP_SERVICE_ACCOUNT_TOKEN`).
  - `/__health` endpoint returning daemon version, PID, and socket inode; idle auto-shutdown timer (15 min) and secret `Buffer` TTL eviction + `.fill(0)` (10 min).
- [ ] **Construct-Don't-Filter Router & Policy Engine (`src/proxy/router.mjs`):**
  - Trusted `hosts.json` bindings with method + segment-glob path ceilings (`allow` & `deny` rules).
  - Untrusted `route.json` discovery from configured `routeSources` with strict intersection (narrowing-only) semantics.
  - Single-decode segment validator (rejecting `.`, `..`, `/ \ ; %`, control chars, non-origin-form URLs) and strict header/query allowlisting.
- [ ] **Upstream Forwarder & Literal Secret Scrubber (`src/proxy/forward.mjs`):**
  - `fetch()` with `redirect: "manual"`, upstream timeouts, response size limits, and exact-match redaction (`[REDACTED]`) of raw, base64, and URL-encoded secret values in response headers and bodies.
  - Structured JSONL audit logger (`~/.skill-auth-proxy/audit.jsonl`, `0600`) recording timestamp, binding, method, normalized path, status, and policy decision.
- [ ] **`sap` CLI Wrapper & Example Skill (`bin/sap`, `skills/example-github/`):**
  - `sap <method> <path>` wrapper with on-demand daemon start, `curl --fail-with-body`, structured error output (`X-Skill-Proxy-Error`), `sap unlock`, and `sap doctor`.
- [ ] **`v0.1` Adversarial Test Suite (`test/`):**
  - Table-driven corpus covering `.%09.`, `%2e%2E`, `\..\`, `..;/`, `/api-admin` prefix collisions, absolute-form `req.url`, header smuggling (`X-Original-URL`, `X-HTTP-Method-Override`), secret reflection scrubbing, `kill -USR1` immunity, socket `0600` mode, and concurrent `ensure-proxy` startup races.

---

## Phase 2: `v0.2` — 1Password Vault-Carried Origin Binding & Singleflight UX (`ADR-0002`)
**Goal:** Eliminate `hosts.json` rebinding risk in the Standard Profile by reading the allowed upstream origin directly from each 1Password item, and make biometric unlock predictable.

### Deliverables
- [ ] **Vault-Carried Origin Verification:**
  - Fetch secret value and item URL/website metadata together via `op item get --format json`.
  - Canonicalize the vault item's URL origin and enforce `vaultOrigin === targetOrigin` before credential injection.
- [ ] **Account- & Item-Keyed Singleflight + Backoff:**
  - Singleflight lock keyed by 1Password account (for authorization) and `op://` reference (for item reads), with child-process timeout cleanup and 30s negative-cache backoff on rejection/cancel.
  - At-most-once `401` cache eviction per window (failing closed with `credential_rejected` to prevent attacker-triggered TouchID prompt storms).
- [ ] **Pre-Unlock & Native Prompt Context:**
  - `sap unlock --bindings <id,...>` for pre-warming credentials before unattended agent runs.
  - Optional macOS notification banner naming the binding and target origin right before invoking `op` or confirming a write operation (`confirm: "dialog"` via `osascript`).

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
  - Persist rotated refresh tokens back to 1Password (or signed macOS Keychain helper, decided in `ADR-0004`) with per-binding singleflight refresh locking.

---

## Phase 5: `v0.5` — Hardened Profile Installer & Declarative Cookie Sessions (`ADR-0005`)
**Goal:** Root-owned deployment profile + OS sandbox templates for T2 prompt-injection resistance, plus declarative cookie-jar sessions for legacy internal endpoints.

### Deliverables
- [ ] **`sap install --hardened`:** Sets up root-owned `/usr/local/lib/skill-auth-proxy`, `/usr/local/etc/skill-auth-proxy/hosts.json`, `/Library/LaunchAgents` plist, and agent Seatbelt (`.sb`) sandbox profile snippets.
- [ ] **Declarative Cookie Jar & Same-Origin Redirect Policy:** Host-only in-memory cookie jar partitioned by `(bindingId, origin)` with login-response token scrubbing.
