# ADR 0005: Out-of-Band Write Confirmation & Vault Diagnostics

- **Status:** Accepted (Implemented in `v0.2.0`)
- **Superseded in part by:** `ADR-0012` (`v0.7.0`): the dialog now has `Deny` · `View Request…` · `Allow` buttons with a `0`-default duration field (replacing `Allow Once` / `Allow (<ttl>s)`), shows the rendered request content (query values and body) instead of query keys and body size, passes the message via a `0600` file instead of `argv`, and uses one 180s decision deadline per request covering queue wait, dialogs, and the viewer (replacing the separate 45s queue and dialog caps; CLI UDS timeout 330s). The approval TTL is the whole number of seconds the user enters (`0` = this request only, max = the effective `confirmTtlSeconds`). Pipeline order, the bounded FIFO queue (`MAX_PENDING_CONFIRMATIONS = 8`), approval cache keys, and vault diagnostics below are unchanged.
- **Date:** 2026-11-28
- **Builds On:** `ADR-0001` (UDS & Host-Pinned Auth), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0004` (Embeddable Single-File Distribution)

## Context and Problem Statement
Through `v0.1.4`, `skill-auth-proxy` (`sap`) enforces static method/path allowlists and denylists (`bindings.<id>.policy`) and verifies vault-carried origin binding at credential fetch time. Two operational and security gaps remain for everyday agent use:

1. **Unattended State-Changing Writes:** Once a binding allows `POST`, `PUT`, `PATCH`, or `DELETE` on a path pattern, any agent (including a prompt-injected one) can execute writes silently without human awareness or per-action approval. Furthermore, when a cold request triggers a biometric/unlock prompt from an interactive provider (`provider.mayPromptUser === true`, e.g., 1Password TouchID), the OS prompt gives the user no context about *which* binding or origin triggered it.
2. **Shallow Pre-Flight Diagnostics:** `sap doctor` currently validates local binaries, socket/file permissions, and `hosts.json` schema, but cannot verify that configured vault items actually exist, have valid `sap_allowed_origin` / URL metadata matching `hosts.json`, or contain the required auth fields—nor can it check ancestor path hygiene, stale daemon config, or upstream TLS reachability. Meanwhile, `sap unlock` lacks an explicit `--all` flag and returns minimal per-binding diagnostics.

An independent Pro-tier architectural and security review evaluated this design against **Security**, **Lightweight**, and **Convenience**, catching key edge cases—including AppleScript `cancel button "Deny"` throwing error `-128` (`osascript` exit `1`), wildcard/`DELETE` default-TTL scope widening, overlapping-TTL cache updates, unbounded FIFO queue DoS and client-disconnect phantom writes, `udsRequest` timeout math (`125s > 120s`), `EPERM` `v0.1.4` daemon upgrades during `sap doctor --vault`, stale in-memory daemon config detection, `Content-Type`/Unicode dialog spoofing, macOS `/var`/`/private/tmp` ancestor hygiene, and `v0.5` cross-UID Aqua session boundaries—all of which are incorporated below.

## Decision Drivers
* **Lightweight:** Zero npm runtime dependencies; native macOS UI via `/usr/bin/osascript` (Apple-signed, SIP-protected, root-owned) with clean dependency injection (`confirmImpl`/`notifyImpl`) for cross-platform unit tests.
* **Security (Fail-Closed by Default):** Never interpolate untrusted request data into AppleScript source code; default dialog buttons to `Deny`; serialize and bound dialogs to prevent clickjacking/dialog storms; abort active/queued prompts on client disconnect or daemon shutdown; fail closed on overlapping allow rules, timeouts, and headless/non-macOS environments when `confirm: "dialog"` is configured; keep secret values strictly inside the `env -i` daemon process during `sap doctor --vault`.
* **Convenience:** Zero breaking changes to `v0.1.x` `hosts.json` configs or `SAP_PROTOCOL_VERSION = 1`; short-lived per-template approval caching (default `120`s on specific/`*` rules, `0`s by default on `**`/`DELETE` unless explicitly opted in) so repetitive write workflows do not cause prompt fatigue; fast, non-interactive `sap doctor` by default with explicit opt-in flags (`--vault`, `--probe`) for interactive or network checks.

## Decision Outcome

### 1. Policy Schema Extensions (`src/proxy/router.mjs`)
Extend `hosts.json` top-level keys and `policy.allow[]` entries (strictly validated by `assertNoUnknownKeys`):

```json
{
  "notifications": true,
  "providers": { "1password": { "account": "my.1password.com" } },
  "bindings": {
    "github-personal": {
      "origin": "https://api.github.com",
      "secret": { "vault": "Private", "itemId": "GitHub-PAT" },
      "auth": { "type": "bearer", "field": "token" },
      "policy": {
        "allow": [
          { "methods": ["GET"], "paths": ["/repos/*/*/issues"] },
          {
            "methods": ["POST", "PATCH"],
            "paths": ["/repos/*/*/issues", "/repos/*/*/issues/*"],
            "confirm": "dialog",
            "confirmTtlSeconds": 120
          },
          {
            "methods": ["POST"],
            "paths": ["/repos/*/*/issues/*/comments"],
            "confirm": "notify"
          }
        ]
      }
    }
  }
}
```

* **Top-Level `notifications` (optional):** Must be a strict boolean (`typeof rawConfig.notifications === 'boolean'`; rejects `null`, `"false"`, `0`, etc.; default `true`). Controls macOS pre-prompt notification banners for cold interactive provider fetches (`provider.mayPromptUser === true`). Setting `notifications: false` silences pre-prompt banners without affecting explicit `policy.allow[].confirm: "notify"` rules.
* **`policy.allow[].confirm` (optional):** Must be `"dialog"` or `"notify"`, permitted on any allowed HTTP method (including `GET` for sensitive reads). Omitting it preserves `v0.1.x` behavior (no confirmation).
* **`policy.allow[].confirmTtlSeconds` (optional):** Integer `0 <= confirmTtlSeconds <= 900` (capped at 15 minutes to match the daemon's idle auto-shutdown window). **Rejected at config load** if `confirm !== "dialog"`.
  * **Safe Defaulting:** When `confirm === "dialog"` and `confirmTtlSeconds` is omitted: defaults to **`120`s** for specific or single-segment (`*`) path patterns on non-`DELETE` methods, and **`0`s** (prompt every time) if the matched pattern contains `**` or the request method is `DELETE`. Users may still explicitly set `confirmTtlSeconds` (including `0` to always prompt, or a positive integer on `DELETE`/`**` if intentionally desired).
* **Fail-Closed Rule-Overlap Precedence:** `evaluatePolicy(policy, method, segments)` evaluates `policy.deny` first (unchanged), then collects **all** matching `policy.allow[]` rules (rather than stopping at the first match):
  * If **any** matching rule specifies `confirm: "dialog"`, effective mode is `"dialog"`.
  * Else if **any** matching rule specifies `confirm: "notify"`, effective mode is `"notify"`.
  * Else effective mode is `null`.
  * For `"dialog"`, normalize every matched pattern across all matching `dialog` rules via `'/' + splitPattern(p).join('/')`, deduplicate per `(normalizedPattern)` retaining the **minimum** rule TTL for that pattern, and compute `effectiveTtlSeconds = Math.min(...matchedPatternTtls)` (shortest TTL wins; `0` disables caching).

### 2. Native Out-of-Band Confirmation & Approval Cache (`src/proxy/confirm.mjs`)
* **Request Pipeline Order (`src/proxy/daemon.mjs`):**
  1. `routeRequest()` (origin/binding resolution, path/query/header validation, policy evaluation).
  2. `readRequestBody()` (enforces `maxRequestBodyBytes` before prompting the human).
  3. **Confirmation Gate (`confirmRequest()`):** Runs **before** `vault.resolveCredentials()`, so denied, timed-out, or disconnected writes never touch the secret provider or load credentials into memory.
  4. `vault.resolveCredentials()` (with pre-prompt notification if cold and `provider.mayPromptUser === true`).
  5. `forwardUpstream()`.
* **Safe Static AppleScript (`osascript`) & Error-Code Handling:**
  * Resolve `/usr/bin/osascript` via `resolveSystemBinary('osascript', { dirs: ['/usr/bin'], strictRoot })`.
  * Execute a **fixed static AppleScript** (`on run argv ... end run`) via `execFile(osascriptBin, ['-e', STATIC_SCRIPT, '--', ...args], { env: buildCleanEnv(), signal })`. Untrusted request fields are **never** interpolated into script source.
  * Call `activate` before `display dialog` so the prompt surfaces reliably above Terminal/IDE windows instead of silently timing out in the background, paired with `default button "Deny" cancel button "Deny"` so accidental `Return`/`Esc` keystrokes always deny.
  * Wrap `display dialog` in `try ... on error errMsg number errNum` because `cancel button "Deny"` throws AppleScript error `-128` (`User canceled.`, exiting `1`) rather than returning a record:
    * `errNum = -128` or button `"Deny"` -> stdout `"DENIED"` -> HTTP `403 confirmation_denied`.
    * `gave up of res is true` -> stdout `"TIMEOUT"` -> HTTP `408 confirmation_timeout`.
    * Button `"Allow"` or `"Allow Once"` -> stdout `"ALLOW_ONCE"` (proceed without caching).
    * Button equals script-constructed `"Allow (" & ttlSec & "s)"` (only offered when `effectiveTtlSeconds > 0`) -> stdout `"ALLOW_TTL"` (proceed and cache).
    * Any other error (e.g., `-1713 No user interaction allowed`) or non-zero exit / unexpected stdout -> HTTP `403 confirmation_unavailable`.
  * **Anti-Spoofing Display Sanitization:**
    * Display strictly structured lines: `Binding`, `Origin`, `Request` (`METHOD pathname`), `Query keys` (keys only, never values), `Body` (`<N> bytes` + **MIME essence only** `type/subtype`, ASCII-safe, max 64 chars—never raw body text or `Content-Type` parameters), and—when `effectiveTtlSeconds > 0`—`Cache scope: <METHOD> <patterns> (<ttl>s)`.
    * Sanitize all display strings: strip control chars, `\p{Cf}`, `\p{Cs}`, combining-mark (`\p{Mn}`) floods, and invisible fillers (`\u3164`, etc.); normalize `\p{Zs}` whitespace to single ASCII spaces; cap `pathname` at 256 chars, each query key at 48 chars, and total `queryKeys` at 128 chars.
* **Bounded FIFO Dialog Queue, Client Disconnect, & Shutdown Hygiene:**
  * Serialize all `confirm: "dialog"` prompts through a single daemon-wide FIFO queue (`MAX_PENDING_CONFIRMATIONS = 8`; overflow fails immediately with HTTP `429 confirmation_queue_full`).
  * Cap queue wait time at `45_000`ms (`408 confirmation_timeout`) and active dialog timeout at `45_000`ms (`giving up after 45` + Node `AbortController` 5s grace). Raise default `udsRequest` timeout in `src/shared/runtime.mjs` from `80_000`ms to `150_000`ms (keeping `/__health` at `1500`ms) so `confirm (50s) + vault (45s) + upstream (30s)` never triggers premature CLI `ETIMEDOUT`.
  * Re-check the approval cache *after* acquiring the queue lock so queued requests matching a just-granted `"Allow (<ttl>s)"` proceed immediately without re-prompting.
  * Attach `res.on('close', () => { if (!res.writableEnded) ... })` to evict queued entries immediately and abort active `osascript` children (`SIGTERM`, then `SIGKILL` after 1s), preventing phantom dialogs or writes for disconnected clients (`confirmOutcome: "client_disconnected"`).
  * Abort all pending/active confirmations in `daemon.mjs` `shutdown()` (`SIGTERM`/`SIGINT`) so `sap stop` and version upgrades never hang on an open dialog.
  * Track `pendingConfirmations` in `daemon.mjs`: `GET /__health` reports `busy: true` and the idle auto-shutdown timer defers shutdown while any confirmation is pending.
* **Per-Template Approval Cache:**
  * Keyed by `${bindingId}\0${method}\0${normalizedPattern}` for each matched `confirm: "dialog"` pattern.
  * A request is cache-approved **only if every** matched `dialog` pattern for the request has an unexpired cache entry.
  * Never write cache entries when `effectiveTtlSeconds === 0` or `"Allow Once"` is chosen. On `"Allow (<ttl>s)"`, update each matched pattern's expiry to `Math.min(now + patternRuleTtl * 1000, Math.max(existingExpiresAt ?? 0, now + effectiveTtlSeconds * 1000))` so broader rules are never truncated and narrower rules are never extended beyond their own `confirmTtlSeconds`.
  * In-memory only (cleared on daemon stop/restart; evicted by the existing 60s timer).
* **Error Contract & Platform / `v0.5` Session Boundaries:**
  * All confirmation error responses (`403`, `408`, `429`) include `x-skill-proxy-error: 1` (preserving the `0` stdout bytes error contract in `bin/sap`).
  * `confirm: "dialog"` fails closed (`403 confirmation_unavailable`) on non-macOS, headless/SSH sessions, or missing `/usr/bin/osascript`.
  * **macOS Aqua Session Boundary (`v0.5` note):** `osascript` dialogs require the daemon to run in the console user's Aqua GUI session (Standard, Workspace-Sandboxed, and user-UID `/Library/LaunchAgents` profiles). A future cross-UID `LaunchDaemon` in `v0.5` would need an Aqua UI bridge to support `confirm: "dialog"`.
  * `confirm: "notify"`: bounded `1500`ms timeout, capped at `MAX_CONCURRENT_NOTIFICATIONS = 4` (overflow logged as `"notify_throttled"`), best-effort (failures logged as `"notify_failed"` in `audit.jsonl` without blocking the request).

### 3. Pre-Prompt Notification Banner for Interactive Providers
* When top-level `hosts.json` `notifications` is `true` (default), `vault.resolveCredentials()` experiences a cache miss (or `force: true`), and `provider.mayPromptUser === true`, invoke an optional `onBeforeInteractiveFetch({ bindingId, origin, providerId })` hook inside the `rawItemLocks` singleflight path (so N coalesced requests emit at most **1** notification).
* On macOS, `daemon.mjs` wires this hook to a fire-and-forget `display notification` banner (static `on run argv`, `1500`ms timeout, shared concurrency cap, never leaking `vault`, `itemId`, or `account`):
  * Title: `skill-auth-proxy`, Subtitle: `Unlocking <bindingId>`, Message: `Authenticating <origin> via <providerId>`.
* Suppressed during `POST /__verify` (explicit user-initiated `sap doctor --vault`) to avoid N sequential Notification Center banners. Silently no-ops on non-macOS or when `osascript` is unavailable; injected as a no-op stub in unit tests so `npm test` never spams macOS Notification Center.

### 4. Enhanced `sap doctor`, `POST /__verify`, & `sap unlock --all`
* **CLI Grammar (`bin/sap`):**
  * Support `sap unlock [--all | binding...]` and `sap doctor [--vault] [--probe] [binding...]` in any position relative to `--socket`.
  * Reject `--all` combined with positional binding IDs; reject positional binding IDs on plain `sap doctor` (neither `--vault` nor `--probe`); validate all positional binding IDs against `BINDING_ID_RE`.
  * Keep all `sap doctor` check failures inside the `stdout` JSON report (exit `1`, `stderr === ''`); reserve exit `2` + `stderr` exclusively for CLI syntax/argument errors.
* **`sap unlock --all` & `originSource` Preservation (`src/proxy/vault.mjs`, `src/proxy/daemon.mjs`):**
  * Preserve `originSource` (`"sap_allowed_origin" | "urls"`) on cached credentials in `vault.mjs` (never forwarded as an HTTP header).
  * Enrich `POST /__unlock` per-binding success results with `{ ok: true, provider, originSource }` (zero secret values or coordinates; backwards-compatible with `v0.1.4` clients).
* **Stale Config Detection (`GET /__health`):**
  * Include non-sensitive `configHash` (SHA-256 hex digest of `hosts.json` loaded at startup) in `GET /__health`. `sap doctor` compares `health.configHash` against the current `hosts.json` on disk and warns when the running daemon has stale config (`Run: sap restart`).
* **Always-On Local Hygiene Checks in `sap doctor` (`src/cli/doctor.mjs`):**
  * Preserve existing check names (`node_binary`, `socket_path`, `hosts_permissions`, `config_schema`, `provider_<id>`, `daemon`).
  * **`path_hygiene`:** Verify runtime dir (`path.dirname(socketPath)`), `audit.jsonl`, and `daemon.err.log` (when present—gracefully tolerating `ENOENT` for not-yet-created artifacts) have private ownership/modes (`0700` / `0600`) and no symlinks. Walk ancestor directories of `configPath` and `socketPath` up to `/`: fail on world-writable non-sticky ancestors (allowing sticky `01000` shared system dirs like `/private/tmp`), and distinguish user-space symlinks (e.g., `~/.config`) from OS-managed root symlinks (`/var -> private/var`, `/tmp -> private/tmp`) with accurate remediation.
  * **`confirm_dialog`:** If any binding configures `confirm: "dialog"` or `confirm: "notify"`, verify `/usr/bin/osascript` via `resolveSystemBinary` (failing `doctor` on non-macOS or missing binary when `confirm: "dialog"` is configured; warning for `confirm: "notify"`).
* **Opt-In Deep Vault Linting (`sap doctor --vault [binding...]`):**
  * Runs local checks first (`node_binary`, `socket_path`, `hosts_permissions`, `config_schema`); only invokes `ensureProxy()` if they pass (keeping all failures inside `doctor`'s `stdout` JSON report).
  * Verifies `compareSemver(health.version, '0.2.0') >= 0` before calling `POST /__verify`; if `EPERM` (root-owned `v0.1.4` daemon) or prerelease policy prevented auto-upgrade, reports `daemon_upgrade_required` cleanly inside `doctor`'s JSON output instead of falling through into `400 missing_origin`.
  * Adds internal control endpoint `POST /__verify` (gated on absent `X-SAP-*` headers, using `Object.create(null)` + `Object.hasOwn`) in `daemon.mjs` so credentials **never** leave the `env -i --disable-sigusr1` daemon. Runs `vault.resolveCredentials(binding, { force: true, notify: false })` per binding, returning `{ ok, results: { [id]: { ok, provider, originSource, warning?, error?, reason?, remediation? } } }`, emitting a non-fatal `warning` when `originSource === "urls"` recommending an explicit `sap_allowed_origin` custom field.
  * `SAP_PROTOCOL_VERSION` remains `1` (additive endpoint; `v0.2.0` CLI auto-upgrades older user-owned `v0.1.x` daemons via `ADR-0004`).
* **Opt-In Upstream Readiness Probe (`sap doctor --probe [binding...]`):**
  * Runs strictly in `doctor.mjs` (never adds `/__probe` to the daemon); rejects unknown binding IDs.
  * Performs an **unauthenticated** `HEAD <origin>/` (`redirect: "manual"`, 5s timeout, zero credentials sent, `await res.body?.cancel().catch(() => {})`, ignoring all response headers) per unique selected origin to verify DNS, TLS, and reachability. Any HTTP status (including `401`/`403`/`404`/`405`) counts as reachable (`ok: true`, `{ status, latencyMs }`); network/TLS/timeout errors fail with sanitized `cause.code`.
* **Audit Log Enrichment (`src/proxy/forward.mjs`):**
  * Include optional `confirmMode` (`"dialog" | "notify" | null`) and `confirmOutcome` (`"approved" | "approved_cached" | "cached" | "denied" | "timeout" | "unavailable" | "queue_full" | "client_disconnected" | "notified" | "notify_failed" | "notify_throttled" | null`) on audit records when confirmation applies.

## Security Invariants & Threat Mitigations

| Threat / Edge Case | Mitigation |
| :--- | :--- |
| AppleScript injection via crafted URL path/query | Static `on run argv` script; untrusted values passed only as `execFile` argv elements, never interpolated into script source. |
| `cancel button "Deny"` throwing AppleScript `-128` | `try ... on error errMsg number errNum` maps `-128` -> `"DENIED"` (`403 confirmation_denied`), distinct from `-1713` (`403 confirmation_unavailable`). |
| Accidental write approval (pressing Enter while typing) | `activate` + `default button "Deny" cancel button "Deny"` on all confirmation dialogs. |
| Prompt-injected body / `Content-Type` / Unicode spoofing | Dialog displays body byte length + MIME essence only (`type/subtype`, max 64 chars); strips `\p{Cf}`/`\p{Cs}`/combining-mark floods/fillers and length-caps path/query keys. |
| Modal dialog storm, clickjacking, or phantom writes | Bounded FIFO queue (`MAX_PENDING_CONFIRMATIONS = 8`, `429`), cache re-checked under lock, `res.on('close')` + `shutdown()` abort active `osascript` children (`SIGTERM`/`SIGKILL`). |
| Overlapping `policy.allow[]` rule shadowing `confirm: "dialog"` | Evaluate **all** matching allow rules; `"dialog"` overrides `"notify"` overrides none; `min(confirmTtlSeconds)` wins. |
| Wildcard/`DELETE` default-TTL over-caching & scope widening | Omitted `confirmTtlSeconds` defaults to `0` on `**` patterns and `DELETE` (`120`s otherwise); cache keyed per normalized `(bindingId, method, pattern)` requiring every matched `dialog` pattern to be approved. |
| Headless / Linux / non-Aqua bypass of `confirm: "dialog"` | Fail closed with HTTP `403 confirmation_unavailable` (`x-skill-proxy-error: 1`, 0 stdout bytes). |
| Credential exposure to CLI shell during `sap doctor --vault` | Vault verification executes exclusively inside the `env -i` daemon via `POST /__verify`; CLI receives only lint status + `originSource`. |

## Adversarial Test Requirements
1. **Policy Schema & Precedence:** Unknown keys in `hosts.json` / `policy.allow[]`; strict boolean validation on `notifications`; `confirmTtlSeconds` without `confirm: "dialog"`, out-of-bounds (`< 0`, `> 900`, non-integer); safe defaulting (`120`s on specific/`*` `POST`, `0`s on `**` and `DELETE` when omitted); overlapping rules (`dialog` + none -> `dialog`, `dialog` + `notify` -> `dialog`, two `dialog` rules -> `min(ttl)`).
2. **Dialog Security, Queueing, & Lifecycle:** Injection payloads (`" & do shell script ...`, quotes, backslashes), oversized `Content-Type` params, Unicode fillers/combining marks, and >256-char paths sanitized in argv; `DENIED` (`-128` -> `403`), `TIMEOUT` (`408`), `UNAVAILABLE` (`-1713` -> `403`), `429 confirmation_queue_full`; confirmation executes **before** `vault.resolveCredentials()` (0 vault calls on Deny); `res.on('close')` and `shutdown()` abort active/queued confirmations cleanly.
3. **Per-Template Approval Cache:** `Allow Once` does not cache; `Allow (<ttl>s)` caches normalized pattern keys, expires after TTL, preserves broader rule TTL without extending narrower rules, and does not leak across methods, bindings, trailing-slash variants, or non-matching overlapping patterns; queued requests reuse newly granted template approval.
4. **Pre-Prompt Notifications:** Fires once for N coalesced cold requests when `notifications: true` and `provider.mayPromptUser === true`; silent when `notifications: false`, on cache hit, when `mayPromptUser === false`, or during `POST /__verify`; concurrency cap and failure isolation.
5. **Diagnostics & Unlock:** `sap unlock --all` (and rejection of `--all` + binding IDs); `sap doctor` `path_hygiene` (`ENOENT`, sticky `/private/tmp`, symlinked user dir, world-writable `audit.jsonl`), `configHash` stale-daemon warning, `sap doctor --vault` via `POST /__verify` (explicit `sap_allowed_origin` pass, `urls` fallback warning, `origin_mismatch` / `secret_missing` failure, `EPERM` `v0.1.4` `daemon_upgrade_required`, zero secret leakage); `sap doctor --probe` (TLS/HTTP reachability with zero auth headers sent, unknown binding rejection).
