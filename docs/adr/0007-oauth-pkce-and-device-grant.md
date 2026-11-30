# ADR 0007: Human-Initiated OAuth 2.1 + PKCE, Device Grant, & Vault-Backed Token Rotation

- **Status:** Accepted (Implemented in `v0.4.0`)
- **Date:** 2026-11-28
- **Builds On:** `ADR-0001` (UDS & Host-Pinned Auth), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0004` (Embeddable Single-File Distribution), `ADR-0005` (Write Confirmation & Vault Diagnostics), `ADR-0006` (GraphQL Policy & Trusted Documents)

## Context and Problem Statement
Through `v0.3.0`, `skill-auth-proxy` (`sap`) supports static vault credentials (`bearer`, `basic`, and custom `header`) via a strictly read-only secret provider interface (`ADR-0003`). However, many SaaS and enterprise APIs (e.g., Notion, Linear OAuth apps, Google Workspace, Atlassian Cloud, Slack, Jira) either require OAuth 2.0/2.1 user delegation or mandate short-lived access tokens paired with rotating refresh tokens.

Supporting OAuth in an AI coding-agent proxy introduces five acute security and operational hazards:
1. **Unattended Browser Popup Storms & Agent Phishing:** Traditional OAuth CLI wrappers launch a browser automatically whenever a request lacks a valid token. In an autonomous agent environment, background API calls (or prompt-injected URLs) popping open unexpected browser consent screens create clickjacking, phishing, and workflow-disruption hazards—or hang non-interactive agent subshells indefinitely.
2. **Secret Leakage Across the CLI / Daemon Boundary & Process Table:** Exchanging authorization codes or refreshing tokens inside the user/agent CLI process would expose `client_secret`, `code_verifier`, `access_token`, and `refresh_token` to untrusted CLI environments (`NODE_OPTIONS`, inspector attachment) and break `v0.5` Hardened Profile deployments where `hosts.json` is `0600 root:wheel`. Conversely, persisting rotated tokens via naive `op item edit <id> field=secret` arguments leaks plaintext tokens into the OS process table (`ps` / `KERN_PROCARGS2`).
3. **Confused-Deputy `tokenUrl` / `deviceAuthorizationUrl` Exfiltration & Vault Clobbering:** If `hosts.json` configures `origin: "https://api.example.com"` (matching `sap_allowed_origin`) alongside an untrusted `tokenUrl` or `deviceAuthorizationUrl`, contacting those endpoints without verifying their origins against vault-carried origin metadata would recreate the `T1` secret-oracle / phishing bypass defeated in `ADR-0001`. Similarly, updating a vault item via `writeItem` before verifying `sap_allowed_origin`—or overwriting a 1Password item containing passkeys, `UNKNOWN` browser fields, or file attachments via JSON templates—could corrupt unrelated vault items.
4. **OAuth 2.1 Refresh-Token Reuse Revocation & Mid-Write Shutdown:** Under OAuth 2.1 refresh token rotation, concurrent expired requests racing to refresh the same `refresh_token` trigger server-side reuse detection and revoke the entire grant family. Likewise, an idle shutdown or signal during persistence after the upstream IdP has rotated a refresh token can permanently orphan the new grant.
5. **Loopback, DNS-Rebinding, Mix-Up, & Terminal-Escape Attacks:** Binding `localhost` instead of literal `127.0.0.1` exposes loopback callbacks to dual-stack/hosts hijacking (RFC 8252 §8.3); skipping `Host` header validation exposes loopback listeners to DNS rebinding; omitting RFC 9207 `iss` checks enables multi-IdP mix-up attacks; passing unvalidated upstream URLs to macOS `/usr/bin/open` risks non-HTTPS LaunchServices scheme/file execution; and printing unsanitized `user_code` strings from Device Grant endpoints risks ANSI terminal escape injection.

An independent Pro-tier adversarial security and architecture review evaluated this design against **Security**, **Lightweight**, and **Convenience**, catching critical edge cases—including `--device`/`--no-browser` non-TTY guard bypasses, unauthenticated UDS `/__oauth/*` account fixation by sandboxed agents (requiring per-daemon `0600` `login.token` proof-of-filesystem gating), 2-tier `oauthRefreshLocks` $\prec$ `authLocks` lock ordering to prevent self-deadlock, `127.0.0.1:<port>` `Host` header DNS-rebinding checks and CLI-side `state` pre-validation, stream-capped `64 KiB` OAuth JSON responses, case-insensitive `token_type` (`"bearer"`), RFC 6749 §2.3.1 `application/x-www-form-urlencoded` `client_secret_basic` encoding parity, `op item edit` UUID (`rawItem.id`) TOCTOU pinning, `UNKNOWN`-field and `child.stdin` `EPIPE` guards, `writeSafety` normalization metadata, `${itemKey}\0${tokenField}`-keyed `unpersistedRotatedTokens` shared-item cache invalidation, unconditional `deviceAuthorizationUrl` origin verification, and `220_000`ms `udsRequest` `401`-retry timeout math—all of which are incorporated below.

## Decision Drivers
* **Security (Fail-Closed by Default):** Unauthenticated OAuth requests from agents fail immediately with `401 auth_required` (`0` stdout bytes, zero browser activity). `sap login` unconditionally requires an interactive human TTY and authenticates `/__oauth/*` UDS control calls with a `0600` `login.token` file unreadable to sandboxed agents. The `env -i --disable-sigusr1` daemon never opens TCP listening sockets or browser windows, yet exclusively owns `code_verifier`, `client_secret`, `device_code`, `access_token`, `refresh_token`, token HTTP exchanges, and vault `writeItem` persistence. Vault-carried origin binding (`sap_allowed_origin` / `urls[]`) is enforced on both reads and writes across `binding.origin` and all configured OAuth endpoint origins.
* **Lightweight:** Zero npm runtime dependencies (`node:crypto`, `node:http`, `node:child_process`, global `fetch` only, static top-level `node:*` imports); bundles cleanly into unminified `dist/sap.mjs`.
* **Convenience & Coexistence:** Clean `sap login [--device | --no-browser] <binding>` workflow with automatic headless/SSH fallback to RFC 8628 Device Grant when configured; transparent singleflight background token refresh; `SAP_PROTOCOL_VERSION = 1` backwards compatibility with `v0.1.x`–`v0.3.0` consumer plugin bundles and forward compatibility with `v0.5` Hardened Profile.

## Decision Outcome

### 1. OAuth 2.1 Schema Extensions & Writable Provider Contract

#### 1.1 `hosts.json` `auth.type = "oauth"` Schema (`src/proxy/router.mjs`)
Extend `bindings.<id>.auth` with `type: "oauth"` (strictly validated via `assertNoUnknownKeys`):

```json
{
  "providers": {
    "1password": { "account": "my.1password.com" }
  },
  "bindings": {
    "linear-oauth": {
      "origin": "https://api.linear.app",
      "secret": {
        "vault": "Work",
        "itemId": "Linear-OAuth"
      },
      "secretTtlSeconds": 600,
      "auth": {
        "type": "oauth",
        "clientId": "0123456789abcdef",
        "authorizationUrl": "https://linear.app/oauth/authorize",
        "tokenUrl": "https://api.linear.app/oauth/token",
        "deviceAuthorizationUrl": "https://linear.app/oauth/device",
        "issuer": "https://linear.app",
        "scopes": ["read", "write"],
        "callbackPort": 0,
        "callbackPath": "/oauth/callback",
        "clientSecretField": "client_secret",
        "tokenEndpointAuthMethod": "client_secret_basic",
        "tokenField": "oauth_token"
      },
      "policy": {
        "allow": [
          { "methods": ["POST"], "paths": ["/graphql"] }
        ]
      }
    }
  }
}
```

* **`clientId` (required):** Non-empty string (`!CONTROL_RE.test(clientId)`, max 512 chars).
* **`assertCanonicalHttpsEndpointUrl(raw, label)`:** Validates `tokenUrl`, `authorizationUrl`, and `deviceAuthorizationUrl`:
  * Must be printable non-space ASCII (`^[\x21-\x7E]+$`), parse via `new URL(raw)`, use lowercase `https:` scheme and canonical lowercase host without default `:443` port (`raw.startsWith(u.origin)`), and omit userinfo (`username`/`password`), `#` fragments, `..` or `//` path segments, and trailing-dot hostnames.
* **`tokenUrl` (required):** Validated by `assertCanonicalHttpsEndpointUrl()`. Query parameters colliding (ASCII case-insensitively) with `{ grant_type, code, redirect_uri, client_id, client_secret, code_verifier, refresh_token, device_code, scope }` are rejected at config load.
* **`authorizationUrl` & `deviceAuthorizationUrl` (at least one required):** Optional individually so PKCE-only services and headless Device-Grant-only services both work; if **both** are omitted, `validateHostsConfig()` fails closed.
  * When `authorizationUrl` is present, query parameters colliding (ASCII case-insensitively) with `{ response_type, client_id, redirect_uri, state, code_challenge, code_challenge_method, scope }` are rejected at config load.
  * When `deviceAuthorizationUrl` is present, query parameters colliding (ASCII case-insensitively) with `{ grant_type, code, redirect_uri, client_id, client_secret, code_verifier, refresh_token, device_code, scope }` are rejected at config load.
* **`issuer` (optional):** Expected OAuth 2.0 Authorization Server Issuer Identifier (RFC 8414 §2 / RFC 9207). Must be printable non-space ASCII (`^[\x21-\x7E]+$`) parsing as a canonical `https:` URL with canonical lowercase origin (`raw.startsWith(u.origin)`), no userinfo, no query (`?`), no fragment (`#`), no `..` segments, and no trailing-dot hostname. Path components (e.g., `https://login.microsoftonline.com/common/v2.0` or `https://example.okta.com/oauth2/default`) are preserved verbatim without trailing-slash mutation because RFC 9207 §2.4 mandates exact string comparison.
* **`scopes` (optional, default `[]`):** Array of non-empty printable ASCII strings matching RFC 6749 §3.3 `scope-token` (`/^[!#-[\]-~]+$/`, no spaces, quotes, backslashes, or control characters), deduplicated in declaration order.
* **`callbackPort` (optional, default `0`) & `callbackPath` (optional, default `"/oauth/callback"`):**
  * **Both** `callbackPort !== undefined` and `callbackPath !== undefined` are rejected at config load when `authorizationUrl` is omitted.
  * `callbackPort` must be integer `0` (ephemeral OS-assigned port on `127.0.0.1`, RFC 8252 §7.3) or unprivileged fixed port `1024..65535`; privileged ports `1..1023` and non-integers are rejected.
  * `callbackPath` is validated with `assertPolicyPath()`, additionally rejecting `*` wildcards and `/__` reserved internal prefixes.
* **`clientSecretField` (optional, default `null`):** Vault field name holding `client_secret` for confidential/hybrid OAuth clients; omitted for public PKCE / Device Grant clients. Validated non-empty without control chars; must not equal `"sap_allowed_origin"` or `tokenField`.
* **`tokenEndpointAuthMethod` (optional):**
  * Defaults to `"none"` when `clientSecretField === null`, and `"client_secret_basic"` (RFC 6749 §2.3.1) when `clientSecretField !== null`.
  * Allowed values: `"none"` (valid **only** when `clientSecretField === null`), `"client_secret_basic"` (valid **only** when `clientSecretField !== null`; encodes `clientId` and `clientSecret` with RFC 6749 §2.3.1 `formUrlEncodeComponent()`), or `"client_secret_post"` (valid **only** when `clientSecretField !== null`; sends `client_secret` in POST form body). Used identically for both `POST tokenUrl` and `POST deviceAuthorizationUrl` (RFC 8628 §3.1).
* **`tokenField` (optional, default `"oauth_token"`):** Vault field label/ID storing the serialized OAuth token state JSON envelope. Must be a non-empty string without control chars and must not equal `"sap_allowed_origin"` or `clientSecretField`.
* **Read-Only Provider Fail-Closed Guard:** In `validateHostsConfig()`, after resolving the binding's provider from `PROVIDERS`, if `normalizedAuth.type === 'oauth'` and `typeof provider.writeItem !== 'function'`, config loading **fails closed immediately** with:
  `Secret provider "<providerId>" is read-only and cannot be used with auth.type "oauth" in bindings.<id> (provider lacks writeItem support)`.

#### 1.2 Optional `provider.writeItem` Capability & `1password` Stdin Template Implementation
* **Provider Registry Contract (`src/proxy/providers/`):**
  * Providers remain read-only by default (`writeItem` omitted). Writable providers export:
    `writeItem(secretCfg, patch, { verifyBeforeWrite, executor, signal, strictRoot }) -> Promise<VaultItem>`
    where `patch` is `{ fields: Record<string, string> }` (non-empty `Object.create(null)` / plain map of concealed field names to string values; `"sap_allowed_origin"` is unconditionally forbidden in `patch.fields`).
  * `doctorCheck(providerCfg, opts)` accepts `{ strictRoot, requiresWrite = false }` so writable providers can enforce minimum CLI/backend versions when OAuth bindings are configured.
  * `originRemediation(binding, requiredOrigins = [binding.origin])` formats all unique required origins for the binding (e.g., for `1password`: `Set custom field sap_allowed_origin="${requiredOrigins.join(', ')}" on the 1Password item.`, remaining byte-identical to `v0.1`–`v0.3` when `requiredOrigins.length === 1`).
* **`normalizeOpItem(rawItem)` `writeSafety` Metadata & `1password.writeItem` (`src/proxy/providers/1password.mjs`):**
  * **Never pass secret values on `op` command-line arguments** (world-readable via `ps` / `KERN_PROCARGS2`), and **never write temporary JSON template files to disk**.
  * **`normalizeOpItem(rawItem)` Enhancement:** In addition to `{ explicitOriginValues, fallbackUrls, fields }`, `normalizeOpItem` returns non-secret `writeSafety: { ok: boolean, code?: string, reason?: string }` inspecting `rawItem` before stripping provider-specific attributes:
    * Fails (`ok: false, code: 'op_unsafe_item_template'`) if `Array.isArray(rawItem.files) && rawItem.files.length > 0` (JSON templates cannot round-trip attached files).
    * Fails (`ok: false, code: 'op_unsafe_item_template'`) if any entry in `rawItem.fields` has `String(f.type || '').toUpperCase()` equal to `'PASSKEY'` (1Password JSON templates overwrite and destroy passkeys) or `'UNKNOWN'` (browser-saved items trigger `op item edit` identity-inconsistency failures).
    * Fails (`ok: false, code: 'op_concealed_field'`) if any existing entry in `rawItem.fields` has `f.value === '[concealed]'` (preventing unrevealed sibling secrets like `client_secret` from being overwritten with literal `"[concealed]"`).
    * Returning `writeSafety` on `VaultItem` enables `POST /__verify` (`sap doctor --vault`) and `POST /__oauth/init` pre-flight to lint write-safety in a single `op item get` call without breaking any existing `v0.1`–`v0.3` `VaultItem` consumers.
  * **In-Memory Read-Verify-Patch-Pipe Round-Trip (`op >= 2.23.0`):**
    1. **Read Revealed Item & Pin UUID:** Execute `op item get <secretCfg.itemId> --vault <vault> --account <account> --format json --reveal`. Validate `assertSafeOpArg(rawItem.id, 'rawItem.id')` (`502 op_invalid_json` if missing/unsafe) so step 5 targets the immutable item UUID `rawItem.id` rather than a mutable title in `secretCfg.itemId` (eliminating title-rename TOCTOU races between `get` and `edit`).
    2. **Unconditional Pre-Write Origin & Safety Verification:** Normalize via `normalizeOpItem(rawItem)`, invoke `verifyBeforeWrite(normalizedItem)` (`403 origin_mismatch` on failure—before any edit!), and assert `normalizedItem.writeSafety.ok === true` (throwing `VaultError(writeSafety.code, writeSafety.reason, 502, 'Use a dedicated 1Password API Credential or Password item without passkeys or file attachments.')` on failure). `writeItem` **never** creates, modifies, or echoes `sap_allowed_origin` or `urls[]`.
    3. **Ambiguity-Safe Field Upsert:** For each `[fieldName, value]` in `patch.fields`:
       * Reject `fieldName === 'sap_allowed_origin'` (`502 vault_forbidden_field`).
       * Find existing entries in `rawItem.fields` matching `f.label === fieldName || f.id === fieldName`.
       * Reject if any matched field has `f.id === 'sap_allowed_origin' || f.label === 'sap_allowed_origin'` (`502 vault_forbidden_field`).
       * `> 1` matches $\rightarrow$ fail closed with `502 ambiguous_field`.
       * `1` match $\rightarrow$ update `value` in a shallow-cloned `fields` array (setting `type: 'CONCEALED'` if `!f.purpose`).
       * `0` matches $\rightarrow$ append `{ id: fieldName, label: fieldName, type: 'CONCEALED', value }`.
    4. **Anonymous Kernel Pipe to `op item edit` (`EPIPE`-Safe):** Spawn `op item edit <rawItem.id> --vault <vault> --account <account> --format json` (`stdio: ['pipe', 'pipe', 'pipe']`, `env: buildCleanEnv()`, `timeout: 45_000`, `signal`) via `defaultOpExecutor(editArgs, { secret: secretCfg, stdin: jsonBuf, signal, strictRoot })`. Attach `child.stdin?.on('error', () => {})` before calling `child.stdin.end(jsonBuf)` so an early `op` exit never crashes the daemon with an unhandled `EPIPE` error. Return `normalizeOpItem(editedJson)`.

---

### 2. CLI $\leftrightarrow$ Daemon Trust Boundary, `login.token` Proof, & UDS Protocol

#### 2.1 Strict Separation of Responsibilities
To preserve `AGENTS.md` Rule 2 (*daemon never binds a TCP port*), lock sandboxed agents out of OAuth login control endpoints, keep all secret material inside the `env -i --disable-sigusr1` daemon, and remain compatible with `v0.5` Hardened Profile (`0600 root:wheel` `hosts.json`):

| Responsibility | Executes In | Rationale |
| :--- | :--- | :--- |
| Unconditional TTY check, CLI flag validation, headless/SSH detection | `sap login` CLI (`src/cli/login.mjs`) | Rejects non-TTY agent subshells before touching network or browser; daemon has no TTY. |
| Reading `0600` `~/.skill-auth-proxy/login.token` proof file | `sap login` CLI (`src/cli/login.mjs`) | Proves caller has host filesystem read access outside `v0.5` Seatbelt / workspace-only sandboxes. |
| Ephemeral/fixed `127.0.0.1` HTTP callback listener (`<= 120`s) | `sap login` CLI (`src/cli/login.mjs`) | Daemon (`src/proxy/`) **never** opens a TCP listening socket; Seatbelt-sandboxed agents (`v0.5`) have `(deny network-inbound)`. |
| System browser launch (`/usr/bin/open -u` / `/usr/bin/xdg-open`) | `sap login` CLI (`src/cli/login.mjs`) | Daemon **never** launches GUI browsers; background agent requests can never pop windows. |
| Generating `login.token`, reading `hosts.json`, vault pre-flight, `verifyVaultItemOrigin`, `client_secret` extraction | `env -i` Daemon (`src/proxy/oauth.mjs`) | Works when `hosts.json` is `0600 root:wheel` (`v0.5`); `client_secret` never leaves daemon RAM. |
| CSPRNG `state` (256-bit), PKCE `code_verifier` (256-bit) / `S256`, `device_code` storage | `env -i` Daemon (`src/proxy/oauth.mjs`) | Authorization `code` on loopback is useless without daemon-held `code_verifier` (+ `client_secret`). |
| `fetchOAuthJsonEndpoint`, RFC 9207 `iss` check, token refresh, `provider.writeItem` | `env -i` Daemon (`src/proxy/oauth.mjs`, `vault.mjs`) | Tokens never enter CLI/agent memory, stdout, stderr, or env; works when agent has UDS-only egress (`v0.5`). |

#### 2.2 Per-Daemon `0600` `login.token` Proof-of-Filesystem Gate (`daemon.mjs`)
* Because an agent inside a `v0.5` Seatbelt sandbox has UDS `connect` permission on `proxy.sock` (to execute `sap get`), an unauthenticated `/__oauth/*` endpoint on `proxy.sock` would let a sandboxed agent initiate Device Grant account fixation, trigger silent biometric prompts, or evict a human's active PKCE session.
* **Lifecycle:** Inside `proxy.listen(sockPath)`, after `validateSocketPath(sockPath)` verifies the `0700` parent runtime directory, the daemon generates a 256-bit CSPRNG token (`crypto.randomBytes(32).toString('base64url')`), writes it via `O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW` (`mode: 0o600`) to `path.join(path.dirname(sockPath), 'login.token')`, verifies `fstatSync(fd)` (`isFile()`, `uid === currentUid()`, `fchmodSync(fd, 0o600)`), and records `boundLoginTokenInode`. On `proxy.close()`, the daemon unlinks `login.token` only if `fs.lstatSync(loginTokenPath).ino === boundLoginTokenInode`.
* **Verification:** Every `POST /__oauth/*` request must supply `loginToken` as a string field inside its JSON request body (keeping zero `X-SAP-*` headers so `isInternalControl` isolation is preserved). Before touching any binding, session, or provider, the daemon validates `loginToken` against its in-memory `Buffer` via length-checked `crypto.timingSafeEqual`, failing closed with `403 oauth_login_token_invalid` on missing or mismatched values. `loginToken` is never logged or echoed.
* *(Note for `v0.5` Hardened Profile: Seatbelt profiles deny `(file-read* (subpath ".../.skill-auth-proxy"))` while allowing `(network-outbound (remote unix-socket (path-literal ".../proxy.sock")))`, blocking sandboxed agents from reading `login.token` while human terminals outside Seatbelt read it via `verifyPrivateFile`.)*

#### 2.3 Internal UDS Control Endpoints (`src/proxy/daemon.mjs`, `src/proxy/oauth.mjs`)
All `/__oauth/*` endpoints require `isInternalControl === true` (zero `X-SAP-*` headers), validate `loginToken` first (`403 oauth_login_token_invalid`), parse JSON bodies capped at `16 KiB` into null-prototype checks (`Object.hasOwn`), and include `x-skill-proxy-error: '1'` on all `>= 400` responses:

1. **`POST /__oauth/init`** — Request: `{ loginToken, bindingId, mode: "auto" | "pkce" | "device", headless: boolean }`.
   * Validates `bindingId` exists (`404 unknown_binding`) and `binding.auth.type === 'oauth'` (`400 oauth_not_configured`).
   * Selects `"pkce"` or `"device"` (`400 oauth_pkce_not_configured` / `400 oauth_device_grant_not_configured` if the requested grant URL is absent; in `"auto"` mode, selects `"device"` when `!authorizationUrl` or when `headless === true && Boolean(deviceAuthorizationUrl)`).
   * **Live Pre-Flight Vault, Origin, & Safety Check (Bypasses `negativeCache`):** Reads live from the provider via `vaultResolver.preflightOAuthBinding(binding)` (`notify: false`, bypassing `negativeCache` so a just-remediated vault item works immediately without a 30s stall):
     * Enforces `verifyVaultItemOrigin` unconditionally against **all** configured origins in `getRequiredOriginsForBinding(binding)` (`binding.origin`, `new URL(tokenUrl).origin`, and—whenever `deviceAuthorizationUrl` is configured—`new URL(deviceAuthorizationUrl).origin`).
     * Enforces `vaultItem.writeSafety?.ok !== false` (`502 op_unsafe_item_template` / `op_concealed_field`).
     * If `clientSecretField` is configured, verifies `extractFieldValue(vaultItem, clientSecretField)` is `>= 8` bytes (`502 secret_missing` / `secret_too_short`).
   * For `"pkce"`: returns `{ ok: true, flow: "pkce", bindingId, origin, callbackPort, callbackPath }`.
   * For `"device"`: calls `fetchOAuthJsonEndpoint(deviceAuthorizationUrl, ...)` (authenticating with `tokenEndpointAuthMethod` identically to `POST tokenUrl`), stores pending session (`sessionId`, `deviceCode`, `interval`, `nextPollAt`, `expiresAt`), and returns `{ ok: true, flow: "device", sessionId, bindingId, origin, verificationUri, verificationUriComplete, userCode, expiresIn, interval }` (`deviceCode` is **never** returned).
2. **`POST /__oauth/pkce/start`** — Request: `{ loginToken, bindingId, port }`.
   * Validates `port` (`1024..65535`, matching `binding.auth.callbackPort` when non-zero), generates `sessionId` (128-bit hex), `state` (256-bit `base64url`), `codeVerifier` (256-bit `base64url`, 43 chars), `codeChallenge` (`SHA-256` `base64url`, `S256`), and `redirectUri = "http://127.0.0.1:" + port + callbackPath`.
   * Evicts any prior pending session for `bindingId`, enforces `MAX_PENDING_OAUTH_SESSIONS = 4` (`429 oauth_too_many_sessions`), arms a **120-second** hard daemon-side session expiry timer, and returns `{ ok: true, sessionId, state, authorizationUrl, redirectUri, expiresIn: 120 }` (`codeVerifier` is **never** returned).
3. **`POST /__oauth/pkce/complete`** — Request: `{ loginToken, sessionId, callbackQuery }`.
   * **Atomic Single-Use Consumption:** Immediately deletes `sessionId` from `pendingSessions` synchronously **before** any `await` (`404 oauth_session_not_found` if absent or already consumed; `408 oauth_login_timeout` if `now() >= session.expiresAt`).
   * Validates `callbackQuery` (no duplicate `state`/`code`/`iss`/`error`/`error_description` keys), constant-time `state` equality (`crypto.timingSafeEqual`), and RFC 9207 `iss` rules (§3.2). If `error` is present, fails closed (`403 oauth_authorization_denied` on `access_denied`, else `502 oauth_upstream_error`).
   * Calls `fetchOAuthJsonEndpoint(tokenUrl, ...)` sending `grant_type=authorization_code`, `code`, `code_verifier: session.codeVerifier`, and the **daemon-stored `session.redirectUri` verbatim** (never accepting `redirect_uri` from the CLI), plus client authentication per `tokenEndpointAuthMethod`.
   * Persists the token bundle via `vaultResolver.storeOAuthTokens()`, populates `positiveCache` (clearing `negativeCache` and stale shared-item cache entries; emitting a best-effort macOS notification if overwriting an already-authenticated binding when `state.notifications !== false`), logs `oauth.event = "login"` to `audit.jsonl`, and returns `{ ok: true, bindingId, origin, provider, originSource, flow: "pkce", expiresAt, hasRefreshToken }` (zero secret values).
4. **`POST /__oauth/device/poll`** — Request: `{ loginToken, sessionId }`.
   * Enforces `now() < session.expiresAt` (`408 oauth_device_code_expired`) and daemon-side rate limiting (`now() >= session.nextPollAt`; returns `{ ok: true, status: "pending", interval: session.interval, retryAfterMs }` without upstream network I/O if polled early).
   * Calls `fetchOAuthJsonEndpoint(tokenUrl, ...)` (`grant_type=urn:ietf:params:oauth:grant-type:device_code`); handles `authorization_pending`, `slow_down` (`session.interval = Math.min(session.interval + 5, 120)` permanently per RFC 8628 §3.5), `access_denied` (`403`), `expired_token` (`408`), and `200` token persistence + cache warm.
5. **`POST /__oauth/cancel`** — Request: `{ loginToken, sessionId }`.
   * Synchronously deletes any pending PKCE or Device session on CLI `SIGINT`/`SIGTERM` or listener failure (`{ ok: true }`).

* **Version & Bundle Sync (`package.json`, `src/shared/version.mjs`, `scripts/build.mjs`):** Bump both `package.json` `version` and `SAP_VERSION` to `'0.4.0'` (`SAP_PROTOCOL_VERSION` remains `1`). `src/proxy/oauth.mjs` and `src/cli/login.mjs` use static top-level `node:*` imports only so `dist/sap.mjs` builds with zero dynamic `import()` or `createRequire` shims. `sap login` verifies `compareSemver(norm.version, '0.4.0') >= 0` after `ensureRunning()`, failing cleanly with `daemon_upgrade_required` if an `EPERM` root-owned `< 0.4.0` daemon cannot be upgraded.

---

### 3. Human-Initiated Login (`sap login`), Loopback Hardening, & OAuth HTTP Client

#### 3.1 CLI Grammar, Unconditional TTY Enforcement, & Output Contract (`bin/sap`, `src/cli/login.mjs`)
* **Syntax:** `sap [--socket <path>] login [--device | --no-browser] <binding>` (flags accepted in any position after `login`; `-b`/`--binding` rejected; duplicate `--device` or duplicate `--no-browser` rejected with `exit 2`; combining `--device` and `--no-browser` rejected with `exit 2` because Device Grant never opens a browser; exactly one `<binding>` matching `BINDING_ID_RE` required).
* **Unconditional Interactive TTY Guard:** `bin/sap login` requires `Boolean(process.stdin.isTTY && process.stderr.isTTY)` across **all** modes—including `--device` and `--no-browser` (interactive SSH sessions allocate a TTY, whereas background agent subshells do not). If either stream is not a TTY, `sap login` exits immediately (`exit 2`, `0` stdout bytes, `stderr` JSON `{"error": "interactive_tty_required", ...}`) with **zero environment-variable or CLI-flag overrides** (`runLogin()` accepts `isInteractive` strictly as an internal JS parameter for automated tests).
* **Pipeline-Safe Output Contract:** Human progress messages (authorization URL, browser launch status, or Device Grant `verification_uri` + sanitized `user_code`) are written strictly to **`stderr`**. On success (`exit 0`), `stdout` emits only the non-sensitive JSON summary (`{ ok: true, bindingId, origin, provider, originSource, flow, expiresAt, hasRefreshToken }`). On failure (`exit 1` or `2`), `stdout` receives **0 bytes** and `stderr` receives structured JSON.

#### 3.2 Authorization Code + `S256` PKCE, Loopback DNS-Rebinding Defense, & RFC 9207 `iss`
* **Strict Literal `127.0.0.1` Listener & DNS-Rebinding Defense:**
  * Bound via `server.listen(callbackPort, '127.0.0.1')` — **never** `'localhost'`, `'0.0.0.0'`, or `'::'`.
  * Hard **120-second** wall-clock timeout (`LOGIN_TIMEOUT_MS = 120_000`, `.unref()`'d cleanup on settle) enforced in both the CLI listener and the daemon session. On timeout, `SIGINT`/`SIGTERM`, or valid callback, the CLI immediately closes the server (`server.close(); server.closeAllConnections?.()`) and calls `POST /__oauth/cancel` if uncompleted.
  * Socket & HTTP framing guards:
    * `maxHeadersCount = 32`, `headersTimeout = 5_000`, `requestTimeout = 5_000`, `keepAliveTimeout = 1_000`, total connection/request cap `MAX_LOOPBACK_REQUESTS = 16`.
    * **`Host` Header DNS-Rebinding Check:** Inspect `req.rawHeaders` to ensure strictly one `Host` header equal to `'127.0.0.1:' + actualPort` (`403` with `Connection: close` otherwise, without incrementing `invalidStateAttempts` or consuming the session).
    * Require `req.method === 'GET'` (`405` otherwise) and origin-form `req.url` (`req.url.startsWith('/') && !req.url.startsWith('//') && !req.url.includes('#') && Buffer.byteLength(req.url, 'utf8') <= 8192`; `400`/`414` otherwise).
    * Non-`callbackPath` requests (e.g., `/favicon.ico`) return `404` without affecting session state.
    * **CLI-Side `state` Pre-Check:** On `GET <callbackPath>`, parse query params, reject missing or duplicate `state` (`params.getAll('state').length !== 1`), and verify `state` matches the daemon-issued `expectedState` via length-checked `crypto.timingSafeEqual` **before** calling `POST /__oauth/pkce/complete`. Mismatches return `400` and increment `invalidStateAttempts` (aborting the listener with `400 oauth_callback_flood` after `MAX_INVALID_STATE_ATTEMPTS = 5`), ensuring stray local hits cannot prematurely burn the daemon's single-use session.
    * Completion HTML response sets `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Connection: close`, using static HTML text with **zero** reflection of URL parameters.
* **PKCE & RFC 9207 `iss` Validation:**
  * `S256` PKCE is mandatory (`code_challenge_method=S256`; `"plain"` never supported).
  * Daemon `POST /__oauth/pkce/complete` rejects duplicate `code`, `state`, `iss`, `error`, or `error_description` parameters (`400 oauth_duplicate_parameter`).
  * **When `binding.auth.issuer` is configured:** Callback **must** include `iss` (`400 oauth_missing_issuer`) matching `binding.auth.issuer` via exact string comparison (`iss === binding.auth.issuer`; `400 oauth_issuer_mismatch`).
  * **When `binding.auth.issuer` is omitted:** Callback without `iss` is accepted; if `iss` is present, it must parse as a canonical `https:` URL (no `?`, `#`, or userinfo) whose `origin` equals `new URL(binding.auth.authorizationUrl).origin` (`400 oauth_unexpected_issuer` otherwise).
* **Hardened Browser Launch:**
  * Executed only when `flow === 'pkce'`, `!noBrowser`, `isInteractive`, and not in an SSH session (`!SSH_CONNECTION && !SSH_CLIENT && !SSH_TTY`).
  * Re-validates `authorizationUrl` via `assertCanonicalHttpsEndpointUrl()` immediately before spawn.
  * On macOS, resolves `/usr/bin/open` via `resolveSystemBinary('open', { dirs: ['/usr/bin'] })` and spawns `execFile(openBin, ['-u', authorizationUrl], { env: buildCleanEnv(), timeout: 5_000 })`. On Linux, resolves `/usr/bin/xdg-open` via `resolveSystemBinary('xdg-open', { dirs: ['/usr/bin'] })` with `{ ...buildCleanEnv(), DISPLAY, WAYLAND_DISPLAY, DBUS_SESSION_BUS_ADDRESS }` (never caller `$BROWSER` or `$PATH`), degrading gracefully to printing the URL on `stderr` if spawn fails.

#### 3.3 RFC 8628 Device Grant & Bounded `fetchOAuthJsonEndpoint()`
* **Bounded OAuth Endpoint Client (`fetchOAuthJsonEndpoint` in `src/proxy/oauth.mjs`):**
  * Shared across **all** `POST deviceAuthorizationUrl` and `POST tokenUrl` (PKCE exchange, Device poll, and refresh) requests:
    * Enforces `method: 'POST'`, `Content-Type: application/x-www-form-urlencoded`, `Accept: application/json`, `redirect: 'manual'`, and a `15_000`ms `AbortController` timeout (`504 oauth_endpoint_timeout`).
    * Rejects any `3xx` redirect (`502 oauth_redirect_denied`, cancelling `res.body`).
    * Stream-reads decompressed chunks capped at **`MAX_OAUTH_RESPONSE_BYTES = 64 * 1024` (64 KiB)** (`502 oauth_response_too_large` on overflow, preventing OOM / gzip-bomb DoS).
    * Requires `application/json` MIME essence, strict UTF-8 decoding (`new TextDecoder('utf-8', { fatal: true })`), and a non-null plain JSON object (`502 oauth_invalid_json`).
    * Scrubs all network/JSON error messages, `cause.code`, and upstream `error_description` strings against `buildRedactionPatterns([clientSecret, basicComposite, refreshToken, accessToken, codeVerifier, deviceCode])`.
* **Device Grant Response Validation:**
  * `device_code`: non-empty string (`<= 4096` bytes), retained strictly in daemon RAM.
  * `user_code`: non-empty string (`<= 128` chars), sanitized via `sanitizeDisplayText()` (stripping ASCII/C1 controls, ANSI escapes, `\p{Cf}`, `\p{Cs}`) before returning to CLI.
  * `verification_uri`: validated via `assertCanonicalHttpsEndpointUrl()`.
  * `verification_uri_complete` (optional): accepted **only** if it passes `assertCanonicalHttpsEndpointUrl()` **and** shares the exact canonical `origin` of `verification_uri`; otherwise discarded.
  * `expires_in`: finite positive number clamped to `Math.min(expires_in, 900)` seconds; `interval`: integer seconds clamped to `[5, 60]`.

---

### 4. Unattended Runtime Resolution, 2-Tier Singleflight Rotation, & Scrubbing

#### 4.1 Immediate Fail-Closed `401 auth_required` & Token Response Validation
* Agent requests (`sap <method> <url>`) on an unauthenticated or revoked `oauth` binding:
  1. Never initiate login flows, loopback listeners, or browser launches.
  2. Enforce `verifyVaultItemOrigin` across all `getRequiredOriginsForBinding(binding)` first (`403 origin_mismatch` if invalid).
  3. Throw `new VaultError('auth_required', 'OAuth authentication required for binding "<id>"', 401, 'Run: sap login <id>')` when `tokenField` is absent/empty, expired without `refresh_token`, or rejected upstream with HTTP `400`/`401` `invalid_grant` / `unauthorized_client` (`x-skill-proxy-error: '1'`, `0` stdout bytes).
* **Token Response & Vault Envelope Rules:**
  * Upstream token responses must have HTTP `200`, `typeof access_token === 'string' && Buffer.byteLength(access_token, 'utf8') >= 8`, and **case-insensitive** `typeof token_type === 'string' && token_type.trim().toLowerCase() === 'bearer'` (normalized to `"Bearer"` in vault storage; `502 oauth_unsupported_token_type` otherwise).
  * When `expires_in` is present (`!== undefined && !== null`), require `typeof expires_in === 'number' && Number.isFinite(expires_in) && expires_in > 0 && expires_in <= 315_360_000` (`502 oauth_invalid_token_response` on `0`, negative, `NaN`, or non-number); omitted/null `expires_in` stores `expires_at: null`. Optional `refresh_token` when present must be a string `>= 8` bytes.
  * Stored JSON in `tokenField` (`{ v: 1, access_token, refresh_token, token_type: "Bearer", expires_at, issued_at, scope }`) is strictly validated on read (`502 oauth_corrupt_token_state` on malformed JSON or `v !== 1`). Since `v0.6` (ADR-0009 §4) the bundle also carries `cfg`, the issuing-config fingerprint; a missing or different `cfg` requires a fresh `sap login`.
  * Clock-skew leeway: `leewayMs = Math.min(60_000, Math.max(0, Math.floor((expires_at - issued_at) / 2)))`; `positiveCache` expiry is clamped to `Math.min(now() + secretTtlSeconds * 1000, expires_at - leewayMs)` whenever `expires_at !== null`.

#### 4.2 Deadlock-Free 2-Tier Lock Hierarchy & `unpersistedRotatedTokens` Lifecycle
* **Strict 2-Tier Lock Ordering (`oauthRefreshLocks` $\prec$ `authLocks` in `src/proxy/vault.mjs`):**
  * **Outer Lock (`oauthRefreshLocks`):** Keyed by `${providerId}\0${rawKeys.itemKey}`. Acquired by both OAuth refresh/flush in `resolveCredentials` and `storeOAuthTokens` (`sap login`), incrementing `pendingLocks` for the entire outer transaction so `GET /__health` reports `busy: true` and the 15-minute idle timer never kills the daemon mid-rotation.
  * **Inner Lock (`authLocks`):** Keyed by `${providerId}\0${rawKeys.authKey}` (when non-null). Acquired **only** inside a low-level `runProviderOp()` helper around individual `provider.fetchItem()` (`45_000`ms) and `provider.writeItem()` (`45_000`ms) calls—**never** held across `POST tokenUrl` network I/O (so unrelated bindings on the same 1Password account are never stalled by an upstream HTTP call) and **never** re-entered (eliminating self-deadlock).
* **Shared-Item Cache Invalidation & `unpersistedRotatedTokens` (`${itemKey}\0${tokenField}`):**
  * Key `unpersistedRotatedTokens` by `tokenSlotKey = "${providerId}\0${rawKeys.itemKey}\0${binding.auth.tokenField}"` so two bindings sharing one vault item with distinct `tokenField`s never collide.
  * Under `oauthRefreshLocks`:
    1. Re-check `positiveCache` (unless `forceRefreshAccessToken` matches the cached token).
    2. If `unpersistedRotatedTokens.has(tokenSlotKey)` exists from a prior transient `writeItem` failure, flush it via `provider.writeItem()` first before deciding whether another refresh is needed.
    3. Read live `VaultItem` via `runProviderOp(fetchItem)`, verify all required origins, and parse `tokenField`; if already fresh and `!== forceRefreshAccessToken`, cache and return without calling `tokenUrl`.
    4. Call `fetchOAuthJsonEndpoint(tokenUrl, ...)` (`grant_type=refresh_token`). Preserve prior `refresh_token` when the response omits `refresh_token`; replace when rotated (`>= 8` bytes).
    5. Stage `unpersistedRotatedTokens.set(tokenSlotKey, nextBundle)` in RAM, call `runProviderOp(writeItem)`, and delete `unpersistedRotatedTokens.delete(tokenSlotKey)` on success ( throwing `502 vault_write_failed` with remediation `"Unlock secret provider and run: sap unlock <binding>"` if `writeItem` fails, while keeping `unpersistedRotatedTokens` in RAM for recovery via `sap unlock`).
  * In `storeOAuthTokens` (`sap login`), retire any existing `unpersistedRotatedTokens.get(tokenSlotKey)` secrets into `retiredSecrets` and unconditionally `unpersistedRotatedTokens.delete(tokenSlotKey)` so fresh login state is never overwritten by stale unpersisted tokens.
  * On both `storeOAuthTokens` and refresh rotation, clear `negativeCache` and evict stale `positiveCache` entries (retiring outgoing tokens to `retiredSecrets`) across **all configured bindings** matching `(itemKey, tokenField)`.

#### 4.3 Bounded `401` Auto-Retry (`daemon.mjs`) & `220_000`ms Timeout Budget (`runtime.mjs`)
* When `routed.binding.auth.type === 'oauth'` and the initial `forwardUpstream()` returns `status === 401`:
  1. Unconditionally evict `positiveCache` for `binding.id` (retiring its secrets to `retiredSecrets`).
  2. If `cred.canRefresh === true` and `vaultResolver.claimOAuth401Retry(binding.id)` succeeds (**at most 1 forced refresh-and-retry per binding per 60s window**, and **at most 1 retry per HTTP request**):
     * Call `vaultResolver.resolveCredentials(binding, { forceRefreshAccessToken: cred.accessToken })`.
     * If refresh throws a `VaultError` (e.g., `401 auth_required` on `invalid_grant` or `502 vault_write_failed`), audit and return `sendProxyError(...)` (`x-skill-proxy-error: '1'` + remediation) rather than masking the failure behind the raw upstream `401`.
     * Replay `forwardUpstream()` **only** if `refreshed.accessToken !== cred.accessToken`, passing freshly computed `vaultResolver.getAllActiveSecrets()` and the buffered `reqBody` (without re-prompting `confirm: "dialog"`). If the replayed upstream call *also* returns `401`, evict `positiveCache` again and return that `401`.
* Raise default `udsRequest` timeout in `src/shared/runtime.mjs` from `150_000`ms to **`220_000`ms** (keeping `/__health` at `1_500`ms) so the worst-case `401` retry path (`confirm 50s + upstream 30s + refresh fetch 45s + token HTTP 15s + writeItem 45s + retry upstream 30s = 215s < 220s`) never hits premature client `ETIMEDOUT`.

#### 4.4 RFC 6749 §2.3.1 Form-Encoding & Multi-Encoding Secret Scrubbing (`forward.mjs`, `vault.mjs`)
* Define shared `formUrlEncodeComponent(s)` (`new URLSearchParams([['k', s]]).toString().slice(2)`) used for **both** constructing `client_secret_basic` (`Base64(formUrlEncodeComponent(clientId) + ":" + formUrlEncodeComponent(clientSecret))`) and populating `cred.secrets` (alongside raw `Base64(clientId + ":" + clientSecret)`), neutralizing 3-byte Base64 quantum shifts (`ADR-0001`).
* Add `formUrlEncodeComponent(raw)` and its lowercase `%xx` form to `buildRedactionPatterns()` in `src/proxy/forward.mjs` so `application/x-www-form-urlencoded` reflections (`+` for spaces, `! ' ( ) ~` differences vs `encodeURIComponent`) are scrubbed across all auth types.
* `vaultResolver.getAllActiveSecrets()` returns secrets from `positiveCache`, `unpersistedRotatedTokens`, and bounded `retiredSecrets` (`max 32` entries, expiring after `secretTtlSeconds`) covering `access_token`, `refresh_token`, `client_secret`, and `client_secret_basic` composites.

---

### 5. Diagnostics, `sap unlock`, Shutdown Hygiene, & Audit Log Integration
* **`GET /__health` & Shutdown Warning (`daemon.mjs`):** Add `authType: b.auth.type` to each binding entry and top-level `unpersistedOAuthCount: vaultResolver.getUnpersistedCount()`. Gate `busy` and `onIdle` on `oauthManager.getPendingCount() > 0`. In `proxy.close()`, if `unpersistedOAuthCount > 0`, emit a non-secret warning in `audit.jsonl` (`errorCode: "oauth_unpersisted_tokens_on_shutdown"`) and `process.stderr` naming affected `bindingId`s only.
* **`sap doctor` (`src/cli/doctor.mjs`, `1password.mjs`):**
  * `path_hygiene`: Check `checkOptionalPrivateFile(path.join(runtimeDir, 'login.token'))` (`0600`, non-symlink, `ENOENT`-safe when daemon is stopped) alongside `audit.jsonl` and `daemon.err.log`.
  * `provider_<id>`: Pass `{ requiresWrite }` when any binding on that provider uses `auth.type === 'oauth'`. For `1password`, when `requiresWrite === true`, verify `op --version` is `>= 2.23.0`.
  * `--vault` (`POST /__verify`): Strictly **non-mutating** check verifying `fetchItem`, `verifyVaultItemOrigin` across all `getRequiredOriginsForBinding(binding)`, `vaultItem.writeSafety`, optional `clientSecretField`, and `tokenField` state—reporting `oauthStatus: "authenticated" | "refreshable"` or `{ ok: false, error: "auth_required", remediation: "Run: sap login <id>" }`.
  * `--probe`: Includes unique `tokenUrl` and `deviceAuthorizationUrl` origins alongside `binding.origin` in unauthenticated `HEAD <origin>/` probes (`redirect: "manual"`, 5s timeout).
* **`sap unlock` & `audit.jsonl`:** `POST /__unlock` flushes `unpersistedRotatedTokens` / refreshes due `oauth` bindings and returns `error: "auth_required"` on unauthenticated ones without opening browsers. `appendAuditLog` whitelists optional `oauth: { event, flow?, grantType? }` with zero tokens, codes, or `loginToken`.

## Security Invariants & Threat Mitigations

| Threat / Edge Case | Mitigation |
| :--- | :--- |
| Agent background call or non-TTY `sap login --device`/`--no-browser` abuse | Unauthenticated requests fail immediately with `401 auth_required` (`0` stdout bytes); daemon never opens browsers; `sap login` unconditionally requires `stdin.isTTY && stderr.isTTY` (`exit 2`, zero env/CLI overrides). |
| Sandboxed agent (`v0.5`) calling UDS `/__oauth/*` for account fixation / DoS | Per-daemon 256-bit `0600` `login.token` in `~/.skill-auth-proxy/` (`O_NOFOLLOW`, inode-unlinked on close) validated via `timingSafeEqual` on every `POST /__oauth/*` request. |
| Plaintext token leakage in `ps` (`argv`), temp files, or `stdin` `EPIPE` crash | `1password.writeItem` pipes JSON via `stdin` to `op item edit <rawItem.id> --format json` with `child.stdin.on('error', () => {})`, zero secret argv flags, and zero temp files. |
| Confused-deputy `tokenUrl` / `deviceAuthorizationUrl` exfiltration or phishing | `verifyVaultItemOrigin()` is enforced unconditionally across `binding.origin`, `new URL(tokenUrl).origin`, and (when configured) `new URL(deviceAuthorizationUrl).origin` on reads, pre-flight, refresh, and writes. |
| Confused-deputy vault clobbering, title TOCTOU, or Passkey/`UNKNOWN` loss | `1password.writeItem` pins UUID `rawItem.id`, verifies origins *before* edit, forbids `sap_allowed_origin` ID/label edits, and fails closed on `PASSKEY`/`UNKNOWN` fields, `files[]`, or `[concealed]` sibling fields. |
| Loopback DNS rebinding, `localhost` hijacking, & bogus-`state` session burn | Literal `'127.0.0.1'` bind, single exact `Host: 127.0.0.1:<port>` check (`403`), origin-form `GET`, CLI-side `timingSafeEqual` `state` pre-check before `/__oauth/pkce/complete`, `frame-ancestors 'none'`/`X-Frame-Options: DENY`, 120s hard close. |
| Authorization Server Mix-Up, param pollution, & `redirect_uri` tampering | Reject duplicate `code`/`state`/`iss`/`error` params; synchronous single-use `state` deletion; RFC 9207 `iss` validation; daemon sends stored `session.redirectUri` verbatim to `tokenUrl`. |
| OAuth endpoint OOM / gzip bomb, `3xx` secret leak, & `token_type` casing | Shared `fetchOAuthJsonEndpoint()` enforces `redirect: 'manual'` (`502` on `3xx`), `15s` timeout, `64 KiB` stream cap, fatal UTF-8 JSON object check, case-insensitive `"bearer"` check, and strict positive finite `expires_in`. |
| Singleflight self-deadlock, OAuth 2.1 reuse revocation, & mid-write loss | 2-tier lock (`oauthRefreshLocks` on `itemKey` $\prec$ `authLocks` around individual `fetchItem`/`writeItem` only); `${itemKey}\0${tokenField}` `unpersistedRotatedTokens` RAM buffer flushed by `sap unlock`; shared-item cache invalidation. |
| Form-encoded `client_secret` / rotated-token reflection & `401` retry loops | `formUrlEncodeComponent` in `client_secret_basic` + `buildRedactionPatterns()`; `getAllActiveSecrets()` covers active, unpersisted, and retired tokens; max 1 `401` retry per 60s (`refreshed !== old`), `220s` `udsRequest` budget. |

## Adversarial Test Requirements
1. **Schema, Query Collisions, & Read-Only Provider Guards:** Reject `auth.type: "oauth"` on providers without `writeItem`; reject unknown keys, non-canonical/uppercase/`:443`/`http:`/userinfo/`#` URLs, reserved OAuth query-param collisions on `authorizationUrl`/`tokenUrl`/`deviceAuthorizationUrl`, `callbackPort`/`callbackPath` when `authorizationUrl` omitted, privileged `callbackPort` (`1..1023`), wildcard/`/__` `callbackPath`, `tokenEndpointAuthMethod` mismatches, and `"sap_allowed_origin"` field collisions.
2. **TTY Guard, `login.token` Gate, & `401 auth_required` Pipeline:** Unauthenticated `sap get` returns `401 auth_required` (`x-skill-proxy-error: 1`, `0` stdout bytes, `| jq -e` exits `4`); non-TTY `sap login` exits `2` (`interactive_tty_required`) even with `--device` or `--no-browser`; `/__oauth/*` without valid `loginToken` returns `403 oauth_login_token_invalid`; `login.token` is `0600`, checked by `sap doctor` `path_hygiene`, and unlinked on daemon shutdown; `POST /__oauth/init` bypasses `negativeCache`.
3. **PKCE Loopback, DNS Rebinding, `state`, & RFC 9207 `iss`:** Literal `127.0.0.1` binding, `Host` header mismatch/missing/duplicate rejected (`403` DNS-rebinding defense), non-origin-form `req.url` rejected, `/favicon.ico` `404` resilience, CLI-side `state` mismatch `400` does not burn daemon session (up to flood cap `5`), consumed `sessionId` replay rejected (`404`), duplicate `?state=`/`?code=`/`?iss=` rejected (`400`), daemon-stored `redirectUri` sent verbatim, RFC 9207 `iss` enforcement, `X-Frame-Options: DENY` + CSP headers, 120s timeout (`408`), and `SIGINT` `/__oauth/cancel`.
4. **Device Grant, Bounded OAuth HTTP Client, & Launch Hardening:** Reject `--device --no-browser` and duplicate flags (`exit 2`); RFC 8628 polling + permanent `+5s` `slow_down`; `fetchOAuthJsonEndpoint` rejects `> 64 KiB` bodies (`502 oauth_response_too_large`), `3xx` redirects (`502 oauth_redirect_denied`), invalid UTF-8/JSON, lowercase `"bearer"` accepted while `"DPoP"`/`expires_in: 0`/`"3600"` rejected; cross-origin `verification_uri_complete` stripped; ANSI escapes stripped from `user_code`; macOS `open -u` `https:` validation.
5. **`1password.writeItem` UUID Pinning, Safety Guards, & Multi-Origin Verification:** Zero secret bytes in `op` `argv` and zero temp files (`stdin` JSON pipe with `EPIPE` safety); `op item edit` receives `rawItem.id` UUID (not mutable title); pre-write `verifyVaultItemOrigin` enforced across `origin`, `tokenUrl`, and `deviceAuthorizationUrl` (even without `clientSecretField`) with multi-origin `originRemediation`; fail closed on `PASSKEY`, `UNKNOWN` fields, `files[]`, `[concealed]` sibling fields, `sap_allowed_origin` ID/label edits, and duplicate labels (`502`).
6. **2-Tier Singleflight Rotation, `unpersistedRotatedTokens`, `401` Retry, & Scrubbing:** 10 concurrent expired requests (and two bindings sharing one item) execute 1 refresh + 1 `writeItem` with zero `authLocks` self-deadlock; rotated vs preserved `refresh_token`; `writeItem` failure stages `${itemKey}\0${tokenField}` `unpersistedRotatedTokens` (scrubbed, reported in `/__health`, warned on shutdown, cleared by `sap login`, flushed by `sap unlock`); `401` retry runs at most once per 60s only when token changed, propagates `VaultError` on `invalid_grant`, and evicts `positiveCache` on repeated `401`; `formUrlEncodeComponent` (`+`, `%21`) + `client_secret_basic` + retired tokens scrubbed to `[REDACTED]`; `sap doctor` (`op >= 2.23.0`, `--vault`, `--probe`) and `SAP_BIN=dist/sap.mjs` pass cleanly.
