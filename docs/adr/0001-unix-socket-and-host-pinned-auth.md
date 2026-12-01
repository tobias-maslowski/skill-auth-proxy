# ADR 0001: Unix Domain Socket Transport, Vault-Bound Credentials, and Constructive Forwarding

- **Status:** Accepted (Implemented in `v0.1`)
- **Date:** 2026-11-28

## Context and Problem Statement
AI coding agents need to call authenticated HTTP APIs (GitHub, Jira, Linear, internal services).
- Local `stdio` MCP servers cause process sprawl, startup fragility, and upfront tool-schema context bloat.
- Wrapping shell commands in skills with `op run` places plaintext secrets in child process environments and risks accidental reflection into LLM transcripts.
- Third-party credential brokers (`Infisical/agent-vault`, `authsome`, `agentgateway`) either require local MITM Root CA certificates (`HTTPS_PROXY`), duplicate secret vaults outside 1Password, or pull in heavy dependency trees.

Three successive blind red-team architecture reviews evaluated our design:
1. **Review 1** caught the confused-deputy secret oracle in hot-reloaded `proxy.json` files, browser CSRF/DNS rebinding on `127.0.0.1:4111`, `3xx` redirect token leaks, and parallel TouchID/OAuth storms.
2. **Review 2 (Claude Opus 5.5)** empirically verified URL parser differentials (`.%09.`, `%2e%2E`, `\..\`, `..;/`, `/api-admin` prefix collisions), same-UID `kill -USR1` inspector attachment, `umask 022` creating `0755` sockets, and literal response secret scrubbing, and proposed storing the allowed origin inside the 1Password item itself.
3. **Review 3 (Gemini 4 Carbon)** empirically verified macOS / Node v26.8.2 / `curl 8.7.1` / `1Password CLI` runtime interactions and caught critical implementation blockers:
   - **`flock` is missing on macOS** and in Node `node:fs`; startup locking must use portable Node atomic filesystem primitives (`fs.mkdirSync`).
   - **Pure `env -i` breaks 1Password Desktop App IPC** (which requires OS-verified `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`), while env *denylists* miss `OPENSSL_CONF` (C++ dynamic library execution before Node JS startup), `SSL_CERT_FILE`, and `OP_CONNECT_HOST`/`OP_CONNECT_TOKEN` (vault redirection).
   - **`curl --fail-with-body` writes 4xx/5xx error JSON to `stdout` (not `stderr`)**, and `set -o pipefail` inside a child script does not propagate to the caller's `sap ... | jq -e ...` shell pipeline—causing `jq` to parse error payloads as data or swallow remediation errors.
   - **1Password `urls[].href` stores web login URLs (`https://github.com`) rather than API origins (`https://api.github.com`)**, and `op item get` masks secrets as `"[concealed]"` unless `--reveal` is passed.
   - **Basic Auth Base64 3-Byte Quantum Alignment:** When `Buffer.byteLength(username + ":") % 3 !== 0`, every bit of `password` is shifted in `base64(username + ":" + password)`, bypassing standalone `base64(password)` scrubbing; furthermore, Node `fetch()` auto-decompresses gzip responses while leaving stale `Content-Encoding` and compressed `Content-Length` headers intact.
   - **`encodeURIComponent` encodes `:` and `@` (`%3A`, `%40`)**, breaking RFC 3986 `:customVerb` and `@user` REST paths.

## Decision Drivers
* **Honest, three-tier threat model:** Distinguish Unconfined User Shell, Workspace-Sandboxed Agent + User Daemon, and Root Hardened Profile.
* **Unconditional vault-carried origin binding in `v0.1`:** Eliminate throwaway `op read` code and TouchID storms by shipping `op item get --format json --reveal`, unconditional origin verification, and singleflight locking directly in `v0.1`.
* **Zero `curl` surface in `sap`:** Implement `bin/sap` using Node's built-in `node:http` (`{ socketPath }`) so `stdout` receives 0 bytes on HTTP `>= 300` (`3xx` redirects and `>= 400` errors) and `jq -e` fails deterministically without relying on outer-shell `pipefail`.

## Decision Outcome

### 1. Three-Tier Threat Model & Deployment Profiles
* **Unconfined User Shell (Standard Profile):** Protects against accidental secret leakage into transcripts/env/logs (T0), browser/LAN attacks (T4), and `route.json` or human `hosts.json` origin misconfiguration via unconditional 1Password vault origin matching (T1). Does not claim resistance against a deliberate unconfined same-UID shell editing user-owned code or invoking `op` directly.
* **Workspace-Sandboxed Agent + User Daemon:** When the coding agent runs inside a workspace-write sandbox (writes restricted to `$PWD` and `/tmp`), the agent cannot modify `~/.config/skill-auth-proxy/hosts.json` or the plugin's code, providing strong T1/T2 route and origin containment in user space.
* **Hardened Profile (`v0.5`):** Installs proxy code and `hosts.json` under `root:wheel` (`/usr/local/lib/skill-auth-proxy`, `/usr/local/etc/skill-auth-proxy/hosts.json`), runs via a root-owned LaunchAgent plist, ignores `SKILL_AUTH_PROXY_SOCK`, and pairs with an OS sandbox whose only network egress is the proxy Unix socket.

### 2. Portable Atomic Locking, Socket Lifecycle, & Allowlist Env Launch
* **Socket & Directory Verification:**
  - Default socket: `~/.skill-auth-proxy/proxy.sock` (or `SKILL_AUTH_PROXY_SOCK` in Standard Profile, validated for `Buffer.byteLength(sockPath) <= 103` and `0700` owner-only parent directory via `lstat` with `(st.mode & 0o777) === 0o700` and `fs.realpathSync(dir) === dir`).
  - Startup synchronization uses atomic `fs.mkdirSync(lockDir, { mode: 0o700 })` writing `owner.json` (`{ pid, startedAtMs }`) with stale-PID recovery (`process.kill(pid, 0)` == `ESRCH`).
  - While holding the lock, the launcher probes `GET /__health` over an existing socket; only if the socket is confirmed dead (`ECONNREFUSED` / `ENOENT`) and `lstat.isSocket()` is true does it unlink the stale socket, set `process.umask(0o177)`, and call `server.listen(sockPath)`.
  - On shutdown (`SIGTERM`, `SIGINT`, or 15-minute idle timer gated on `inFlightRequests === 0 && pendingAuthLocks === 0`), the daemon unlinks `sockPath` only if `fs.lstatSync(sockPath).ino === boundSocketInode`.
* **OS-Verified Allowlist Environment & Binary Resolution:**
  - `node` and `op` are resolved strictly from hardcoded system directories (`/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`) — never via caller `$PATH`. Each resolved binary and its parent directory are verified via `stat` to have no group/world write bits (`(mode & 0o022) === 0`) and owner `uid === 0 || uid === os.userInfo().uid` in Standard and Workspace-Sandboxed profiles (since Apple Silicon Homebrew `/opt/homebrew` is user-owned by design), tightened to strictly `uid === 0` in the `v0.5` Hardened Profile.
  - `HOME` and `USER` are resolved from the OS password database (`os.userInfo()`), never inherited from caller `$HOME`/`$USER`. `TMPDIR` is resolved via `getconf DARWIN_USER_TEMP_DIR` on macOS (or a validated `uid`-owned `0700` directory, falling back to `/tmp`) — never blindly copied from caller `process.env.TMPDIR`.
  - Runtime paths (`--socket`, `--config`) are passed to `server.mjs` via validated CLI arguments rather than environment variables. The launcher spawns `/abs/path/to/node --disable-sigusr1` with a clean environment containing **only** `{ HOME, USER, LOGNAME, TMPDIR, LANG }` (plus validated `/run/user/<uid>` `XDG_RUNTIME_DIR` on Linux; in `v0.5` `launchd` deployments, macOS may also inject `__CF_USER_TEXT_ENCODING`). `server.mjs` aborts immediately on startup if any environment variable outside that exact allowlist is present in `process.env`.

### 3. Normative Schemas, Unconditional Vault-Origin Verification, & Conjunctive Ceilings
* **`~/.config/skill-auth-proxy/hosts.json` (`0600` in `0700` dir):**
  ```json
  {
    "op": {
      "account": "my.1password.com"
    },
    "routeSources": ["~/.config/skill-auth-proxy/skills"],
    "bindings": {
      "github-personal": {
        "origin": "https://api.github.com",
        "basePath": "/",
        "vault": "Private",
        "itemId": "GitHub-PAT",
        "secretTtlSeconds": 600,
        "auth": {
          "type": "bearer",
          "field": "token"
        },
        "ceiling": {
          "allow": [
            { "methods": ["GET"], "paths": ["/user", "/user/repos", "/repos/*/**"] },
            { "methods": ["POST"], "paths": ["/repos/*/*/issues/*/comments"] }
          ],
          "deny": ["/gists/**", "/authorizations/**"],
          "allowHeaders": ["X-GitHub-Api-Version"],
          "allowQueryParams": ["per_page", "page", "state", "sort"]
        }
      }
    }
  }
  ```
  - `origin` is singular and must already be in canonical form (`https://host[:port]`, lowercase, punycode, no trailing dot, no path/query).
  - `vault`, `itemId`, and `account` must not start with `-` (preventing CLI option injection).
  - `auth.type` is a closed enum:
    - `"bearer"`: `{ "type": "bearer", "field": "token" }` $\rightarrow$ `Authorization: Bearer <secret>`
    - `"basic"`: `{ "type": "basic", "usernameField": "username", "passwordField": "credential" }` $\rightarrow$ `Authorization: Basic <base64(user:pass)>`
    - `"header"`: `{ "type": "header", "headerName": "X-API-Key", "field": "credential", "prefix": "" }` $\rightarrow$ `<headerName>: <prefix><secret>`
* **Unconditional Vault-Carried Origin Check & Singleflight:**
  - The resolver executes `op item get <itemId> --vault <vault> --account <account> --format json --reveal` under a two-level singleflight mutex (keyed by `account` for biometric authorization and `account:vault:itemId` for item fetches, with a 45s child-process timeout decoupled from caller socket disconnect and a 30s negative-cache backoff on error/rejection).
  - At-most-once `401` cache eviction per credential identity per 60s window (only when the rejected credential is still the cached one; see ADR-0011 §7) prevents attacker-induced TouchID prompt loops.
  - Origin Extraction Rule:
    1. If the 1Password item has a custom field labeled `sap_allowed_origin`, parse its comma/whitespace-separated origins and require one to canonicalize to `binding.origin`. If the field exists on the item but is empty or malformed, **fail closed** (do **not** fall back to `urls[].href`).
    2. Only when `sap_allowed_origin` is absent, require at least one entry in the item's `urls[].href` array to canonicalize to `binding.origin`.
    3. Canonicalization strictly requires the `https:` scheme (rejecting `http:` and schemeless URLs outside test harnesses). There is **no config option** to disable this check.
  - Resolved secrets must have `Buffer.byteLength(secret) >= 8` and must not equal `"[concealed]"`.
* **`route.json` & Runtime Conjunctive Evaluation:**
  ```json
  {
    "prefix": "/github/",
    "binding": "github-personal",
    "narrow": {
      "allow": [
        { "methods": ["GET"], "paths": ["/user/repos", "/repos/*/**"] }
      ],
      "deny": ["/repos/*/*/pulls/*/merge"]
    }
  }
  ```
  - Prefixes must start and end with `/`, must not start with `/__` (reserved for internal daemon endpoints `GET /__health` and `POST /__unlock`). Duplicate or overlapping prefixes quarantine **all** colliding routes (failing closed for those prefixes while surfacing diagnostics in `sap doctor` and audit logs so one broken third-party skill cannot take down unrelated bindings).
  - Every request is evaluated conjunctively at runtime: `matchesPolicy(binding.ceiling, req) && matchesPolicy(route.narrow, req)`.

### 4. Construct-Don't-Filter Segment Builder, Closed Methods, & Query Rebuilding
* **Closed Method Set:** Only `{ GET, HEAD, POST, PUT, PATCH, DELETE }` are accepted. Any request body on `GET` or `HEAD` is rejected with `400`.
* **Request Target & Segment Construction:**
  1. Require `req.url` to start with a single `/` (`!req.url.startsWith("//")`). Split once on the first `?` into `rawPath` and `rawQuery`.
  2. Strip the matched route `prefix` from `rawPath`, record whether a single trailing `/` was present (reject multiple trailing `//`), split remaining non-empty path on `/`, and percent-decode each segment **once**.
  3. Reject any segment that is empty, `.`, `..`, or contains `/`, `\`, `;`, `%`, ASCII control chars (`0x00`–`0x1F`, `0x7F`), C1 control chars (`0x80`–`0x9F`), or Unicode line separators (`U+2028`, `U+2029`). *(Intentional trade-off: APIs requiring percent-encoded slashes in path parameters—such as GitLab `projects/group%2Frepo`—must use numeric IDs instead.)*
  4. Match the canonical decoded segment list against both `binding.ceiling` and `route.narrow` (`deny` rules evaluated before `allow` rules; `*` matches one segment, `**` matches zero or more segments, independent of trailing slash).
  5. Re-encode each segment using an RFC 3986 `pchar` encoder minus `;` (`[A-Za-z0-9\-._~!$&'()*+,=:@]` preserved; all other bytes percent-encoded) and join onto `binding.origin + binding.basePath`.
* **Query & Header Filtering:**
  - Parse `rawQuery` with `URLSearchParams`. Reject any key or value containing control characters. Always block case-insensitive normalized keys `{ _method, access_token, api_key, apikey, token, key, private_token, client_secret, auth }`. If `allowQueryParams` is defined on the ceiling or route, require every key to appear in the allowed set. Re-serialize via `URLSearchParams.toString()`.
  - Enforce an immutable forbidden request header set (`Host`, `Authorization`, `Cookie`, `Proxy-*`, `Transfer-Encoding`, `Content-Length`, `Content-Encoding`, `Connection`, `Upgrade`, `Expect`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `X-Forwarded-*`). Only forward baseline safe headers (`Accept`, `Accept-Language`, `Content-Type`, `If-None-Match`, `If-Match`) plus ceiling-allowed custom headers.

### 5. Decompression-Safe Forwarding, Multi-Encoding Byte Scrubber, & `sap` UDS Client
* **Upstream Fetch & Response Scrubbing:**
  - Buffer validated request bodies up to `maxRequestBodyBytes` (default 2 MiB) as a `Uint8Array` and call `fetch(upstreamUrl, { method, headers, body, redirect: "manual", signal })`.
  - Stream-read `res.body` chunks, aborting immediately if decompressed bytes exceed `maxResponseBodyBytes` (default 10 MiB, preventing gzip bombs).
  - Build the secret redaction dictionary for all active secrets on the binding (plus any cached secrets):
    1. Raw UTF-8 bytes
    2. Standard `base64`
    3. Unpadded `base64url`
    4. `encodeURIComponent`
    5. JSON-escaped forms (`\/`, `\"`, `\\`, `\u0026`, `\u003c`, `\u003e`)
    6. For `basic` auth: the exact composite `base64(username + ":" + password)` wire credential
  - Replace all byte matches across response headers and the response `Buffer` with `[REDACTED]`.
  - Strip `Content-Encoding`, `Transfer-Encoding`, `Set-Cookie`, and `Set-Cookie2`, and set `Content-Length` to the scrubbed `Buffer.byteLength`.
  - Append a JSONL audit entry (`~/.skill-auth-proxy/audit.jsonl`, `O_APPEND | O_NOFOLLOW`, `0600`) recording `{ timestamp, bindingId, routePrefix, method, pathname, queryKeys, status, decision, errorCode }` (never query values, headers, or bodies).
* **`bin/sap` Node.js UDS Client (`#!/usr/bin/env node`):**
  - Connects directly to `proxy.sock` via `node:http` (`{ socketPath }`) with zero `curl` invocation surface.
  - Subcommands: `sap <get|head|post|put|patch|delete> /<prefix>/<path> [-H "Header: Val"] [-d <body|@->] [--json <json>]`, `sap unlock [bindingId...]`, `sap doctor`, `sap status`, `sap stop`, and `sap restart` (since config hot-reload is intentionally disabled).
  - Auto-starts the daemon via `ensure-proxy.mjs` if the socket is absent or `/__health` returns `ECONNREFUSED`.
  - **Pipeline-Safe Error Contract:** On HTTP `2xx`, writes the response body to `stdout` and exits `0`. On HTTP `3xx` (since `redirect: "manual"` is enforced), writes **0 bytes to `stdout`**, writes structured `upstream_redirect` JSON (`{ error: "upstream_redirect", status, location }`, with `location` scrubbed) to **`stderr`**, and exits non-zero. On HTTP `>= 400` or transport/policy failure, writes **0 bytes to `stdout`**, writes the structured error JSON (`{ error, reason, status, remediation }`) to **`stderr`**, and exits with a deterministic non-zero code—causing downstream `| jq -e` pipelines to fail reliably (`jq` exit `4`).
