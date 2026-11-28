# ADR 0001: Unix Domain Socket Transport, Vault-Bound Credentials, and Constructive Forwarding

- **Status:** Proposed (Target: `v0.1` Core & `v0.2` Vault Binding)
- **Date:** 2026-11-28

## Context and Problem Statement
AI coding agents need to call authenticated HTTP APIs (GitHub, Jira, Linear, internal services).
- Local `stdio` MCP servers cause process sprawl, startup fragility, and upfront tool-schema context bloat.
- Wrapping shell commands in skills with `op run` places plaintext secrets in child process environments and risks accidental reflection into LLM transcripts.
- Third-party credential brokers (`Infisical/agent-vault`, `authsome`, `agentgateway`) either require local MITM Root CA certificates (`HTTPS_PROXY`), duplicate secret vaults outside 1Password, or pull in heavy dependency trees.

Two successive blind red-team architecture reviews evaluated our design:
1. **Review 1** caught the confused-deputy secret oracle in hot-reloaded `proxy.json` files, browser CSRF/DNS rebinding on `127.0.0.1:4111`, `3xx` redirect token leaks, and parallel TouchID/OAuth storms.
2. **Review 2 (Claude Opus 5.5)** empirically verified deeper same-UID and parser vectors against Node v26.8.2, `curl 8.7.1`, and `jq`:
   - **Same-UID File & Process Attacks:** Under a same-UID threat model, `0600` on `~/.config/skill-auth-proxy/hosts.json` or `route.json` is still writable by the agent; environment variables (`NODE_OPTIONS`, `HTTPS_PROXY`, `PATH`) can be poisoned before daemon restart; `kill -USR1` opens Node's inspector on `:9229` to dump memory; and `server.listen(sock)` creates a `0755` socket under default `umask 022`.
   - **URL Parser Differentials:** Substring checks for `..` + `new URL(input, base)` are bypassed by `decodeURIComponent('/.%09./admin')` (WHATWG strips tabs/newlines), `/a\..\..\x` (backslashes), `%2e%2E` (mixed case), `..;/` (Tomcat matrix traversal), and `startsWith('/api')` matching `/api-admin`.
   - **Silent `curl | jq` Failures:** When `curl -fsS` fails, `jq` receives empty stdin and exits `0` with empty output unless `--fail-with-body`, `set -o pipefail`, and `jq -e` are enforced.
   - **Secret Reflection:** Upstream debug endpoints, error payloads, or `Location` headers can reflect injected query/header secrets back into the agent's transcript unless scrubbed.

## Decision Drivers
* **Honest, tiered threat model:** Distinguish accidental disclosure (T0) and opportunistic injection (T1) from deliberate same-UID code modification (T2, which requires a Hardened Profile with root-owned code/config + OS agent sandbox).
* **Secret carries its own audience:** Bind each credential to its canonical upstream origin inside 1Password itself (and/or root-owned `hosts.json`) so an agent cannot rebind a secret to an attacker host without passing 1Password authorization.
* **Auditable in minutes (`v0.1` < 400 LOC):** Defer GraphQL AST parsing, OAuth 2.1 login flows, and Cookie Jars to separate phased ADRs (`0002`–`0005`, tracked in `docs/ROADMAP.md`).

## Decision Outcome

### 1. Tiered Deployment Profiles (Standard vs. Hardened)
* **Standard Profile (User-Space):** Protects against accidental secret leakage into transcripts/env/logs (T0), browser/LAN attacks (T4), and opportunistic host-redirection when vault-carried origin binding is enabled (T1). Does not claim resistance against a deliberate same-UID adversary modifying user-writable files.
* **Hardened Profile:** Installs proxy code and `hosts.json` under `root:wheel` (`/usr/local/lib/skill-auth-proxy`, `/usr/local/etc/skill-auth-proxy/hosts.json`), runs the daemon via a root-ownedLaunchAgent plist with scrubbed env, and runs the coding agent inside an OS sandbox (e.g., Seatbelt) whose only network egress is the proxy Unix socket and whose filesystem writes are confined to the workspace.

### 2. Hardened Unix Domain Socket & Daemon Launch Hygiene
* The daemon listens exclusively on a Unix Domain Socket inside a `0700` directory (`~/.skill-auth-proxy/proxy.sock`, configurable via `SKILL_AUTH_PROXY_SOCK` for `sun_path` length safety).
* Before calling `server.listen()`, the process verifies the parent directory via `lstat` (`0700`, owned by `getuid()`, not a symlink) and sets `process.umask(0o177)`.
* A lockfile held via `flock` ensures single-instance startup across concurrent sessions.
* The launcher spawns the daemon with `env -i`, an absolute `node` path, `--disable-sigusr1`, and an absolute `op` path. Startup aborts if `NODE_OPTIONS`, `*_PROXY`, `NODE_TLS_*`, `NODE_EXTRA_CA_CERTS`, `OP_SERVICE_ACCOUNT_TOKEN`, or `OP_SESSION_*` are present.
* Secrets are stored in `Buffer` instances where practical and zeroed (`buf.fill(0)`) upon TTL eviction or idle daemon shutdown (default 15 minutes idle exit, 10 minutes secret TTL).

### 3. Vault-Carried Origin Binding & Trusted Policy Ceilings
* **Bindings (`hosts.json`):** Keyed by a logical `bindingId` (e.g., `github-personal`) specifying:
  - Canonical `origins` (exact `https://host[:port]`, lowercase, punycode, no wildcards, no trailing dot).
  - Closed enum of `auth.type` (`bearer`, `basic`, `header`).
  - `requireVaultOrigin: true` (default): fetches the 1Password item metadata (`op item get --format json`) and asserts the item's `website`/`url` (or `allowed_origin` field) canonicalizes to the target `origin` before injecting the credential.
  - **Policy Ceiling:** Default-deny rules mapping allowed HTTP methods to segment path patterns (e.g., `GET /repos/{owner}/{repo}/**`, explicit `deny` patterns like `/gists/**`), plus optional out-of-band confirmation (`confirm: "dialog" | "notify"`) for state-changing requests.
* **Route Narrowing (`route.json`):** Loaded only from configured `routeSources` (never auto-loaded from untrusted cloned workspaces unless explicitly opted in). A `route.json` maps a `prefix` (`/github/`) to a `bindingId` and can only **narrow** (intersect) the binding's ceiling rules.

### 4. Construct-Don't-Filter URL Building & Header Allowlist
* **Request Target Validation:** Reject any request whose `req.url` is not in `origin-form` (must start with single `/`).
* **Segment Construction:**
  1. Split the raw pathname on `/`.
  2. Percent-decode each segment **once** (reject malformed percent-encoding).
  3. Reject any segment that is empty (except trailing slash), `.`, `..`, or contains `/`, `\`, `;`, `%`, or ASCII control characters (`0x00`–`0x1F`, `0x7F`).
  4. Match the decoded segment array against the effective (ceiling ∩ route) path rules.
  5. Re-encode each segment with `encodeURIComponent` and append to the binding's canonical base pathname. Never pass caller input to `new URL(input, base)`.
* **Method & Header Allowlist:**
  - Hard-block `TRACE`, `TRACK`, and `CONNECT`.
  - Forward only allowlisted request headers (`Accept`, `Accept-Language`, `Content-Type`, `If-None-Match`, `If-Match`, plus binding-declared headers). Drop all others (including `X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `Cookie`, `Authorization`, and `Content-Encoding` on requests).
  - Denylist dangerous query parameters (`_method`, `access_token`, `api_key`, `token`).
* **Upstream Forwarding & Secret Scrubbing:**
  - Always call `fetch()` with `redirect: "manual"`, an `AbortController` timeout, and bounded response buffering.
  - Scrub exact matches of any active secret (raw UTF-8, base64, and URL-encoded forms) from upstream response headers and buffered text/JSON bodies, replacing them with `[REDACTED]`.
  - Write a structured JSONL audit log entry for every request (timestamp, bindingId, method, normalized path, status, policy decision) without logging secrets or bodies.

### 5. `sap` POSIX CLI Client & Structured Error Contract
* Rather than repeating raw `curl` flags in every `SKILL.md`, skills invoke `sap <method> /<prefix>/<path> [curl-args...] | jq -e ...`.
* `sap` resolves `SKILL_AUTH_PROXY_SOCK`, checks `/__health` (auto-starting the daemon on demand if idle-exited), runs `curl --fail-with-body -sS --unix-socket ...`, and prints structured errors to `stderr` with non-zero exit codes so `jq -e` with `pipefail` never silently produces empty output on failure.
* Proxy-generated errors always include header `X-Skill-Proxy-Error: <code>` and JSON `{ "error": "<code>", "reason": "...", "remediation": "..." }`.
