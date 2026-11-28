# ADR 0001: Unix Domain Socket Transport and Host-Pinned Credential Brokering

- **Status:** Accepted
- **Date:** 2026-11-28

## Context and Problem Statement
AI coding agents need to interact with authenticated HTTP APIs (GitHub, Jira, Linear, internal services).
- Local `stdio` MCP servers introduce process sprawl, startup fragility, and upfront tool-schema context bloat.
- Wrapping shell commands in skills with `op run` exposes secrets in the child process environment and triggers repeated 1Password CLI invocations.
- Third-party credential proxies (`Infisical/agent-vault`, `authsome`, `agentgateway`) either require local MITM Root CA certificates (`HTTPS_PROXY`), duplicate secret storage outside 1Password, or pull in heavy dependency trees.

An initial design proposed a lightweight Node.js proxy on `127.0.0.1:4111` that hot-reloaded `upstream` + `op://` mappings from `skills/*/proxy.json` and executed optional `skills/*/handler.mjs` scripts. A blind security review identified critical vulnerabilities in that initial sketch:
1. **Confused-Deputy Secret Oracle:** Any agent with `run_command` access could edit or create a `proxy.json` pointing `upstream` to `https://attacker.tld` with any `{{ op://... }}` secret reference and trigger the proxy to exfiltrate the secret.
2. **Untrusted Code Execution:** Loading `handler.mjs` into the proxy process compromises the entire in-memory secret cache.
3. **Browser CSRF & DNS Rebinding:** An unauthenticated TCP listener on `127.0.0.1:4111` allows malicious websites open in the developer's browser to issue cross-origin requests or use DNS rebinding to read/mutate upstream APIs.
4. **Protocol Forwarding Leaks:** Default `fetch()` redirect following leaks `Authorization` headers across `3xx` responses, and `allowMethods: ["GET", "POST"]` fails to restrict GraphQL `mutation` requests.

## Decision Drivers
* **Zero supply-chain bloat:** Must be auditable in minutes using only the Node.js standard library.
* **1Password as single source of truth:** Resolve `op://` references lazily without duplicating static vaults.
* **Resistant to indirect prompt injection:** Assume the agent can run arbitrary bash commands in the workspace; prevent it from redirecting secrets to unauthorized hosts.
* **Resilient developer UX:** Avoid port collisions, browser CSRF, parallel TouchID/OAuth popup storms, and zombie background daemons.

## Decision Outcome

We will build a zero-dependency Node.js reverse proxy bundled inside an Agent Plugin with five structural constraints:

1. **`0600` Unix Domain Socket Transport (`~/.skill-auth-proxy/proxy.sock`):**
   - The proxy listens exclusively on a user-owned Unix socket (`chmod 0600`) rather than a loopback TCP port.
   - Skills invoke the proxy via `curl -fsS --unix-socket ~/.skill-auth-proxy/proxy.sock http://proxy/<prefix>/...`.
   - Eliminates browser CSRF, DNS rebinding, and TCP port collisions.
   - (If an ephemeral loopback port is ever needed ONLY for the temporary OAuth 2.1 `redirect_uri` callback during an interactive login flow, that listener binds an ephemeral port solely for `/__oauth/callback` for the duration of the PKCE handshake and closes immediately after).

2. **Immutable Host-Pinned Credential Table (`~/.config/skill-auth-proxy/hosts.json`):**
   - Secret bindings (`op://` references and OAuth2 client configurations) are mapped strictly to canonical upstream HTTPS origins (`https://api.github.com`, `https://your-org.atlassian.net`) in `~/.config/skill-auth-proxy/hosts.json` (`0600`).
   - Skill `route.json` manifests may map a local route prefix (`/jira/`) and declarative policy (`allowMethods`, `allowPaths`, `graphqlAllowMutations: false`, `cacheTtlSeconds`) to a declared host origin, but **cannot define or redirect `op://` secrets to a new origin**.

3. **Declarative-Only Stateful Policies (No `handler.mjs`):**
   - The proxy natively supports declarative per-route state: in-memory `CookieJar` (stripping `Set-Cookie` before returning responses to the agent), CSRF header extraction/replay, response caching for idempotent `GET` calls, and a scoped key-value scratchpad (`/__state/<skill>`).
   - Executable `.mjs` hooks inside skill folders are forbidden.

4. **Strict URL Canonicalization & Manual Redirects:**
   - Reject paths containing `..`, `%2e%2e`, `//`, or `@`.
   - Assert `targetUrl.origin === configuredUpstream.origin && targetUrl.pathname.startsWith(configuredUpstream.pathname)` before attaching credentials.
   - Always call upstream `fetch()` with `redirect: "manual"`.
   - Strip `X-HTTP-Method-Override` and `?_method=` parameters.

5. **Singleflight Concurrency, Health Verification, & Idle Self-Termination:**
   - Wrap `op read` and OAuth2 PKCE flows in a per-host singleflight promise map so concurrent agent `curl` calls never trigger parallel TouchID prompts or multiple browser tabs.
   - `ensure-proxy.sh` verifies `/__health` (checking daemon version and PID) over the Unix socket before reusing an existing daemon.
   - The daemon automatically exits after 30 minutes of idle time and evicts cached secrets after a configurable TTL or upstream `401`.
