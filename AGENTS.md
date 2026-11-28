# Agent Context Router (`skill-auth-proxy`)

> **READ FIRST:** This file is a routing index (<70 lines) designed to prevent context overload. Only load the scoped docs and ADRs relevant to your current task.

## 1. Project Mission
`skill-auth-proxy` is a zero-dependency Node.js authentication & state reverse proxy packaged as an Agent Plugin (`plugin.json`, `hooks.json`, `skills/`). It enables progressive HTTP skills (`curl --unix-socket ... | jq`) to call authenticated APIs (1Password `op://` secrets, OAuth 2.1 + PKCE, stateful cookie sessions) without exposing credentials to the agent's shell environment.

## 2. Progressive Context Routing Table

| Path | Responsibility | Governing ADR |
| :--- | :--- | :--- |
| `src/proxy/` | Unix Domain Socket HTTP server, host-pinned auth injection, OAuth PKCE, cookie/state store | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |
| `src/cli/` | `ensure-proxy.sh` lifecycle starter, `/__health` probe, and host config validator | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |
| `skills/*/` | Progressive `SKILL.md` runbooks and declarative `route.json` route definitions | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |
| `hooks.json` | Plugin lifecycle hooks (`SessionStart` daemon bootstrap, `PreToolUse` safety advisories) | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |

## 3. Non-Negotiable Security & Architectural Rules
1. **Zero 3rd-Party Runtime Dependencies:** The proxy (`src/proxy/`) must use **only** built-in Node.js standard library modules (`node:http`, `node:https`, `node:net`, `node:fs`, `node:crypto`, `node:child_process`, `node:url`) for auditability and supply-chain safety.
2. **Unix Domain Socket Only (`0600`):** Never bind an unauthenticated TCP port on `127.0.0.1` for proxy traffic. Listen on a `0600` Unix Domain Socket (`~/.skill-auth-proxy/proxy.sock`) to prevent browser CSRF, DNS rebinding, and port collisions.
3. **Host-Pinned Credential Bindings (No Confused-Deputy Oracles):** Never allow a workspace file (`route.json` / `SKILL.md`) or HTTP request header to bind an arbitrary `op://` reference to an arbitrary upstream domain. `op://` and OAuth credentials must be strictly bound to their canonical upstream `origin` in user-owned config (`~/.config/skill-auth-proxy/hosts.json`, `0600`) loaded at daemon startup.
4. **No Arbitrary Code Execution (`handler.mjs`) from Skills:** Never dynamically `import()` executable JS modules from workspace or skill directories into the secret-holding proxy process. All route behavior (headers, cookies, CSRF, method/GraphQL filtering) must be declarative.
5. **Strict Forwarding Hygiene:**
   - Always validate `resolvedUrl.origin === allowedUpstream.origin` and reject path traversal (`..`, `%2e%2e`, `//`, `@`).
   - Always use `redirect: "manual"` on upstream fetches so credentials never leak across `3xx` redirects.
   - Always strip `Set-Cookie`, `X-HTTP-Method-Override`, and auth echo headers across the proxy boundary.
   - Always guard `op read` and OAuth browser flows with a per-host **singleflight mutex** and auto-terminate the daemon after idle timeout.
