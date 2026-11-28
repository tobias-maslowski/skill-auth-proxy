# `skill-auth-proxy`

A zero-dependency, lightweight local authentication and state proxy for AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI), packaged as a distributable **Agent Plugin**.

It replaces bloated fleets of stateful local `stdio` MCP servers and leaky `op run` shell wrappers with **progressive-disclosure HTTP Skills (`SKILL.md`)** backed by a single hardened local **Unix Domain Socket reverse proxy**.

---

## Why This Exists

1. **Local `stdio` MCP servers don't scale operationally:** Running 10+ background Node/Python MCP processes causes RAM bloat, startup failures (`npx`/`uvx` PATH fragility), unauthenticated limbo states, and thousands of tokens of upfront tool-schema context bloat.
2. **`op run` in agent shells crosses the trust boundary:** Wrapping agent commands with `op run` injects plaintext secrets into the child process environment, exposing them to prompt-injected shell commands (`env`, `printenv`, `/proc`) and causing repeated 1Password CLI latency.
3. **3rd-party credential brokers are too heavy:** External brokers (`Infisical/agent-vault`, `agentgateway`, `authsome`) either require trusting a new local Root CA (`HTTPS_PROXY` MITM), running a competing secret vault alongside 1Password, or pulling large third-party dependency trees into a security-critical path.

---

## Core Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│ AI Coding Agent (Shell / Tool Runner)                        │
│                                                              │
│  1. Reads progressive skill: skills/<name>/SKILL.md          │
│  2. Calls local Unix socket via curl + jq:                   │
│     curl -fsS --unix-socket ~/.skill-auth-proxy/proxy.sock \ │
│       http://proxy/jira/issue/PROJ-123 | jq '.fields.summary'│
└──────────────────────────────┬───────────────────────────────┘
                               │ (0600 Unix Domain Socket — No raw secrets in agent env)
                               ▼
┌──────────────────────────────────────────────────────────────┐
│ skill-auth-proxy Daemon (Standard-Library Node.js)           │
│                                                              │
│  • Matches route prefix (/jira/) -> skill manifest           │
│  • Validates target origin against immutable user allowlist  │
│    (~/.config/skill-auth-proxy/hosts.json, chmod 0600)       │
│  • Enforces method, path, & GraphQL operation policies       │
│  • Lazily resolves 1Password (op://) or OAuth 2.1 + PKCE     │
│    with per-host singleflight locking & in-memory TTL cache  │
│  • Manages per-skill Cookie Jar, CSRF, & /__state/<skill>    │
│  • Sets redirect: "manual" & strips sensitive echo headers   │
└──────────────────────────────┬───────────────────────────────┘
                               │ (HTTPS with injected Authorization / Cookie headers)
                               ▼
┌──────────────────────────────────────────────────────────────┐
│ Upstream API (api.github.com, *.atlassian.net, api.linear.app│
└──────────────────────────────────────────────────────────────┘
```

---

## Security Design & Threat Model

Designed to withstand indirect prompt injection (where an agent reads untrusted external content and executes arbitrary shell commands under the user's UID):

1. **`0600` Unix Domain Socket (`~/.skill-auth-proxy/proxy.sock`) instead of TCP `127.0.0.1:PORT`:**
   - Browsers cannot connect to Unix Domain Sockets, completely eliminating **cross-browser CSRF** and **DNS rebinding** attacks against local APIs.
   - Avoids localhost TCP port collisions across multi-window workspaces.
2. **Host-Pinned Credential Allowlist (Prevents Confused-Deputy Exfiltration):**
   - mappings between `op://` secret references (or OAuth client configs) and upstream origins (`https://your-org.atlassian.net`) live in a user-owned config (`~/.config/skill-auth-proxy/hosts.json`, `0600`) loaded once at proxy startup.
   - Even if an agent modifies workspace files or passes dynamic skill overrides, **the proxy will never inject a host's credential into a request destined for any other origin.**
3. **Strict URL & Redirect Containment:**
   - Canonicalizes request paths, rejects `..`, `%2e%2e`, `//`, and `@`, and asserts `resolvedUrl.origin === upstreamUrl.origin` prior to header injection.
   - Uses `redirect: "manual"` on upstream `fetch()` calls so `301`/`302`/`307` redirects never forward `Authorization` or `Cookie` headers to third-party domains.
   - Strips `Set-Cookie`, `X-HTTP-Method-Override`, and sensitive auth headers across the boundary.
4. **Fine-Grained Method & GraphQL Policy:**
   - Enforces per-route HTTP method allowlists (`allowMethods`) and blocks method-override headers/query params (`_method`).
   - For GraphQL endpoints (e.g., Linear), supports blocking `mutation` operations unless explicitly permitted by the route policy.
5. **Lifecycle & Memory Hygiene:**
   - **Singleflight Mutex:** Parallel `curl` requests from an agent trigger only a single `op read` or OAuth browser PKCE flow per route.
   - **Idle Auto-Shutdown & Cache TTL:** In-memory resolved secrets expire on a configurable TTL (and evict on upstream `401`), and the daemon self-terminates after 30 minutes of inactivity so secrets never sit in heap memory overnight.

---

## Plugin Layout

```text
skill-auth-proxy/
├── README.md
├── AGENTS.md
├── plugin.json                     # Agent plugin manifest
├── hooks.json                      # SessionStart daemon starter & PreToolUse guardrails
├── docs/
│   └── adr/
│       └── 0001-unix-socket-and-host-pinned-auth.md
├── src/
│   ├── proxy/                      # Zero-dependency Node.js Unix socket proxy
│   └── cli/                        # Healthcheck, ensure-daemon, & host config helpers
└── skills/                         # Progressive HTTP skills bundled with the plugin
    └── example-github/
        ├── SKILL.md                # Agent instructions (curl --unix-socket ... | jq)
        └── route.json              # Declarative route prefix, path policy, & state config
```

---

## Quick Start (Planned)

1. **Configure Host-Pinned Credentials (`~/.config/skill-auth-proxy/hosts.json`):**
   ```json
   {
     "hosts": {
       "https://api.github.com": {
         "type": "bearer",
         "secret": "op://Private/GitHub-PAT/token"
       },
       "https://api.linear.app": {
         "type": "oauth2",
         "authorizeUrl": "https://linear.app/oauth/authorize",
         "tokenUrl": "https://api.linear.app/oauth/token",
         "clientId": "op://Private/Linear-OAuth/client_id",
         "scopes": ["read"]
       }
     }
   }
   ```
2. **Install / Enable the Plugin:**
   The plugin's `SessionStart` hook runs `ensure-proxy.sh`, verifying the `/__health` handshake over `~/.skill-auth-proxy/proxy.sock` and starting the background daemon if needed.
3. **Use via Skills:**
   Skills instruct the agent to query upstream services via the Unix socket:
   ```bash
   curl -fsS --unix-socket ~/.skill-auth-proxy/proxy.sock \
     http://proxy/github/user/repos | jq '.[].full_name'
   ```
