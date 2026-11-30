# `skill-auth-proxy` (`sap`)

A zero-runtime-dependency, lightweight local authentication reverse proxy and Node.js Unix-socket CLI client (`sap`) for AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI)—distributed as a standalone tool and an **embeddable, unminified single-file ESM runtime (`dist/sap.mjs`)** for consumer Agent Plugins.

It replaces fleets of stateful local `stdio` MCP servers and leaky `op run` shell wrappers with **progressive-disclosure HTTP Skills (`SKILL.md`)** backed by a hardened local **Unix Domain Socket reverse proxy** and **1Password vault-bound credentials**.

---

## Why This Exists

1. **Local `stdio` MCP servers don't scale operationally:** Running 10+ background Node/Python MCP processes causes RAM bloat, startup failures (`npx`/`uvx` PATH fragility), unauthenticated limbo states, and thousands of tokens of upfront tool-schema context bloat.
2. **`op run` in agent shells leaks secrets into process state & transcripts:** Wrapping agent commands with `op run` injects plaintext secrets into the child process environment (exposed to `ps eww`, `printenv`, crash dumps, and accidental stdout reflection into LLM transcripts).
3. **3rd-party credential brokers are too heavy:** External brokers (`Infisical/agent-vault`, `agentgateway`, `authsome`) either require trusting a new local Root CA (`HTTPS_PROXY` MITM), running a competing secret vault alongside 1Password, or pulling large third-party dependency trees into a security-critical path.

---

## Core Architecture

```text
┌────────────────────────────────────────────────────────────────┐
│ AI Coding Agent (Shell / Optional macOS Seatbelt Sandbox)      │
│                                                                │
│  1. Reads progressive skill: skills/<name>/SKILL.md            │
│  2. Invokes the `sap` UDS CLI client + jq -e:                  │
│     sap get 'https://api.github.com/user/repos' | jq -e '...'  │
│     (On HTTP >= 300: 0 bytes on stdout -> jq exits 4;          │
│      structured JSON error/redirect printed to stderr)         │
└───────────────────────────────┬────────────────────────────────┘
                                │ (0600 Unix Socket inside 0700 dir)
                                │ (Atomic mkdir lock; scrubbed allowlist env; --disable-sigusr1)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ skill-auth-proxy Daemon (Zero-Dependency Node.js >= 22.14)     │
│                                                                │
│  • Resolves X-SAP-Origin (+ optional -b binding) in hosts.json │
│  • Enforces REST, GraphQL AST/Trusted Docs, & confirm dialogs  │
│  • Construct-don't-filter RFC 3986 pchar segment URL builder   │
│  • Pluggable secret providers (`1password` built-in) + 45s cap │
│  • Unconditionally verifies vault origin (`sap_allowed_origin` │
│    field or `urls[].href`) === binding's canonical origin(s)   │
│  • Supports bearer, basic, header, OAuth 2.1, & cookie jars    │
│  • Redirect: manual by default (opt-in bounded same-origin)    │
│  • Scrubs raw, b64, b64url, URL, form, JSON, & composite forms │
│  • Appends structured audit log (pathname + queryKeys only)    │
└───────────────────────────────┬────────────────────────────────┘
                                │ (HTTPS to verified vault origin)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ Upstream API (GitHub, Linear, Internal Portals, OAuth APIs)    │
└────────────────────────────────────────────────────────────────┘
```

---

## Tiered Threat Model

`skill-auth-proxy` separates **credential disclosure** from **authority containment** across three realistic execution tiers:

| Tier | Adversary / Execution Environment | Standard Profile (Unconfined User Shell) | Workspace-Sandboxed Agent + User Daemon | Hardened Profile (`sap install --hardened` + Seatbelt) |
| :--- | :--- | :--- | :--- | :--- |
| **T0: Accidental Leakage** | Secrets leaking into LLM transcripts, `env`, logs, screenshots, or shared sessions | **Strong Protection** (Secrets never enter agent env/stdout; multi-encoding response byte-scrubbing) | **Strong Protection** | **Strong Protection** |
| **T1: Host / Config Misdirection** | Human `hosts.json` typo or workspace-confined prompt injection trying to send a secret to an attacker host | **Protected against config typos** (Unconditional 1Password vault origin check) | **Protected** (Workspace-confined agent cannot edit `~/.config/skill-auth-proxy` or plugin code) | **Full Protection** |
| **T2: Deliberate Same-UID Escape** | Prompt-injected shell trying to edit daemon/config, read `login.token`, or run `op` directly | **Not Protected** (Unconfined same-UID shell can edit user files or call `op`) | **Protected if sandbox blocks writes outside `$PWD`** | **Full Protection** (`root:wheel` code/config + LaunchAgent + XNU Seatbelt UDS-only egress) |
| **T3: Co-Tenant Same-UID Processes** | Unrelated local process (e.g., malicious `npm postinstall`) hitting the warm proxy socket | **Mitigated Window** (10m secret TTL, 15m idle exit, audit log, `confirm: "dialog"`) | **Mitigated Window** | **Protected** (Sandbox-scoped socket + native write confirmation) |
| **T4: Browser / LAN Attackers** | Malicious website in browser (CSRF, DNS rebinding) or LAN peers | **Full Protection** (`0600` Unix Domain Socket is unreachable from browsers) | **Full Protection** | **Full Protection** |

> [!IMPORTANT]
> **Real Security Boundaries:** The hard security boundaries are **1Password's biometric authorization prompt** and **the OS sandbox wrapping the agent**. By unconditionally verifying each vault item's `sap_allowed_origin` (or `urls[].href`) against the target upstream origin, a credential cannot be redirected to another domain without modifying the vault item itself.

---

## Key Capabilities & Security Controls (`v0.5.0`)

1. **Pluggable Secret Providers & Unconditional Vault-Carried Origin Binding (`ADR-0003`):**
   - Secret backends live in a closed static registry (`src/proxy/providers/`, `1password` built-in) with zero dynamic `import()` or user shell commands.
   - `vault.mjs` unconditionally verifies the item's `sap_allowed_origin` custom field (failing closed if present and empty/malformed; falling back to `urls[].href` without userinfo only when absent) against the binding's canonical `https://` origin(s) under 2-tier singleflight locking.
2. **Host-Direct Routing, Write Confirmation, & GraphQL AST Policy (`ADR-0002`, `ADR-0005`, `ADR-0006`):**
   - Skills remain pure `SKILL.md` files calling real `https://` URLs (`sap [-b <binding>] <verb> 'https://...' | jq -e`). Multiple bindings on one origin fail closed with `409 ambiguous_binding` until `-b` is supplied.
   - `policy.allow[]` supports native macOS out-of-band confirmation dialogs (`confirm: "dialog" | "notify"`, `confirmTtlSeconds`) executed via static `osascript` **before** fetching vault secrets.
   - `policy.graphql` provides a zero-dependency GraphQL lexer/parser blocking GraphQL-over-GET, batching, `extensions` APQ, introspection, and unapproved mutations (`allowOperations`, `allowMutations`, `denyMutations`, `confirmMutations`, SHA-256 `trustedDocuments`), re-serializing validated JSON payloads before forwarding.
3. **Human-Initiated OAuth 2.1 + PKCE & Device Grant (`ADR-0007`):**
   - Unauthenticated agent calls to `auth.type: "oauth"` bindings fail immediately with `401 auth_required` (`0` stdout bytes, zero browser popups).
   - Humans authenticate interactively via `sap login [--device | --no-browser] <binding>` (requiring a real TTY and `0600` `login.token` proof, literal `127.0.0.1` loopback listener with DNS-rebinding `Host` check, `S256` PKCE, RFC 9207 `iss` validation, and `stdin`-piped UUID-pinned `op item edit` rotation).
4. **Declarative Cookie Sessions & Opt-In Same-Origin Redirects (`ADR-0008`):**
   - `auth.type: "cookie"` executes a declarative `POST` login (`json` or `form`) using vault-verified credentials into a **host-only in-memory cookie jar** strictly partitioned by `(bindingId, origin)` (`Secure` required, no `Domain` widening, `__Host-`/`__Secure-` enforcement, RFC 6265 §5.1.4 slash-boundary `Path` matching, `secrets.<id>.ttlSeconds` cap, `hasValidSession()` mid-TTL re-login, and `401` singleflight re-auth).
   - `policy.redirects` (`{ "mode": "same-origin", "maxHops": 3 }`) follows `301`/`302`/`303`/`307`/`308` within the exact `binding.origin`, re-validating every hop's raw path segments, method transitions, query params, GraphQL prohibition, and `confirm: "dialog"` cache approval while failing closed on cross-origin redirects (`upstream_redirect`).
5. **Multi-Encoding Byte Scrubbing & Zero-Stdout Error Contract (`ADR-0001`):**
   - Scrubs vault credentials, OAuth tokens, active/retired/rejected `Set-Cookie` values, `name=value` & Basic `user:pass` composites, and login-response JSON tokens (`>= 8` bytes) across raw, `base64`, `base64url`, `encodeURIComponent`, `formUrlEncodeComponent`, and JSON-escaped wire forms; strips `Content-Encoding` and `Set-Cookie*`.
   - On HTTP `>= 300`, `sap` writes **0 bytes to `stdout`**, emits structured JSON to `stderr`, and exits non-zero (`| jq -e` exits `4`).

---

## Quickstart (Standard Profile)

> **Prerequisite:** A system-installed Node.js `>= 22.14.0` (or `>= 23.7.0`) in `/opt/homebrew/bin`, `/usr/local/bin`, or `/usr/bin` (e.g., `brew install node`). Version-manager shims (`nvm`, `volta`, `fnm`) are intentionally ignored by the daemon.

```bash
# 1. Create the private config dir (0700) and copy the example config (0600)
mkdir -p ~/.config/skill-auth-proxy
chmod 0700 ~/.config/skill-auth-proxy
cp hosts.example.json ~/.config/skill-auth-proxy/hosts.json
chmod 0600 ~/.config/skill-auth-proxy/hosts.json
#    (edit "secrets": one { "provider", "ref": { account, vault, itemId } } mapping per binding)
#    Plugin users instead run, in a terminal: sap setup <plugin>/config/sap-fragment.json  (ADR-0009)

# 2. On each 1Password item, add custom field: sap_allowed_origin = https://api.github.com
# 3. Verify setup (plus optional --vault / --probe checks) and make an authenticated call
./bin/sap doctor
./bin/sap get 'https://api.github.com/user/repos?per_page=5' | jq -e '.[].full_name'
```

---

## Hardened Profile & macOS Seatbelt Sandbox (`v0.5`)

For full **Tier-2 (`T2`) prompt-injection resistance** on macOS, `sap install --hardened` installs root-owned runtime/config artifacts (`root:wheel`), starts a `/Library/LaunchAgents` service in the console user's Aqua session (outside the agent sandbox so 1Password TouchID and `osascript` write dialogs continue to work), and emits a parameterized XNU Seatbelt sandbox profile (`agent-sandbox.sb`).

> **Hardened Prerequisites (macOS):** Root-owned (`uid 0`, non-group/world-writable) `node >= 22.14` and `op` binaries in `/usr/local/bin` or `/usr/bin` (e.g., official Node.js and 1Password CLI `.pkg` installers; user-writable `/opt/homebrew/bin` binaries are intentionally rejected under `--hardened`).

```bash
# Preview the installation plan, LaunchAgent plist, and Seatbelt profile without root:
./bin/sap install --hardened --dry-run --config ~/.config/skill-auth-proxy/hosts.json

# Install root-owned /usr/local/{bin/sap,lib/skill-auth-proxy,etc/skill-auth-proxy} + LaunchAgent:
sudo ./bin/sap install --hardened --config ~/.config/skill-auth-proxy/hosts.json

# Verify hardened binary/config ownership, path hygiene, and LaunchAgent health:
/usr/local/bin/sap doctor --hardened

# Run your AI coding agent confined to the workspace with UDS-only network egress:
/usr/bin/sandbox-exec \
  -f /usr/local/etc/skill-auth-proxy/agent-sandbox.sb \
  -D WORKSPACE_DIR="$(pwd -P)" \
  <agent-command>

# Reload after editing /usr/local/etc/skill-auth-proxy/hosts.json, or uninstall cleanly:
/usr/local/bin/sap restart
sudo /usr/local/bin/sap uninstall --hardened
```

---

## Embedding in Consumer Plugins

Consumer plugins do not need users to install `skill-auth-proxy` separately. Build the unminified, zero-runtime-dependency single-file bundle and vendor it inside your plugin:

```bash
npm run build        # Emits dist/sap.mjs + dist/sap.mjs.sha256
npm run test:bundle  # Runs the full adversarial test suite against dist/sap.mjs
```

See [docs/EMBEDDING.md](docs/EMBEDDING.md) for the plugin-anchored wrapper, `hosts.json` merge template, and Standard/Hardened coexistence guarantees.

---

## Repository Layout

```text
skill-auth-proxy/
├── README.md
├── AGENTS.md
├── hosts.example.json              # Example bearer, GraphQL, OAuth 2.1, & cookie-session bindings
├── scripts/
│   └── build.mjs                   # Unminified single-file dist/sap.mjs bundler
├── docs/
│   ├── EMBEDDING.md                # Consumer-plugin vendoring & AUTH.md guide
│   ├── ROADMAP.md                  # Phased delivery plan (v0.1 -> v0.5) & test corpus
│   └── adr/
│       ├── 0001-unix-socket-and-host-pinned-auth.md
│       ├── 0002-host-direct-routing.md
│       ├── 0003-pluggable-secret-providers.md
│       ├── 0004-embeddable-single-file-distribution.md
│       ├── 0005-write-confirmation-and-vault-diagnostics.md
│       ├── 0006-graphql-policy-and-trusted-documents.md
│       ├── 0007-oauth-pkce-and-device-grant.md
│       ├── 0008-hardened-profile-and-cookie-sessions.md
│       └── 0009-plugin-binding-fragments-and-sap-setup.md
├── bin/
│   └── sap                         # Zero-runtime-dependency Node.js UDS CLI client
├── src/
│   ├── proxy/                      # UDS daemon, router, vault, providers/, oauth, cookies, graphql, confirm, forward
│   ├── cli/                        # Atomic lock launcher, install --hardened, login, doctor
│   └── shared/                     # Runtime hygiene, UDS client, version/semver checks
├── examples/
│   └── standalone-plugin/          # Optional standalone plugin.json + hooks.json reference
└── skills/
    └── example-github/
        └── SKILL.md                # Example pure SKILL.md (`sap get 'https://...' | jq -e`)
```

See [docs/ROADMAP.md](docs/ROADMAP.md) for the phased implementation history and verification suite.
