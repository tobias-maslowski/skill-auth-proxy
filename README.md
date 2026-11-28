# `skill-auth-proxy` (`sap`)

A zero-dependency, lightweight local authentication reverse proxy and Node.js Unix-socket CLI client (`sap`) for AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI), packaged as a distributable **Agent Plugin**.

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
│ AI Coding Agent (Shell / Tool Runner)                          │
│                                                                │
│  1. Reads progressive skill: skills/<name>/SKILL.md            │
│  2. Invokes the `sap` UDS CLI client + jq -e:                  │
│     sap get /github/user/repos | jq -e '.[].full_name'         │
│     (On HTTP >= 300: 0 bytes on stdout -> jq exits 4;          │
│      structured JSON error/redirect printed to stderr)         │
└───────────────────────────────┬────────────────────────────────┘
                                │ (0600 Unix Socket inside 0700 dir)
                                │ (Atomic mkdir lock; scrubbed allowlist env; --disable-sigusr1)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ skill-auth-proxy Daemon (Standard-Library Node.js)             │
│                                                                │
│  • Matches route prefix (/github/) -> bindingId                │
│  • Runtime conjunctive policy: eval(ceiling) && eval(route)    │
│  • Construct-don't-filter RFC 3986 pchar segment URL builder   │
│  • Lazily fetches item via `op item get --format json --reveal`│
│  • Unconditionally verifies vault origin (`sap_allowed_origin` │
│    field or `urls[].href`) === binding's canonical origin      │
│  • Per-account & per-item singleflight mutex + 30s neg backoff │
│  • Forwards closed method & header allowlist (redirect:manual) │
│  • Scrubs raw, b64, b64url, URL, JSON-escaped & composite      │
│    Basic wire credentials from response Buffer                 │
│  • Appends structured audit log (pathname + queryKeys only)    │
└───────────────────────────────┬────────────────────────────────┘
                                │ (HTTPS to verified vault origin)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ Upstream API (https://api.github.com, https://api.linear.app)  │
└────────────────────────────────────────────────────────────────┘
```

---

## Tiered Threat Model

`skill-auth-proxy` separates **credential disclosure** from **authority containment** across three realistic execution tiers:

| Tier | Adversary / Execution Environment | Standard Profile (Unconfined User Shell) | Workspace-Sandboxed Agent + User Daemon | Hardened Profile (Root Install + Agent Sandbox) |
| :--- | :--- | :--- | :--- | :--- |
| **T0: Accidental Leakage** | Secrets leaking into LLM transcripts, `env`, logs, screenshots, or shared sessions | **Full Protection** (Secrets never enter agent env/stdout; responses are byte-scrubbed) | **Full Protection** | **Full Protection** |
| **T1: Route / Config Misdirection** | Untrusted `route.json`, human `hosts.json` typo, or workspace-confined prompt injection trying to send a secret to an attacker host | **Protected against config typos & `route.json`** (Unconditional 1Password vault origin check) | **Protected** (Workspace-confined agent cannot edit `~/.config/skill-auth-proxy` or plugin code) | **Full Protection** |
| **T2: Deliberate Same-UID Escape** | Unconfined shell actively editing user-owned daemon code or running `op` directly | **Not Protected** (Unconfined same-UID shell can edit user files or call `op`) | **Protected if sandbox blocks writes outside `$PWD`** | **Full Protection** (Root-owned code/config + OS sandbox allowing only UDS egress) |
| **T3: Co-Tenant Same-UID Processes** | Unrelated local process (e.g., malicious `npm postinstall`) hitting the warm proxy socket | **Mitigated Window** (10m secret TTL, 15m idle exit, audit log, `v0.2` write dialogs) | **Mitigated Window** | **Protected** (Sandbox-scoped socket + native write confirmation) |
| **T4: Browser / LAN Attackers** | Malicious website in browser (CSRF, DNS rebinding) or LAN peers | **Full Protection** (`0600` Unix Domain Socket is unreachable from browsers) | **Full Protection** | **Full Protection** |

> [!IMPORTANT]
> **Real Security Boundaries:** The hard security boundaries are **1Password's biometric authorization prompt** and **the OS sandbox wrapping the agent**. By unconditionally verifying each 1Password item's `sap_allowed_origin` (or `urls[].href`) against the target upstream origin, a credential cannot be redirected to another domain without modifying the 1Password vault item itself.

---

## Key Security Controls (`v0.1` Core)

1. **Unconditional Vault-Carried Origin Binding:**
   - The proxy fetches credentials via `op item get <itemId> --vault <vaultId> --account <accountId> --format json --reveal`.
   - It inspects the item's `sap_allowed_origin` custom field (failing closed if present and empty/malformed; falling back to `urls[].href` only when absent) and requires an exact canonical `https:` origin match (`https://api.github.com`) before injecting credentials. There is no config boolean to disable this check.
2. **Trusted Ceilings & Runtime Conjunctive Narrowing:**
   - `~/.config/skill-auth-proxy/hosts.json` (`0600` in `0700` dir) defines each binding's single canonical `origin`, optional `basePath`, auth scheme (`bearer`, `basic`, `header`), and policy **ceiling** (`allow` & `deny` method + path rules).
   - Skill `route.json` files are evaluated conjunctively at runtime (`evalCeiling(req) && evalRoute(req)`), so routes can only narrow access; colliding prefixes are quarantined and surfaced in `sap doctor`.
3. **Construct-Don't-Filter RFC 3986 Segment Builder & Closed Allowlists:**
   - Enforces origin-form targets, strips single leading `/`, rejects `//`, decodes each path segment once, rejects `.`, `..`, `/ \ ; %`, and ASCII/C1 control chars (`0x00`–`0x1F`, `0x7F`–`0x9F`), and re-encodes segments with an RFC 3986 `pchar` encoder (minus `;`) preserving `:` and `@`.
   - Enforces a closed HTTP method set (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`), rejects bodies on `GET`/`HEAD`, rebuilds query strings via `URLSearchParams` (blocking auth/override keys), and strips an immutable forbidden-header set (`Authorization`, `Cookie`, `Host`, `X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `Proxy-*`).
4. **Comprehensive Byte-Level Secret Scrubbing & Decompression Safety:**
   - Uses `redirect: "manual"` and streams decompressed response chunks up to `maxResponseBodyBytes` (preventing gzip bombs), strips `Content-Encoding`, `Transfer-Encoding`, `Set-Cookie`, and `Set-Cookie2`, and recomputes `Content-Length`.
   - Scrubs raw, standard `base64`, unpadded `base64url`, `encodeURIComponent`, JSON-escaped (`\/`, `\"`, `\\`, `\u0026`), and—for `basic` auth—the **composite `base64(user + ":" + pass)` wire credential** (preventing 3-byte base64 quantum shift bypasses).
5. **OS-Verified Allowlist Launch & `node:http` `sap` Client:**
   - Launched with an exact environment allowlist (`HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, plus validated Linux `XDG_RUNTIME_DIR`) derived from `os.userInfo()` and OS-verified `TMPDIR` (never caller `$HOME`, `$TMPDIR`, or `$PATH`), runtime paths passed via `--socket`/`--config` CLI args, hardcoded system binary paths verified for non-group/world-writable ownership (`uid === 0 || uid === user`; strict `uid === 0` in `v0.5` Hardened), `--disable-sigusr1`, and atomic `fs.mkdirSync` locking.
   - `bin/sap` uses built-in `node:http` (`{ socketPath }`) rather than `curl`: on HTTP `>= 300`, it emits **0 bytes to `stdout`** and prints structured JSON to `stderr` (`upstream_redirect` with scrubbed `Location` on `3xx`; error + remediation on `>= 400`), causing `sap get ... | jq -e ...` to fail deterministically (`jq` exit `4`) even without outer-shell `pipefail`.

---

## Quickstart

```bash
# 1. Create the private config dirs (0700) and copy the example config (0600)
mkdir -p ~/.config/skill-auth-proxy/skills
chmod 0700 ~/.config/skill-auth-proxy ~/.config/skill-auth-proxy/skills
cp hosts.example.json ~/.config/skill-auth-proxy/hosts.json
chmod 0600 ~/.config/skill-auth-proxy/hosts.json

# 2. Link or copy a skill route manifest into routeSources
ln -s "$(pwd)/skills/example-github" ~/.config/skill-auth-proxy/skills/example-github

# 3. On the 1Password item, add custom field: sap_allowed_origin = https://api.github.com
# 4. Verify setup and make your first authenticated call
./bin/sap doctor
./bin/sap get '/github/user/repos?per_page=5' | jq -e '.[].full_name'
```

---

## Repository & Plugin Layout

```text
skill-auth-proxy/
├── README.md
├── AGENTS.md
├── plugin.json                     # Agent plugin manifest
├── hooks.json                      # Optional SessionStart pre-warm hook
├── docs/
│   ├── ROADMAP.md                  # Phased delivery plan (v0.1 -> v0.5) & test corpus
│   └── adr/
│       └── 0001-unix-socket-and-host-pinned-auth.md
├── bin/
│   └── sap                         # Zero-dependency Node.js UDS CLI client
├── src/
│   ├── proxy/                      # Unix socket server, router, vault resolver, scrubber
│   └── cli/                        # Atomic lock launcher, healthcheck, unlock & doctor
└── skills/                         # Progressive HTTP skills bundled with the plugin
    └── example-github/
        ├── SKILL.md                # Agent instructions (`sap get /github/... | jq -e`)
        └── route.json              # Declarative route prefix & narrowing rules
```

See [docs/ROADMAP.md](docs/ROADMAP.md) for the phased implementation plan and verification suite.
