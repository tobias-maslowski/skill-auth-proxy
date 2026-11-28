# `skill-auth-proxy` (`sap`)

A zero-dependency, lightweight local authentication reverse proxy and CLI client (`sap`) for AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI), packaged as a distributable **Agent Plugin**.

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
│  2. Invokes the `sap` POSIX CLI wrapper + jq:                  │
│     sap get /github/user/repos | jq -e '.[].full_name'         │
└───────────────────────────────┬────────────────────────────────┘
                                │ (0600 Unix Socket inside 0700 dir)
                                │ (Auto-starts daemon with env -i & --disable-sigusr1)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ skill-auth-proxy Daemon (Standard-Library Node.js)             │
│                                                                │
│  • Matches route prefix (/github/) -> binding id               │
│  • Intersects skill route.json narrowing with trusted ceiling  │
│  • Construct-don't-filter URL path builder (segment-decoded)   │
│  • Lazily fetches secret + allowed origin from 1Password item  │
│    (verifying item's vault URL matches target upstream origin) │
│  • Per-account & per-item singleflight mutex + secret TTL      │
│  • Forwards strictly allowlisted headers with redirect: manual │
│  • Scrubs literal secret values (raw/b64/url) from responses   │
│  • Writes structured audit log (no secrets or bodies)          │
└───────────────────────────────┬────────────────────────────────┘
                                │ (HTTPS to verified vault origin)
                                ▼
┌────────────────────────────────────────────────────────────────┐
│ Upstream API (https://api.github.com, https://api.linear.app)  │
└────────────────────────────────────────────────────────────────┘
```

---

## Tiered Threat Model

`skill-auth-proxy` separates **credential disclosure** from **authority containment** and defines two deployment profiles:

| Tier | Adversary / Scenario | Standard Profile (User-Space) | Hardened Profile (Root Config + Agent Sandbox) |
| :--- | :--- | :--- | :--- |
| **T0: Accidental Leakage** | Secrets leaking into LLM transcripts, `env`, logs, screenshots, or shared sessions | **Full Protection** (Secrets never enter agent env/stdout; responses are literal-scrubbed) | **Full Protection** |
| **T1: Opportunistic Injection** | Prompt injection running `printenv`, `cat ~/.env`, or redirecting a route to an attacker host | **Protected via Vault-Bound Origins** (1Password item carries its own allowed origin URL) | **Full Protection** |
| **T2: Deliberate Same-UID Adversary** | Prompt-injected shell actively editing user-writable proxy code/config or calling `op` directly | **Not Protected** (Same-UID shell can edit user files or invoke `op` directly) | **Protected** (Root-owned code/ceilings + agent OS sandbox restricting egress to socket only) |
| **T3: Co-Tenant Same-UID Processes** | Unrelated local process (e.g., malicious `npm postinstall`) hitting the warm proxy socket | **Mitigated Window** (Short secret TTL, idle exit, audit log, optional write confirmation) | **Protected** (Sandbox-scoped socket + native write confirmation) |
| **T4: Browser / LAN Attackers** | Malicious website in browser (CSRF, DNS rebinding) or LAN peers | **Full Protection** (`0600` Unix Domain Socket is unreachable from browsers) | **Full Protection** |

> [!IMPORTANT]
> **Real Security Boundaries:** Under same-UID execution, the hard boundaries are **1Password's biometric authorization prompt** and **the OS sandbox wrapping the agent**. Storing the allowed `website`/`url` directly inside each 1Password item ensures an agent cannot rebind a credential to a different origin without modifying the vault item itself.

---

## Key Security Controls

1. **Vault-Carried Origin Binding (Anti-Confused-Deputy):**
   - Each 1Password item stores its canonical upstream origin in its URL/website field (or `allowed_origin` field).
   - The proxy fetches the credential and allowed origin together (`op item get --format json`) and refuses to inject the credential unless the target origin exactly matches the vault item's origin.
2. **Trusted Ceilings vs. Untrusted Route Narrowing:**
   - Trusted binding config defines the maximum allowed methods, path patterns, and confirmation rules (**ceiling**).
   - Skill `route.json` files can only **narrow** (intersect) those permissions and map ergonomic prefixes—never widen them.
3. **Construct-Don't-Filter URL Building & Header Allowlisting:**
   - Rejects non-origin-form request targets. Splits raw paths on `/`, percent-decodes each segment once, rejects `.`, `..`, empty segments, or segments containing `/ \ ; %` or control chars, re-encodes each segment, and joins onto the base URL.
   - Forwards only an explicit header allowlist (`Accept`, `Accept-Language`, `Content-Type`, `If-None-Match`, `If-Match`, plus per-binding headers). Never forwards `X-HTTP-Method-Override`, `X-Original-URL`, or caller `Authorization`/`Cookie`.
4. **Literal Secret Scrubbing & Manual Redirects:**
   - Uses `redirect: "manual"` (never leaking `Authorization` across cross-origin `3xx` redirects).
   - Replaces any exact occurrence of an injected secret (raw, base64, or URL-encoded) in response headers and bodies with `[REDACTED]`.
5. **Hardened Daemon Launch & `sap` Client Wrapper:**
   - Launched via `env -i` with absolute binary paths, `--disable-sigusr1` (preventing same-UID Node inspector attachment), `umask(0o177)` inside a `0700` directory, and `flock` single-instance locking.
   - The `sap` POSIX CLI wrapper sets `curl --fail-with-body`, `set -o pipefail`, starts the daemon on demand if idle-exited, and returns structured JSON error envelopes (`policy_denied_method`, `auth_required`, etc.).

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
│   └── sap                         # POSIX-sh client wrapper (sap get /github/...)
├── src/
│   ├── proxy/                      # Zero-dependency Node.js Unix socket proxy
│   └── cli/                        # Daemon launcher, healthcheck, & `sap doctor`
└── skills/                         # Progressive HTTP skills bundled with the plugin
    └── example-github/
        ├── SKILL.md                # Agent instructions (`sap get /github/... | jq -e`)
        └── route.json              # Declarative route prefix & narrowing rules
```

See [docs/ROADMAP.md](docs/ROADMAP.md) for the phased implementation plan and verification suite.
