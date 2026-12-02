# Security Model

Threat model, security controls, and the macOS Hardened Profile for `skill-auth-proxy` (`sap`). Design rationale lives in [`docs/adr/`](adr/).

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

> [!WARNING]
> **`sap` scopes requests, not permissions.** `policy` restricts which method, origin, path, and query keys are sent. Targets a server reads from the body or query values (batch endpoints, `?path=` filters, GraphQL variables, AEM `:applyTo`) are outside its view. The credential's server-side permissions are the authorization boundary: map a dedicated least-privilege credential, never an admin account ([ADR-0012](adr/0012-credential-scoped-authority-and-request-review.md)).

---

## Key Capabilities & Security Controls

1. **Pluggable Secret Providers & Unconditional Vault-Carried Origin Binding (`ADR-0003`):**
   - Secret backends live in a closed static registry (`src/proxy/providers/`, `1password` built-in) with zero dynamic `import()` or user shell commands.
   - `vault.mjs` unconditionally verifies the item's `sap_allowed_origin` custom field (failing closed if present and empty/malformed; falling back to `urls[].href` without userinfo only when absent) against the binding's canonical `https://` origin(s) under 2-tier singleflight locking.
2. **Host-Direct Routing, Write Confirmation, GraphQL AST Policy, CSRF Injection, & Readiness (`ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0010`–`ADR-0012`):**
   - Skills remain pure `SKILL.md` files calling real `https://` URLs (`sap [-b <binding>] <verb> 'https://...' | jq -e`). Multiple bindings on one origin fail closed with `409 ambiguous_binding` until `-b` is supplied.
   - `policy.allow[]` supports native macOS out-of-band confirmation dialogs (`confirm: "dialog" | "notify"`, `confirmTtlSeconds`) executed via static `osascript` **before** fetching vault secrets.
   - **Request review (`ADR-0012`):** the dialog (`Deny` · `View Request…` · `Allow`, `Deny` default) renders a snapshot of what is actually forwarded (encoded URL, query values, non-credential headers, body) between `--- Request content (untrusted) ---` delimiters, with trusted fields above and the trusted footer last. Every content line is sanitised: control, bidi, zero-width, and filler characters become visible `\u{XXXX}` escapes. Known active secrets are redacted best-effort (a cold binding has none cached yet), and content that cannot be rendered faithfully is labelled `⚠ NOT REVIEWABLE` but can still be approved. The message reaches `osascript` via a `0600` file, never `argv`. `View Request…` writes the full view to a `0600` `.txt` file in a verified `0700` `review/` dir and opens it with `/usr/bin/qlmanage`; the viewer and file are removed on every outcome. TTL rules add a duration field defaulting to `0` (this request only). One decision deadline of 180s per request covers queue wait, dialogs, and viewer time.
   - **Anti-CSRF injection (`ADR-0011`):** a binding's `csrf` block makes the daemon fetch the token (fixed `GET` on the binding origin, only after policy and confirmation, no redirects, 15s / 64 KiB caps) or read it from the cookie jar, and inject it on declared write methods. The token never reaches the agent: the `csrf.header` is rejected from callers (`invalid_header`), a `json` token endpoint is `policy_denied` to callers, a `header` source is stripped from every response, and active/retired tokens are scrubbed in all encodings. Failures return `502` `csrf_fetch_failed` / `csrf_token_missing` / `csrf_token_invalid`. A refresh status (default `403`) triggers one refetch and replay of the already-approved request.
   - **Readiness pre-flight (`ADR-0010`):** `GET /__ready` (`sap ready`) reads only in-memory caches; it never reads the vault, prompts, refreshes tokens, or contacts the network. Beyond the binding IDs and origins `/__health` already discloses to same-UID callers (`T3`), it exposes a 1-bit warm/cold signal per binding, plus the cached failure code if the last vault access failed.
   - `policy.graphql` provides a zero-dependency GraphQL lexer/parser blocking GraphQL-over-GET, batching, `extensions` APQ, introspection, and unapproved mutations (`allowOperations`, `allowMutations`, `denyMutations`, `confirmMutations`, SHA-256 `trustedDocuments`), re-serializing validated JSON payloads before forwarding.
3. **Human-Initiated OAuth 2.1 + PKCE & Device Grant (`ADR-0007`):**
   - Unauthenticated agent calls to `auth.type: "oauth"` bindings fail immediately with `401 auth_required` (`0` stdout bytes, zero browser popups).
   - Humans authenticate interactively via `sap login [--device | --no-browser] <binding>` (requiring a real TTY and `0600` `login.token` proof, literal `127.0.0.1` loopback listener with DNS-rebinding `Host` check, `S256` PKCE, RFC 9207 `iss` validation, and `stdin`-piped UUID-pinned `op item edit` rotation).
4. **Declarative Cookie Sessions & Opt-In Same-Origin Redirects (`ADR-0008`):**
   - `auth.type: "cookie"` executes a declarative `POST` login (`json` or `form`) using vault-verified credentials into a **host-only in-memory cookie jar** strictly partitioned by `(bindingId, origin)` (`Secure` required, no `Domain` widening, `__Host-`/`__Secure-` enforcement, RFC 6265 §5.1.4 slash-boundary `Path` matching, `secrets.<id>.ttlSeconds` cap, `hasValidSession()` mid-TTL re-login, and `401` singleflight re-auth).
   - `policy.redirects` (`{ "mode": "same-origin", "maxHops": 3 }`) follows `301`/`302`/`303`/`307`/`308` within the exact `binding.origin`, re-validating every hop's raw path segments, method transitions, query params, GraphQL prohibition, and `confirm: "dialog"` cache approval while failing closed on cross-origin redirects (`upstream_redirect`).
5. **Multi-Encoding Byte Scrubbing & Zero-Stdout Error Contract (`ADR-0001`):**
   - Scrubs vault credentials, OAuth tokens, active/retired anti-CSRF tokens, active/retired/rejected `Set-Cookie` values, `name=value` & Basic `user:pass` composites, and login-response JSON tokens (`>= 8` bytes) across raw, `base64`, `base64url`, `encodeURIComponent`, `formUrlEncodeComponent`, and JSON-escaped wire forms; strips `Content-Encoding` and `Set-Cookie*`.
   - On HTTP `>= 300`, `sap` writes **0 bytes to `stdout`**, emits structured JSON to `stderr`, and exits non-zero (`| jq -e` exits `4`).

6. **Extra Intermediate CAs for Incomplete Chains:**
   - For upstreams that send only their leaf certificate, `hosts.json` accepts `"tls": { "extraCaFiles": ["/abs/path/intermediate.pem"] }` (needs Node `>= 22.19` / `>= 24.5`). Files get the `hosts.json` ownership/mode checks (`0600` in the Standard Profile, root-owned in the Hardened Profile), must contain only CA certificates, and are added to the daemon's default trust store (global, not per-binding), so list only intermediates you trust. `sap doctor` applies them to its probes.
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
