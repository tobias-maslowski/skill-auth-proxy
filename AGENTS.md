# Agent Context Router (`skill-auth-proxy`)

> **READ FIRST:** This file is a routing index (<70 lines) designed to prevent context overload. Only load the scoped docs and ADRs relevant to your current task.

## 1. Project Mission
`skill-auth-proxy` (`sap`) is a zero-runtime-dependency Node.js authentication reverse proxy and Unix-socket CLI client built as a standalone tool and embeddable single-file runtime (`dist/sap.mjs`) for consumer Agent Plugins. It lets standard progressive HTTP skills (`sap get 'https://api.example.com/...' | jq -e`) call authenticated APIs without exposing credentials to the agent's shell environment or LLM transcripts—with zero proprietary skill boilerplate.

## 2. Progressive Context Routing Table

| Path | Responsibility | Governing Docs & ADRs |
| :--- | :--- | :--- |
| `docs/ROADMAP.md` | Phased implementation plan (`v0.1`–`v0.5`), scope boundaries, and adversarial test requirements | `docs/ROADMAP.md`, `docs/EMBEDDING.md` |
| `src/proxy/` | Unix Domain Socket HTTP server (`daemon.mjs` / `server.mjs`), host-direct origin/binding router, pluggable secret providers & vault-origin verifier, OAuth 2.1 (`oauth.mjs`), GraphQL lexer/policy (`graphql.mjs`), native write confirmation (`confirm.mjs`), RFC 3986 segment builder, byte scrubber | `docs/adr/0001-unix-socket-and-host-pinned-auth.md`, `docs/adr/0002-host-direct-routing.md`, `docs/adr/0003-pluggable-secret-providers.md`, `docs/adr/0004-embeddable-single-file-distribution.md`, `docs/adr/0005-write-confirmation-and-vault-diagnostics.md`, `docs/adr/0006-graphql-policy-and-trusted-documents.md`, `docs/adr/0007-oauth-pkce-and-device-grant.md` |
| `bin/sap`, `src/cli/`, `scripts/build.mjs` | `node:http` UDS client (`0` stdout bytes on `>=300`), `__serve` self-spawn, version-skew guard, atomic lock launcher, `sap login` (`login.mjs`), vault/probe `doctor`, unminified `dist/sap.mjs` bundler | `docs/adr/0001-unix-socket-and-host-pinned-auth.md`, `docs/adr/0002-host-direct-routing.md`, `docs/adr/0003-pluggable-secret-providers.md`, `docs/adr/0004-embeddable-single-file-distribution.md`, `docs/adr/0005-write-confirmation-and-vault-diagnostics.md`, `docs/adr/0007-oauth-pkce-and-device-grant.md` |
| `skills/*/` | Standard `SKILL.md` runbooks invoking `sap` with standard `https://` URLs (zero proprietary sidecar files) | `docs/adr/0002-host-direct-routing.md`, `docs/EMBEDDING.md` |

## 3. Non-Negotiable Security & Architectural Rules
1. **Node Built-Ins Only at Runtime:** Runtime code (`bin/sap`, `src/`, `dist/sap.mjs`) uses **only** built-in `node:*` modules and global `fetch`. Forbidden at runtime: npm runtime dependencies, `node:vm`, `module.register`, custom loaders, or `--experimental-*` flags. (Pinned build-time `esbuild` devDependency is allowed solely to emit the unminified `dist/sap.mjs` bundle.)
2. **Unix Domain Socket & Atomic Node Lock:** Never bind an unauthenticated TCP port for proxy traffic. Verify `~/.skill-auth-proxy/` has `(st.mode & 0o777) === 0o700` and `realpath === dir`, enforce `Buffer.byteLength(sockPath) <= 103`, set `process.umask(0o177)` before `server.listen()`, and synchronize startup with atomic `fs.mkdirSync(lockDir, { mode: 0o700 })` (never `flock`, which is absent on macOS).
3. **Strict Allowlist Env & Binary Launch:** Resolve `node` and provider binaries (e.g., `op`) from hardcoded system paths verified for non-group/world-writable ownership (`uid === 0 || uid === os.userInfo().uid`; strict `uid === 0` in Hardened Profile; never caller `$PATH`), `HOME`/`USER` from `os.userInfo()`, and OS-verified `TMPDIR`. Pass `--socket`/`--config` via CLI args (not env). Spawn with `env -i` and `--disable-sigusr1`, passing **only** `{ HOME, USER, LOGNAME, TMPDIR, LANG, XDG_RUNTIME_DIR }`. Abort startup if any other key exists in `process.env`.
4. **Pluggable Providers, Unconditional Vault-Carried Origin Binding, & Host-Direct Routing:**
   - Secret providers live in a closed static registry (`src/proxy/providers/`, `1password` built-in); never dynamically `import()` provider paths or run user-defined commands from `hosts.json`.
   - Fetch secrets via the binding's configured provider (`providers.<id>` + `bindings.<id>.secret`, defaulting only when exactly 1 provider is configured) under centralized `${providerId}\0`-namespaced singleflight locking and a 45s timeout. Unconditionally assert the normalized item's stored `sap_allowed_origin` metadata (never echoed from config; failing closed if present and empty/malformed; falling back to stored URLs without userinfo only when absent) canonicalizes (`https:` only) to the binding's `origin`.
   - Route strictly by `X-SAP-Origin` (and optional `X-SAP-Binding` via `-b`) against `~/.config/skill-auth-proxy/hosts.json` (`bindings.<id>.policy`), failing closed with `409 ambiguous_binding` when multiple bindings share an origin. Never add `route.json` or `sap -> skills` discovery.
5. **Construct-Don't-Filter URLs, Closed Methods, & Forbidden Headers:**
   - Split target URLs grammatically in `bin/sap` before `new URL()` (validating authority only, preserving raw path/query verbatim).
   - Enforce closed methods `{ GET, HEAD, POST, PUT, PATCH, DELETE }`, reject bodies on `GET`/`HEAD`, decode path segments once, reject `.`, `..`, `/ \ ; %`, and `0x00`–`0x1F`/`0x7F`–`0x9F`, and re-encode with an RFC 3986 `pchar` encoder (minus `;`) preserving `:` and `@`.
   - Rebuild queries via `URLSearchParams` (blocking auth/override keys), enforce an immutable forbidden-header set (including `X-SAP-*`), gate `/__health`/`/__unlock` on absent `X-SAP-*`, and use `redirect: "manual"`.
6. **Multi-Encoding Byte Scrubbing & Zero-Stdout Error Contract:**
   - Scrub secrets (`>= 8` bytes) across raw, `base64`, `base64url`, `encodeURIComponent`, JSON-escaped, and composite Basic `base64(user:pass)` forms; strip `Content-Encoding`/`Set-Cookie*` and recompute `Content-Length`.
   - On HTTP `>= 300`, `sap` must write **0 bytes to `stdout`**, output structured JSON to `stderr` (`upstream_redirect` with scrubbed `Location` on `3xx`; `X-Skill-Proxy-Error` on `>= 400`), and exit non-zero.
