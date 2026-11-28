# Agent Context Router (`skill-auth-proxy`)

> **READ FIRST:** This file is a routing index (<70 lines) designed to prevent context overload. Only load the scoped docs and ADRs relevant to your current task.

## 1. Project Mission
`skill-auth-proxy` (`sap`) is a zero-dependency Node.js authentication reverse proxy and POSIX CLI client packaged as an Agent Plugin. It lets progressive HTTP skills (`sap get /prefix/... | jq -e`) call authenticated APIs without exposing credentials to the agent's shell environment or LLM transcripts.

## 2. Progressive Context Routing Table

| Path | Responsibility | Governing Docs & ADRs |
| :--- | :--- | :--- |
| `docs/ROADMAP.md` | Phased implementation plan (`v0.1`–`v0.5`), scope boundaries, and adversarial test requirements | `docs/ROADMAP.md` |
| `src/proxy/` | Unix Domain Socket HTTP server, vault-bound origin check, segment URL builder, secret scrubber | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |
| `bin/sap` & `src/cli/` | `sap` client wrapper (`--fail-with-body`, on-demand start), `sap doctor`, scrubbed daemon launcher | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |
| `skills/*/` | Progressive `SKILL.md` runbooks and declarative `route.json` permission-narrowing manifests | `docs/adr/0001-unix-socket-and-host-pinned-auth.md` |

## 3. Non-Negotiable Security & Architectural Rules
1. **Node Built-Ins Only:** Use **only** built-in `node:*` modules and global `fetch`. Forbidden: npm runtime dependencies, `node:vm`, `module.register`, custom loaders, or `--experimental-*` flags.
2. **Unix Domain Socket Inside `0700` Directory:** Never bind an unauthenticated TCP port for proxy traffic. Verify `~/.skill-auth-proxy/` is `0700` (not a symlink), set `process.umask(0o177)` before `server.listen(sockPath)`, and guard daemon startup with `flock`.
3. **Scrubbed Daemon Launch:** Always spawn the proxy with `env -i`, absolute `/path/to/node`, `--disable-sigusr1` (blocks same-UID debugger attachment), and absolute `/path/to/op`. Refuse to start if `NODE_OPTIONS`, `*_PROXY`, `NODE_TLS_*`, `NODE_EXTRA_CA_CERTS`, or `OP_SERVICE_ACCOUNT_TOKEN` are present.
4. **Vault-Carried Origin Binding & Trusted Ceilings:**
   - Verify the target upstream origin against the 1Password item's own URL/`allowed_origin` field (`requireVaultOrigin: true`) and trusted binding ceilings (`hosts.json`).
   - Untrusted `route.json` files may only **narrow** (intersect) a binding's allowed methods/paths, never widen them or define new origins/secrets.
5. **Construct-Don't-Filter URLs & Allowlist Headers:**
   - Never pass agent input to `new URL(userInput, base)`. Split raw paths on `/`, decode each segment once, reject empty/`.`/`..` or segments containing `/ \ ; %` or control chars, match against segment allowlists, and re-encode each segment.
   - Forward only an explicit header allowlist. Always overwrite `Authorization`/`Cookie`, hard-block `TRACE`/`TRACK`/`CONNECT`, and set `redirect: "manual"`.
6. **Literal Secret Scrubbing & Structured Errors:**
   - Replace exact matches of any injected secret (raw, base64, URL-encoded) in response headers/bodies with `[REDACTED]`.
   - Always return structured JSON errors with `X-Skill-Proxy-Error` codes (`policy_denied_method`, `auth_required`, etc.) and invoke via `sap` (`curl --fail-with-body` + `pipefail`).
