# ADR 0002: Host-Direct Routing & Elimination of `route.json`

- **Status:** Accepted (Implemented in `v0.1.1`)
- **Date:** 2026-11-28
- **Supersedes (in part):** `ADR-0001` §3 (`routeSources`, `route.json`, `basePath`, `ceiling` naming, and prefix-based routing)

## Context and Problem Statement
In `v0.1` (`ADR-0001`), `hosts.json` declared `routeSources` directories scanned by `sap` at startup for per-skill `route.json` manifests, and skills addressed APIs using arbitrary proxy prefixes (e.g., `sap get /github/user/repos`).

Evaluating `v0.1` against our three core values—**Lightweight**, **Security**, and **Convenience**—surfaced three structural flaws:
1. **Inverted Dependency (`sap -> skills`):** The proxy daemon had to know where skill directories lived, traverse them on startup, deduplicate symlinks, and quarantine colliding prefixes.
2. **Proprietary Skill Protocol Boilerplate:** Every HTTP skill had to ship a `sap`-specific `route.json` file (or custom frontmatter) and agree on an arbitrary `/prefix/` alias, polluting the standard `SKILL.md` format.
3. **False Security Boundary:** Because `sap` is invoked from a shell, it cannot cryptographically identify *which* `SKILL.md` the agent is currently reading. `route.json` never enforced per-skill identity—it only restricted a URL prefix, while `~/.config/skill-auth-proxy/hosts.json` + unconditional 1Password vault origin verification (`sap_allowed_origin` / `urls[].href`) was always the real security boundary.

An independent Pro-tier architectural review evaluated this proposal against **Lightweight**, **Security**, and **Convenience**, catching critical URL-parsing differentials, multi-account `default` footguns, direct-UDS caller edge cases, and `v0.1 -> v0.1.1` migration risks, all of which are incorporated below.

## Decision Drivers
* **Lightweight:** Keep zero npm runtime dependencies, shrink the security core, and remove filesystem route discovery, symlink handling, collision quarantine, and `basePath` path-mapping indirection.
* **Security:** Preserve 100% of `ADR-0001`'s security invariants (UDS transport, Construct-Don't-Filter RFC 3986 path building, unconditional 1Password vault origin check, multi-encoding byte scrubbing, zero-stdout error contract) while eliminating WHATWG-vs-RFC3986 URL differentials and cross-account ambiguity.
* **Convenience:** Let skills stay 100% standard `SKILL.md` files calling real `https://` API URLs directly (`sap get 'https://api.github.com/user/repos' | jq -e ...`) with zero proprietary files or custom frontmatter.

## Decision Outcome

### 1. Strictly One-Way Dependency (`skills -> sap`)
* Remove `route.json`, `routeSources`, `discoverRoutes()`, `compileRoutes()`, and prefix-quarantine machinery completely.
* Skills contain only standard `SKILL.md` files invoking `sap` with standard upstream `https://` URLs. `sap` has zero knowledge of skill directories.

### 2. Host-Direct CLI & Grammar-First URL Splitting (`bin/sap`)
* Callers pass real upstream HTTPS URLs directly:
  ```bash
  sap get 'https://api.github.com/user/repos?per_page=20' | jq -e '.[].full_name'
  ```
* When multiple bindings share the same `origin`, callers disambiguate with `-b <bindingId>` / `--binding <bindingId>`.
* **Flag Parsing:** Implement a single sequential flag-aware parser accepting `-b`/`--binding` and `--socket` both **before and after** the HTTP verb (`sap -b work get <url>`, `sap get -b work <url>`, `sap get <url> -b work`), without ever stealing flags from `-d` or `-H` values. Reject duplicate `-b`, empty `-b ""`, `-b` on non-HTTP subcommands (`status`, `stop`, `restart`, `doctor`, `unlock`), and any user `-H` header starting with `x-sap-` (exit `2`).
* **Grammar-First URL Splitting (No `new URL()` on the Full String):**
  1. Require printable non-space ASCII (`/^[\x21-\x7E]+$/`) to prevent WHATWG `\t`/`\n`/`\r` stripping and Node `http.request` `latin1` mojibake.
  2. Reject `#` anywhere in the target (catching trailing `#` as well as fragments).
  3. Split scheme + raw authority from raw path+query via `/^https:\/\/([^/?#\\]+)([/?].*)?$/i` and reject `@` in `rawAuthority` (catching `user@`, `:@`, and `@`).
  4. Validate **only** `rawAuthority` with `new URL('https://' + rawAuthority)`: require `protocol === 'https:'`, `!username && !password`, `pathname === '/'`, `!search && !hash`, non-empty `hostname` without trailing `.`, and `rawAuthority.toLowerCase().replace(/:443$/, '') === u.host` (supporting uppercase hostnames and explicit `:443` while rejecting hex/octal IP obfuscation).
  5. Construct `reqPath` from the untouched `rest`: `rest === '' ? '/' : rest.startsWith('?') ? '/' + rest : rest`. This preserves raw path/query bytes verbatim (`//`, `..`, `%2e`, `\`, `;`) for `server.mjs`'s single-decode Construct-Don't-Filter pipeline.

### 3. UDS Wire Protocol & Server-Side Binding Resolution (`server.mjs` / `router.mjs`)
* Keep origin-form `req.url` (`/<path>?<query>`) on the Unix Domain Socket HTTP request and transmit routing metadata in internal headers:
  - `X-SAP-Origin: https://api.github.com` (required)
  - `X-SAP-Binding: <bindingId>` (optional, sent only when `-b`/`--binding` is provided)
* **Internal Header Isolation:** Add `lower.startsWith('x-sap-')` to both `isForbiddenHeader()` and `validateHostsConfig()`'s `auth.headerName` check so `X-SAP-*` headers can never be forwarded upstream or used as custom auth headers.
* **Control-Endpoint Isolation:** Gate internal `GET /__health` and `POST /__unlock` endpoints on the absence of any `X-SAP-*` request header (`!Object.keys(req.headers).some((k) => k.toLowerCase().startsWith('x-sap-'))`) so upstream paths like `https://internal.example.com/__health` are never intercepted.
* **Direct-UDS Caller Hardening & Resolution:**
  1. Require `X-SAP-Origin` (fail closed `400 missing_origin` if absent; validate via `assertCanonicalHttpsOrigin()`, failing closed `400 invalid_origin` if invalid).
  2. If `req.headers['x-sap-binding'] !== undefined`: fail closed `400 invalid_binding` if not a non-empty string; look up via `Object.hasOwn(state.bindings, bindingId)` (with `state.bindings = Object.create(null)`), failing closed `404 unknown_binding` if absent and `400 origin_mismatch` if `binding.origin !== targetOrigin`.
  3. If `X-SAP-Binding` is absent: find all bindings matching `b.origin === targetOrigin`:
     - `0` matches $\rightarrow$ `404 host_not_configured` (fail closed).
     - `1` match $\rightarrow$ select it.
     - `> 1` matches $\rightarrow$ always fail closed with `409 ambiguous_binding` listing candidate binding IDs only (never `vault`, `itemId`, or `account`) and remediation (`Pass -b <bindingId>`). There is **no** `default: true` fallback, preventing silent cross-account writes when a second account is added.
  4. Execute the unchanged `ADR-0001` Construct-Don't-Filter segment builder, `matchesPolicy(binding.policy, method, segments)`, query rebuild, header filter, unconditional 1Password vault origin check, `redirect: "manual"` forwarding, and multi-encoding byte scrubbing.

### 4. Simplified `hosts.json` Schema & Fail-Closed Migration
```json
{
  "op": {
    "account": "my.1password.com"
  },
  "bindings": {
    "github-personal": {
      "origin": "https://api.github.com",
      "vault": "Private",
      "itemId": "GitHub-PAT",
      "secretTtlSeconds": 600,
      "auth": {
        "type": "bearer",
        "field": "token"
      },
      "policy": {
        "allow": [
          { "methods": ["GET"], "paths": ["/user", "/user/repos", "/repos/*/**"] },
          { "methods": ["POST"], "paths": ["/repos/*/*/issues/*/comments"] }
        ],
        "deny": ["/gists/**", "/authorizations/**"],
        "allowHeaders": ["X-GitHub-Api-Version"],
        "allowQueryParams": ["per_page", "page", "state", "sort"]
      }
    }
  }
}
```
* **Removed:** `routeSources` and `basePath` (full-URL matching makes `policy` 1:1 WYSIWYG against real upstream paths, including subpath-hosted services like `/gitlab/api/v4/**`).
* **Renamed:** `ceiling` $\rightarrow$ `policy`.
* **Binding ID Validation:** Binding keys must match `/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`.
* **Fail-Closed `v0.1` Migration Guards:** `validateHostsConfig()` explicitly rejects deprecated keys (`routeSources`, `basePath`, `ceiling`) with actionable migration errors so an upgraded config with a former `basePath` can never silently widen access.
* **Strict Policy Pattern Validation:** `validatePolicy()` requires every path pattern in `allow[].paths` and `deny` to start with `/` and rejects `?`, `#`, `//`, `..`, `\`, `%`, `;`, and control characters (preventing silent fail-open `deny` rules if a full URL is pasted).

### 5. Observability & Diagnostics
* **`audit.jsonl`:** Replace `routePrefix` with `origin` in `appendAuditLog` (`src/proxy/forward.mjs`), recording resolved `origin` and `bindingId` on both allowed and denied requests.
* **`GET /__health` & `sap doctor`:** Report configured `bindings` (`id`, `origin`), removing `routes`, `routeSources`, and `quarantined`.
