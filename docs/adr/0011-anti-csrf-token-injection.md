# ADR 0011: Anti-CSRF Token Injection (`binding.csrf`)

- **Status:** Proposed (Target `v0.7.0`)
- **Date:** 2026-11-30
- **Builds On:** `ADR-0001` (Byte Scrubbing), `ADR-0002` (Host-Direct Routing & Forbidden Headers), `ADR-0003` (Pluggable Secret Providers), `ADR-0005` (Write Confirmation), `ADR-0008` (Cookie Sessions & Same-Origin Redirects), `ADR-0009` (Binding Fragments & `sap setup`)

## Context and Problem Statement
Many session-based APIs require an anti-forgery token on state-changing requests in addition to the session credential:

| Pattern | Example | How the token is obtained | How it is sent |
| :--- | :--- | :--- | :--- |
| Token endpoint | Adobe AEM (Granite CSRF filter) | `GET /libs/granite/csrf/token.json` → `{"token":"…"}` | `CSRF-Token` header |
| Response header | Various portals (`X-CSRF-Token: Fetch`) | Header on a designated `GET` | Same header on writes |
| Double-submit cookie | Spring Security, Angular (`XSRF-TOKEN`) | Cookie set in the session jar | `X-XSRF-TOKEN` header |

`sap` cannot serve these APIs' writes today:
- Cookie-session login tokens matching `/csrf/i` are deliberately **scrubbed** from responses (`ADR-0008` §9), so the agent never sees them.
- The forbidden-header set and `Cookie` stripping prevent the agent from echoing a token anyway.
- Exposing the token to the agent would defeat the point: it is session-bound authority.

This blocks migrating write tools of MCP servers such as AEM to `sap` skills (`docs/EMBEDDING.md` §7). Only the daemon can hold this state, because the agent must not see it.

## Decision Drivers
* **Agent never sees or sets the token:** Fetched, cached, injected, and scrubbed entirely inside the daemon.
* **Declarative and closed:** A fixed set of extraction sources and no expressions, regexes, or HTML scraping; configured in the plugin-owned binding (fragment-installable, reviewed in `sap setup`).
* **No policy bypass:** The token fetch is a fixed, binding-author-declared `GET` on the binding origin. It is not an agent-reachable path and adds no `allow` rule.
* **Preserve ordering invariants:** Policy → confirmation → credentials → CSRF token → forward. A denied or unconfirmed write never triggers a token fetch.
* **Generic, not a state API:** This is an auth-mechanism extension, not general skill state (see `ADR-0010` Considered Options 1).

## Considered Options
1. **Let skills fetch the token and pass it with `-H`.** Rejected: the token would enter the transcript, and the scrubber would blank it anyway.
2. **New `auth.type: "cookie+csrf"`.** Rejected: CSRF is independent of how the session is authenticated (AEM accepts basic auth or login-token cookies; both may require CSRF), so tying it to one auth type duplicates the schema.
3. **Generic "captured value → header" templating.** Rejected: too expressive and hard to review in `sap setup`.
4. **Optional binding-level `csrf` block with a closed set of sources (chosen).**

## Decision Outcome

### 1. Schema (`hosts.json` & fragments)
`csrf` joins `ALLOWED_BINDING_KEYS` and is allowed in fragments (it is plugin-owned policy). Unknown keys fail closed.

```json
"csrf": {
  "source": { "type": "json", "method": "GET", "path": "/libs/granite/csrf/token.json", "pointer": "/token" },
  "header": "CSRF-Token",
  "methods": ["POST", "PUT", "PATCH", "DELETE"],
  "ttlSeconds": 300,
  "refreshOnStatus": [403]
}
```

| Key | Rules |
| :--- | :--- |
| `source.type` | `"json"` (RFC 6901 `pointer` into a JSON response), `"header"` (response header `name`), or `"cookie"` (cookie `name` in the binding's jar; requires `auth.type: "cookie"`) |
| `source.method` / `source.path` | `json`/`header` only. `method` is `"GET"`. `path` is a literal absolute path (no wildcards, query, or fragment) validated by the same rules as policy paths and built through the RFC 3986 segment builder against `binding.origin`. Optional `source.headers`: static non-secret request headers (e.g. `{"X-CSRF-Token":"Fetch"}`), validated against `DISALLOWED_AUTH_HEADERS` |
| `header` | Valid token name; must not be in `DISALLOWED_AUTH_HEADERS`, `authorization`, `proxy-authorization`, `cookie`, or `x-sap-*`; must not equal the binding's own auth header |
| `methods` | Non-empty subset of `POST`, `PUT`, `PATCH`, `DELETE`. Default: all four |
| `ttlSeconds` | Integer `30`–`3600`, default `300`; capped by the session or secret TTL |
| `refreshOnStatus` | Subset of `[400, 403, 419]`, default `[403]` |

On load, the binding's `header` is added to the **per-binding forbidden caller headers**, so a caller-supplied `-H 'CSRF-Token: …'` is rejected with `invalid_header`.

### 2. Request Flow
For a request whose method is in `csrf.methods`:
1. Route, apply policy and GraphQL rules, then confirmation (`ADR-0005`), as today.
2. Resolve credentials (`vaultResolver.resolveCredentials`), as today.
3. **Obtain the token** from the `(bindingId, origin)` CSRF slot. On a miss or expiry, fetch it under a singleflight lock keyed `${bindingId}\0csrf`:
   - `json`/`header`: perform the declared `GET` with the binding's auth (and cookie jar) injected, `redirect: "manual"` (any `3xx` → `csrf_fetch_failed`), a 15s timeout, and a 64 KiB response cap. Read the value at the pointer or header and discard the body.
   - `cookie`: read the named cookie from the jar; if absent, `csrf_token_missing`.
   - Validate the value: a string of 8–4096 bytes with no CTL characters; otherwise `csrf_token_invalid`.
4. Inject `header: <token>` and forward.
5. If the upstream status is in `refreshOnStatus`, evict the slot, refetch once, and replay the **same already-approved request** once. Confirmation is not prompted again; the replay reuses the approval from step 1. A second failure is returned as normal. The retry uses a per-binding cooldown like `lastCookie401Retry`.

The token is never fetched for methods outside `csrf.methods`, for requests that fail policy or confirmation, or by `sap ready` (`ADR-0010`).

### 3. Lifecycle & Scrubbing
- The token slot lives in the binding's session partition. It is cleared on `401` re-auth, cookie re-login, `sap unlock`, binding config change, and daemon exit. It is never persisted or logged.
- Active and retired tokens join the scrub set (`>= 8` bytes) across all encodings (raw, `base64`, `base64url`, `encodeURIComponent`, `formUrlEncodeComponent`, JSON-escaped) in bodies, `Location`, and error messages. The token-fetch response body is never forwarded.
- `audit.jsonl` records `{ type: "csrf_fetch", bindingId, pathname, status }` with no token or header value.

### 4. `sap setup` & Diagnostics
- `sap setup` renders the `csrf` block in the security review. Adding a `csrf` block, or changing its `source.path` or `header`, is shown as an escalation like an `allow` widening.
- `sap doctor --probe <binding>` exercises the token fetch (but not a write) and reports `csrf: ok | <error>`.

### 5. Error Codes
`csrf_fetch_failed` (non-2xx, redirect, timeout, cap exceeded), `csrf_token_missing`, `csrf_token_invalid`. All are `502` with `X-Skill-Proxy-Error`, a scrubbed `reason`, and a `remediation` (`Run: sap doctor --probe <binding>`).

### 6. Threat Model Statement
- **Agent / `T0`–`T1`:** No new disclosure. The token never reaches stdout, stderr, or audit logs, and cannot be set or overridden by the caller.
- **Confused deputy:** Tokens are sent only to `binding.origin`, on declared methods, after policy and confirmation. The fetch path is fixed by the binding author, so the agent cannot turn the fetch into an arbitrary authenticated `GET`.
- **`T3`:** A co-tenant can already make authenticated writes through the socket within policy. CSRF injection does not widen that; write confirmation (`ADR-0005`) remains the control for writes.

### 7. Implementation Notes (deviations and additions)
- **Token charset:** values must be printable ASCII (`0x20`–`0x7E`, no leading or trailing space), which is stricter than "no CTL". Non-ASCII values fail with `csrf_token_invalid`.
- **Forbidden `header`:** in addition to the list in §1, `header` must not be a baseline caller-forwarded header (e.g. `Content-Type`, `Accept`, `If-Match`) and must not appear in `policy.allowHeaders`. `source.headers` uses the full forbidden-header set plus the binding's auth header.
- **Token endpoint reservation (origin-wide):** when `source.type` is `json`, callers get `403 policy_denied` for `source.path` (compared case-insensitively, ignoring a trailing slash) on **every** binding that shares the origin, even if that binding's `policy.allow` covers it, so a second binding cannot read the token. For a `header` source (e.g. SAP Gateway), the fetch path is a normal API path and stays reachable; instead the `source.name` response header is stripped from every response of every same-origin binding, and any value it carries is added to that response's scrub set before the body, `Location`, and other headers are scrubbed, so a token minted by an ordinary request cannot leak through an echo.
- **Invalidation:** a `401` or refresh invalidates the slot right away and advances a per-binding epoch, even when no slot is cached. A token fetch that completes after its epoch or session changed is **discarded** (never cached and never returned to waiters; its token is retired for scrubbing). Waiters refetch once for the current session; if that is stale too, they fail closed with `csrf_fetch_failed`. Every cookie-jar mutation driven by a response (`Set-Cookie` ingestion and `401` eviction, for token fetches, proxied hops, and the daemon's `401` path) re-checks, immediately before mutating and after any `await`, that the partition generation is still the one the request was sent with. A stale response can therefore never overwrite or evict a replacement session. If a `401` arrives for a session that has already been replaced by a healthy newer one, the replacement is neither evicted nor replaced by another login; the request's one permitted replay (same budget and hop rule) reuses it. The forced re-login re-checks this inside the cookie session lock and evicts only while the current generation is still the failed one. Fetched sources are singleflighted per session identity (cookie partition generation, or the credential object for other auth types). `sap unlock` and credential re-fetches are detected lazily: the slot is bound to the credential object, so the next use after unlock refetches and retires the old token. A config change takes effect on daemon restart, and the slot also stores a config fingerprint.
- **Cookie source:** the token is read from the jar on every write, never cached, using the same-name cookie `getCookieHeader` would send for the outbound path (longest path, then oldest). `Set-Cookie` rotation therefore takes effect immediately; old values stay in the jar's retired set for scrubbing. A refresh-on-status replay happens only if the token actually sent on the rejected hop differs from the jar's current value for that hop's wire path.
- **Replay only for the write hop:** a refresh-on-status or `401` re-auth replay happens only when the final status came from a hop that still carried the original method. After a `POST`→`303`→`GET` downgrade, a `403`/`401` on the `GET` hop is returned as-is (a `401` still evicts the cached credential or session).
- **Token-endpoint `401`:** a `401` from the token endpoint rejects the credential exactly like a `401` on a proxied request. Cookie auth evicts the session partition (generation-guarded). OAuth evicts the cached access token, but only if it is still the one that was sent. Static auth uses the daemon's `evictOn401`. No write is sent or replayed; the request fails with `csrf_fetch_failed` and the next request re-resolves the credential.
- **Credential-scoped `401` eviction (static auth):** both the token-endpoint path and the daemon's ordinary `401` path evict the cached static credential only if it is still the one that was sent. The comparison uses an in-memory keyed HMAC fingerprint of the credential material, which is never logged or persisted. The at-most-once-per-60s eviction cooldown is scoped to that credential identity, not to the binding. A delayed `401` for an old credential therefore never evicts a newer one, and a new credential's first `401` evicts it even inside the old credential's cooldown. A repeated `401` for the same credential value within the window is still rate-limited, so the prompt-loop protection of ADR-0001 is kept per credential.
- **Cookie `401` and CSRF state:** a `401` for a cookie session invalidates CSRF state (token slot and epoch) only while the partition is still at the failed hop's generation. If a replacement session already exists, its cached token and in-flight fetch survive; only a slot left over from the failed generation is retired for scrubbing.
- **Single replay budget:** one approved request gets at most **one** replay in total, shared between CSRF refresh-on-status and the `401` OAuth refresh / cookie re-login paths. A `403` followed by a `401` (or the reverse) therefore sends the write at most twice; the second rejection is returned to the caller. If a token re-fetch fails during a refresh, that request gets a new per-request error saying the original request was already sent and rejected; the shared singleflight error seen by other waiters is not modified.
- **Redirects:** with `policy.redirects.mode: "same-origin"`, the token header is set per hop only when that hop's method is in `csrf.methods`; a `301`/`302`/`303` `POST`→`GET` downgrade drops it. The audit entry records `finalMethod` on redirected requests, and the final pathname and query keys (which come from upstream) are scrubbed against active secrets and tokens before they are logged; all audit target fields (`pathname`, `queryKeys`, `reviewedPathname`, `reviewedQueryKeys`) of every entry, including denials and errors, are also scrubbed at one serialization boundary in the daemon against vault active secrets and live/retired tokens. The pathname in a redirect-hop `notify` notification is scrubbed before it reaches the notifier. Cookie path-matching, default-path ingestion, and the cookie-sourced token use the encoded wire pathname of each hop (not the decoded policy pathname).
- **Repeated token headers:** `Headers.get()` joins repeated fields with `", "`. A header-source fetch whose token value contains a comma fails with `csrf_token_invalid`. On proxied responses the combined value and every comma-separated piece are added to the scrub set.
- **Client disconnect:** the daemon checks the request's abort signal before credential resolution, token fetch, and any replay. Waiters on shared work (vault resolution, token fetch, OAuth refresh, cookie re-login) detach on disconnect; a token fetch is aborted when no live waiter remains, and its singleflight entry is removed first so a later caller starts a fresh fetch. `/__csrf/probe` stops when its client disconnects. Both `401` re-auth branches return `499 client_disconnected` once the client is gone. Vault provider calls are not cancelled underneath (other waiters may share them); they finish and populate the cache.
- **Diagnostics:** `sap doctor --probe` calls a new control endpoint, `POST /__csrf/probe` (same `X-SAP-*` gate as `/__unlock`). The daemon fetches the token and returns `{ ok, results: { <id>: { ok, csrf: "ok" | <error code>, reason? } } }`. The probe may resolve credentials, which can trigger a vault unlock. The doctor check is named `csrf_probe`.
- **`sap setup`:** a newly added binding with `csrf` shows a `! anti-CSRF token injection: …` line. On update, adding `csrf`, changing `source` (type, path, name, `pointer` or `headers`) or `header`, or widening `methods` is listed as an escalation.
- **Probe redaction:** `/__csrf/probe` failure reasons are scrubbed with the standard multi-encoding scrubber over the vault's active secrets plus all live and retired CSRF tokens.
- **Session-bound tokens without cookie auth:** for `basic`, `bearer` and `header` auth, `Set-Cookie` from the token fetch is not retained. Upstreams that bind the token to a session cookie (e.g. SAP Gateway with basic auth) need `auth.type: "cookie"`.

## Out of Scope
- Extracting tokens from HTML (`<meta name="csrf-token">`, hidden form fields).
- Per-request one-time tokens that rotate on every response (synchronizer tokens returned in each response header). These may be added later as `source.type: "rotating-header"`.
- Request signing (SigV4, HMAC) and mTLS.

## Consequences
* **Positive:** Write operations on CSRF-protected session APIs (AEM, Spring, Angular-backed portals) become migratable to `sap` skills without exposing tokens; the configuration is declarative and reviewed in `sap setup`.
* **Negative:** One new outbound request type (the token fetch) plus retry/replay logic in the forward path. Both need adversarial tests for ordering, scrubbing, and replay safety.

## Test Requirements
1. Ordering: policy-denied, confirmation-denied, and `GET`/`HEAD` requests never trigger a token fetch (spy on `fetch`).
2. Caller `-H` of the configured header (any case, duplicates) is rejected with `invalid_header`; `X-SAP-*`, `Cookie`, and `Authorization` remain forbidden.
3. Each source type: success; missing value; oversized or CTL-containing value; non-2xx; `3xx` (never followed); timeout; 64 KiB cap.
4. Scrubbing: the token (active and retired) is absent from bodies, `Location`, errors, and `audit.jsonl` in every encoding.
5. Refresh: a `403` triggers exactly one refetch and replay; the replay does not show a second confirmation dialog; a second `403` is returned; the cooldown prevents loops under concurrency.
6. Singleflight: N concurrent writes cause one token fetch.
7. Invalidation on `401` re-auth, cookie re-login, `sap unlock`, and config reload.
8. Schema: unknown keys, wildcard or query `source.path`, a forbidden `header`, `cookie` source without `auth.type: "cookie"`, and out-of-range `ttlSeconds` all fail closed; fragments carrying `csrf` round-trip through `sap setup` with the escalation shown.
