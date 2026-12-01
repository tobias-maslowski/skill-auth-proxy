# ADR 0010: Binding Readiness Pre-Flight (`sap ready`)

- **Status:** Proposed (Target `v0.7.0`)
- **Date:** 2026-11-30
- **Builds On:** `ADR-0001` (UDS & Zero-Stdout Error Contract), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0005` (Vault Diagnostics), `ADR-0007` (OAuth 2.1), `ADR-0008` (Cookie Sessions), `ADR-0009` (`sap setup`)

## Context and Problem Statement
Skills learn about missing setup lazily: the first `sap` call returns `host_not_configured`, `ambiguous_binding`, `auth_required`, or a `vault_*` error. That is fine for single calls. Multi-step skill workflows (e.g. "read 20 pages, then update 5") can fail midway, after partial writes or wasted context, on a problem a human must fix (`sap setup`, `sap login`, editing a vault field).

`sap status` already lists configured bindings and origins via `/__health`, but it says nothing about whether a binding can serve a request now. It also cannot resolve an origin to a binding the way the router does.

Skills need a cheap, side-effect-free way to ask "will a call to this origin work, and if not, what must the human do?" before starting a workflow.

## Decision Drivers
* **No side effects:** The check must never read the vault, show a biometric or confirmation prompt, refresh OAuth tokens, perform a cookie login, or contact the upstream API. Otherwise a pre-flight becomes a way to make the daemon show prompts or contact the network on the agent's behalf.
* **Same contract as requests:** Not-ready results reuse the existing error codes and `{ error, reason, remediation }` shape, so the `docs/EMBEDDING.md` §6 handling applies unchanged.
* **No new state store:** Readiness comes from the daemon's existing in-memory caches. Nothing new is persisted, and skills cannot write state (rejected in favour of plugin data files; see Considered Options).
* **Routing parity:** Origin and `-b` resolution must reuse the request router, so `ready` and a real request never disagree about which binding applies.

## Considered Options
1. **Generic skill key-value state API in the daemon.** Rejected: no security benefit (the agent can read and write whatever it stores), it adds a persistence surface that a prompt injection could use across sessions, and plugin data directories already cover the need.
2. **Extend `/__health` bindings with a `state` field.** Rejected as the primary interface: `/__health` drives version-skew and upgrade decisions and should stay small and stable; it also cannot resolve origin → binding or return per-binding remediation as an exit code.
3. **Probe by making a real request (e.g. `sap head <url>`).** Rejected: it touches the vault and upstream, may prompt, and is subject to policy (`HEAD` may not be allowed).
4. **Dedicated `sap ready` command backed by a cache-only control endpoint (chosen).**

## Decision Outcome

### 1. CLI
```bash
sap [-b <binding>] ready '<https URL or origin>'
```
- The argument is parsed with the same grammatical splitter as request URLs (`ADR-0002`); only the canonical origin is used, and path/query are ignored.
- **Ready:** exit `0` and print one JSON object to stdout:
  ```json
  { "ready": true, "bindingId": "acme-github", "origin": "https://api.github.com", "authType": "bearer", "state": "warm" }
  ```
- **Not ready:** exit `1` with **0 bytes on stdout** and the standard error object on stderr. Usage errors (missing/invalid URL, bad flags) exit `2`, also with 0 stdout bytes.
- Like request commands, the CLI auto-starts the daemon via `ensureProxy()`. Starting the daemon never touches the vault.

### 2. States
Readiness is computed from in-memory state only:

| `state` | Ready? | Meaning | Source |
| :--- | :--- | :--- | :--- |
| `warm` | yes | Usable credential in memory: a `positiveCache` entry that has not expired (static secrets: `secretTtlSeconds`; OAuth: the earlier of `secretTtlSeconds` and access-token expiry minus leeway), or a cookie session passing `hasValidSession()` | `positiveCache`, cookie jar |
| `cold` | yes | Binding valid and no known failure; the next call reads the vault and **may show a biometric prompt** | Absence of cache entries |
| — (`host_not_configured`) | no | No binding for the origin | Router |
| — (`unknown_binding`, `origin_mismatch`) | no | `-b` names a missing binding or one pinned to another origin | Router |
| — (`ambiguous_binding`) | no | Several bindings share the origin and no `-b` was given | Router |
| — (`auth_required`) | no | OAuth binding whose last credential resolution failed with `auth_required` (no stored token, expired without `refresh_token`, refresh rejected with `invalid_grant`/`unauthorized_client`) and no successful login or resolution since | New `loginRequired` marker (§3) |
| — (`origin_mismatch`, `vault_*`) | no | The last vault access for this binding failed (origin binding, lint, timeout, provider error) **within the last 30s** | `negativeCache` (`NEGATIVE_CACHE_MS`) |

Verified against `v0.6.0` (`src/proxy/vault.mjs`, `vault-oauth.mjs`, `vault-items.mjs`, `cookies.mjs`):
- `negativeCache` records every failure, including OAuth `auth_required`, but only for `NEGATIVE_CACHE_MS` (30s). Relying on it alone would report `cold` for an OAuth binding that still needs `sap login` once 30s have passed. Hence the `loginRequired` marker in §3. Other `vault_*` failures are often transient (locked vault, timeout), so falling back to `cold` after 30s is intended.
- OAuth refresh tokens are not kept in memory beyond the `positiveCache` entry. After it expires, the next call reads the vault (and may refresh), so the state is `cold`, not `warm`.
- `hasValidSession()` does no I/O; it only evicts expired cookies and partitions, which is acceptable for a peek.

The `remediation` for not-ready states is the same text the failing request would return (e.g. `Run: sap login acme-github`). Readiness is advisory: a `warm`/`cold` result does not guarantee the call succeeds (tokens can be revoked upstream; policy may deny the path).

### 3. Control Endpoint
- `GET /__ready?origin=<canonical origin>[&binding=<id>]` on the UDS, under the existing control-route rules (rejected if any `X-SAP-*` header is present; the closed parameter set is validated strictly; unknown parameters fail closed).
- Parameter errors (missing, unknown, duplicate, empty, or not in `encodeURIComponent` form; non-canonical origin; invalid binding ID) return `400 invalid_ready_query`; a request body returns `400 invalid_request`.
- The handler calls the router's binding-resolution function (`resolveBinding()` in `router.mjs`) (refactored out of request routing, with no behaviour change) and then a new `vaultResolver.peekReadiness(binding)` that reads only `positiveCache`, `negativeCache`, `loginRequired`, and `cookieJar.hasValidSession()`. `peekReadiness` must not call `runProviderOp`, `fetchRawItem`, `resolveCredentials`, the confirmation manager, or `fetch`.
- **`loginRequired` marker:** a new in-memory `Map` in `createVaultResolver` from binding ID to the `auth_required` error that set it (fixed-text reason and `Run: sap login <id>` remediation, no secret material), so `ready` returns the same `error` and `remediation` as the failing request (see Implementation Notes for `reason`). `resolveOAuthCredentials` adds the binding when it throws `auth_required`, and removes it on any successful resolution. `invalidateSlotCaches()` removes it for every binding sharing the token slot; that path already runs after `sap login` persists tokens and after rotated-token flushes. `sap unlock` clears it (its forced resolution deletes the marker first; it is set again only if that resolution fails with `auth_required`). Config changes take effect via a daemon restart, so config reload and daemon exit clear it with the process. The marker is never persisted and holds no secret material.
- Responses carry no secret material, so there is nothing to scrub. They are still built from fixed fields only: no item references, vault/account names, token expiry timestamps, or cookie names.
- An older daemon has no `/__ready` control route, so it routes the request like a proxied call and answers `400 missing_origin` (the CLI never sends `X-SAP-Origin` to `/__ready`); a `404 not_found` is treated the same way. The CLI maps both to `daemon_upgrade_required` (`remediation: "Run: sap restart"`, or the Hardened upgrade command when `health.hardened`).

### 4. Skill Usage (`docs/EMBEDDING.md` §6)
Add to the §6 snippet: *before a multi-step workflow, run `"${PLUGIN_ROOT}/scripts/sap" [-b <id>] ready '<origin>'` once per origin; on failure, stop and hand the `remediation` to the user. A `cold` state means a biometric prompt may follow; that is normal.* Skills must not call `ready` before every request.

### 5. Threat Model Statement
`/__ready` tells any same-UID process which origins are configured and whether a session is warm (`T3`). `/__health` already discloses binding IDs and origins, so this adds only a 1-bit "warm" signal per binding. That is accepted in the Standard Profile. In the Hardened Profile, the Seatbelt-scoped socket already limits callers to the sandboxed agent. `ready` cannot be used as an oracle for secrets, cannot trigger prompts (so it cannot cause prompt fatigue), and cannot reach the network.

## Implementation Notes (deviations)
- **Fixed public reasons:** `/__ready` returns the same `status`, `error`, and `remediation` as a failing request, but its `reason` is a fixed public text per error code (with only the binding ID substituted). Cached vault exceptions can quote malformed vault field values, so their text is never echoed. For `auth_required` the text matches the request path; for vault-derived codes (e.g. `vault_origin_mismatch`) it may be shorter than the request's reason.

## Out of Scope
- Policy dry-run ("would `POST /x` be allowed?"). This may be a later extension (`sap ready --method POST <url>`), but it widens the oracle and needs its own review.
- Any skill-writable state.

## Consequences
* **Positive:** Multi-step skills fail fast with actionable human remediation before any side effects; no new persistence and no new prompt or network paths; the existing error contract is reused.
* **Negative:** A small new control endpoint and CLI command, plus one new in-memory marker in the vault resolver; `peekReadiness` must stay in sync with cache semantics in `vault.mjs`, `vault-oauth.mjs`, and `vault-cookies.mjs`.

## Test Requirements
1. `ready` never invokes provider executors, `fetch`, `osascript`, or the OAuth refresh path (spy-based assertion across all auth types, warm and cold).
2. `loginRequired` stays set after `NEGATIVE_CACHE_MS` expires and is cleared by `sap login` (including for other bindings sharing the token slot), successful resolution, `sap unlock`, and config reload. An OAuth binding whose `positiveCache` entry has expired reports `cold`.
3. State matrix: `warm`/`cold` per auth type; `host_not_configured`, `unknown_binding`, `origin_mismatch`, `ambiguous_binding`, `auth_required`, and cached `vault_*` failures each return the same `error` and `remediation` as the equivalent request.
4. Zero-stdout contract on every not-ready result; exit codes `0`/`1`.
5. Router parity: for a corpus of origins and `-b` values, `ready` and a real request resolve the same binding or error.
6. `/__ready` rejects `X-SAP-*` headers, unknown, duplicate, and non-canonical parameters, and makes no prompts or network calls under concurrent load.
7. Older-daemon `404` maps to `daemon_upgrade_required` in both profiles.
