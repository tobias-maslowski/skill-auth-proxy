# ADR 0006: GraphQL Policy & Trusted Documents

- **Status:** Accepted (Implemented in `v0.3.0`)
- **Date:** 2026-11-28
- **Builds On:** `ADR-0001` (UDS & Host-Pinned Auth), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0004` (Embeddable Single-File Distribution), `ADR-0005` (Write Confirmation & Vault Diagnostics)

## Context and Problem Statement
Through `v0.2.0`, `skill-auth-proxy` (`sap`) enforces static HTTP method + path allowlists/denylists and optional out-of-band macOS write confirmation dialogs. However, GraphQL APIs (such as GitHub GraphQL `/graphql` and Linear `/graphql`) multiplex reads (`query`) and state-changing writes (`mutation`, `subscription`) over a single `POST /graphql` endpoint. Static HTTP method/path policies cannot:

1. Allow read-only GraphQL queries while blocking mutations and subscriptions.
2. Restrict mutations to an explicit root-field allowlist without being bypassed by field aliases (`safe: deleteAll`), inline fragments (`... on Mutation`), or nested named fragments.
3. Trigger `v0.2` macOS write confirmation dialogs selectively for mutations (scoped per mutation root field) without prompting on every read query.
4. Pin high-sensitivity bindings to an explicit SHA-256 allowlist of pre-approved GraphQL documents (`trustedDocuments`).
5. Eliminate HTTP/JSON parser differentials such as GraphQL-over-GET, duplicate `Content-Type` headers, compressed request bodies (`Content-Encoding`), batched JSON arrays, duplicate JSON keys, JSON `\uD800` lone-surrogate hash differentials, or `extensions.persistedQuery` APQ smuggling.

An independent Pro-tier adversarial security review evaluated the `v0.3` design and caught critical edge cases—including Node.js `req.headers` silently dropping duplicate `Content-Type` headers (requiring `req.rawHeaders`), JSON `\uD800` lone-surrogate escapes desyncing `trustedDocuments` SHA-256 hashes from `JSON.stringify`, `"__proto__"` keys in `variables`, binary fragment DAG ("Billion Laughs") exponential blowup, `ListType` nesting depth (`[[[[Int]]]]`), GraphQL Spec §2.9.4 block-string `\\"""` vs `\"""` escaping, `%23` (`#`) path collisions in confirmation cache keys, and `routeRequest()` `405` vs `403` ordering—all of which are incorporated below.

## Decision Drivers
* **Security (Fail-Closed by Default):** Reject GraphQL-over-GET (`405`), batched arrays (`400`), non-JSON/duplicate `Content-Type` (`415`), any `Content-Encoding` (`415`), `extensions` unconditionally (`400`), unknown top-level JSON keys (`400`), lone surrogates (`\p{Cs}`) and `"__proto__"` keys in `variables` (`400`), SDL/type-system definitions (`400`), undefined/cyclic fragments (`400`), introspection meta-fields (`__*` except `__typename`, `403`), and parser resource exhaustion (`maxQueryBytes`, `maxTokens`, `maxDepth`, $O(V + E)$ iterative fragment traversal). Re-serialize validated JSON payloads (`JSON.stringify`) before forwarding.
* **Lightweight:** Zero npm runtime dependencies; bounded, spec-compliant GraphQL lexer and executable-document parser in `src/proxy/graphql.mjs`.
* **Convenience:** Backwards-compatible `hosts.json` extension under `bindings.<id>.policy.graphql` (`SAP_PROTOCOL_VERSION = 1`, zero breaking changes to `v0.1.x`/`v0.2.0`); per-mutation-field macOS confirmation caching via `confirmMutations`; SHA-256 `documentHash` logged in `audit.jsonl`.

## Decision Outcome

### 1. Policy Schema Extensions (`src/proxy/router.mjs`)
Add an optional `graphql` object to `bindings.<id>.policy` (strictly validated by `assertNoUnknownKeys`; `null`/non-plain-object rejected):

```json
{
  "bindings": {
    "linear": {
      "origin": "https://api.linear.app",
      "secret": { "vault": "Work", "itemId": "Linear-API-Key" },
      "auth": { "type": "header", "headerName": "Authorization", "field": "token" },
      "policy": {
        "allow": [
          { "methods": ["POST"], "paths": ["/graphql"] }
        ],
        "graphql": {
          "paths": ["/graphql"],
          "allowOperations": ["query", "mutation"],
          "allowMutations": ["issueCreate", "commentCreate"],
          "denyMutations": ["issueDelete"],
          "allowIntrospection": false,
          "confirmMutations": "dialog",
          "confirmTtlSeconds": 0,
          "maxQueryBytes": 65536,
          "maxTokens": 4096,
          "maxDepth": 32,
          "trustedDocuments": [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
          ]
        }
      }
    }
  }
}
```

* **`paths`** (required): Non-empty array (`length > 0`) of valid policy path patterns (`assertPolicyPath`), matched ASCII-case-insensitively (same as `policy.deny`).
* **`allowOperations`** (optional, default `["query"]`): Non-empty array subset of `["query", "mutation", "subscription"]`.
* **`allowMutations`** (optional): Non-empty array of valid GraphQL `Name` strings (`/^[_A-Za-z][_0-9A-Za-z]*$/`); only valid when `"mutation"` is in `allowOperations`. Every root field of a mutation must appear in `allowMutations`.
* **`denyMutations`** (optional): Array of valid GraphQL `Name` strings; always takes precedence over `allowMutations`.
* **`allowIntrospection`** (optional, default `false`): Strict boolean. When `false`, blocks any field starting with `__` other than `__typename` anywhere in the selected operation's reachable selection sets.
* **`confirmMutations`** (optional): `"dialog"` or `"notify"`; only valid when `"mutation"` is in `allowOperations`.
* **`confirmTtlSeconds`** (optional, integer `0..900`, default `0`): Only valid when `confirmMutations === "dialog"`.
* **`maxQueryBytes`** (optional, default `65536`, integer `1..262144`), **`maxTokens`** (optional, default `4096`, integer `1..32768`), **`maxDepth`** (optional, default `32`, integer `1..128`).
* **`trustedDocuments`** (optional): Non-empty array of 64-character lowercase SHA-256 hex digests (`/^[0-9a-f]{64}$/`).

### 2. Exact Pipeline Order & HTTP/JSON Envelope Hardening
1. **Early Checks in `routeRequest()` (Before `readRequestBody()`):**
   * `daemon.mjs` passes `rawHeaders: req.rawHeaders` alongside `headers: req.headers` into `routeRequest()`.
   * Evaluation order: (a) method/origin/binding/path normalization; (b) `policy.deny`; (c) if path matches `policy.graphql.paths` (ASCII-case-insensitive), reject non-`POST` with `405 graphql_method_not_allowed`; (d) `evaluatePolicy` (`policy.allow`); (e) if GraphQL path, reject query params `query`/`operationName`/`variables`/`extensions` (ASCII-case-insensitive, `400 graphql_query_param_forbidden`), reject any `content-encoding` header in `rawHeaders` even if empty (`415 graphql_unsupported_encoding`), and require strictly one `content-type` header matching RFC 9110 `application/json` with at most one optional `charset=utf-8` parameter (`415 graphql_unsupported_media_type`).
2. **JSON Envelope, Pre-Parse Trusted Documents, & Canonical Re-Serialization (`evaluateGraphqlRequest()`):**
   * Runs in `daemon.mjs` after `readRequestBody()` when `routed.isGraphql === true`.
   * Strict UTF-8 decode (`TextDecoder('utf-8', { fatal: true })`), `JSON.parse()`, reject arrays (`400 graphql_batch_not_allowed`), non-objects (`400 graphql_invalid_payload`), `Object.hasOwn(parsed, 'extensions')` (`400 graphql_extensions_forbidden`), and unknown top-level keys outside `{ query, operationName, variables }`.
   * Validate `query` non-empty string, `Buffer.byteLength(query, 'utf8') <= maxQueryBytes` (`413 graphql_query_too_large`), no lone surrogates (`\p{Cs}`). Validate optional `operationName` (`GRAPHQL_NAME_RE`, no `\p{Cs}`) and optional `variables` (plain object, iterative walk bounded by depth `<= 64` and nodes `<= 100_000`, rejecting `"__proto__"` keys and `\p{Cs}`).
   * Compute `documentHash = sha256(Buffer.from(query, 'utf8'))` and enforce `trustedDocuments` membership (`403 graphql_untrusted_document`) *before* lexing/parsing.
   * Re-serialize canonical payload `{ query, ...(operationName !== undefined && operationName !== null ? { operationName } : {}), ...(variables !== undefined && variables !== null ? { variables } : {}) }` with `JSON.stringify()`, replacing `reqBody` and normalizing `forwardHeaders['content-type'] = 'application/json; charset=utf-8'`.

### 3. Zero-Dependency GraphQL Lexer & Executable-Document Classifier (`src/proxy/graphql.mjs`)
* **Lexer:** Implements GraphQL Spec §2.1 & §2.9: `SourceCharacter` validation, `Ignored` tokens (`U+FEFF`, space, tab, `\r`/`\n`/`\r\n`, `,`, `#` comments), punctuators, generic `Name` tokens (matched contextually in parser), strict `IntValue`/`FloatValue` boundaries, single-line string escapes (including surrogate-pair validation for `\uXXXX` and `\u{...}`), and exact Spec §2.9.4 block strings (`\"""` is the only escape; `\\` is not an escape). Enforces `maxTokens`.
* **Parser:** Uses `Map`/`Set` (never `{}`) for operation and fragment tables; rejects SDL/type-system definitions (`400 graphql_sdl_forbidden`); enforces `maxDepth` across `SelectionSet`, `ListValue`, `ObjectValue`, and `ListType` (`400 graphql_max_depth_exceeded`).
* **Operation Resolution:** Rejects 0-operation documents (`400 graphql_no_operations`), duplicate operation/fragment names, and any anonymous operation when `operations.length > 1` (`400 graphql_anonymous_operation_not_alone`). Resolves `operationName` per Spec §6.1.
* **Iterative $O(V + E)$ Fragment & Policy Analysis:** Document-wide undefined-fragment check + iterative 3-color DFS cycle check (`400 graphql_unknown_fragment` / `400 graphql_fragment_cycle`), followed by memoized iterative worklists for root-field extraction (deduplicated real field names, never aliases) and reachable introspection detection (`__*` except `__typename`, `403 graphql_introspection_denied`). Enforces `allowOperations`, `denyMutations`, and `allowMutations`.

### 4. Confirmation, Audit Log, & `sap doctor` Integration
* **Mutation Confirmation (`src/proxy/confirm.mjs`, `src/proxy/daemon.mjs`):** When `selected.operation === 'mutation'` and `confirmMutations` is configured, emit one `matchedPatterns` entry per unique root field with collision-free `\0`-delimited `pattern: "graphql-mut\0<pathname>\0<field>"` and sanitized `display: "<pathname>#mutation:<field>"`, merged fail-closed with any HTTP `routed.confirm` (`dialog > notify > null`, `Math.min` TTL). `buildDialogMessage()` renders a sanitized `GraphQL: mutation <opName> (<rootFields>)` line with strict length caps.
* **Audit Log (`src/proxy/forward.mjs`):** Whitelist optional `graphql: { operationType, operationName, rootFields, documentHash }` on audit records (never logging `variables` or raw query text) and audit all GraphQL error paths.
* **`sap doctor` (`src/cli/doctor.mjs`):** Inspect `policy.graphql?.confirmMutations` in `detectConfirmUsage()`, and emit a non-fatal warning in `config_schema` if any concrete `policy.graphql.paths` entry is not permitted for `POST` by `policy.allow`.

## Security Invariants & Threat Mitigations

| Threat / Edge Case | Mitigation |
| :--- | :--- |
| GraphQL-over-GET / query-string smuggling | Non-`POST` rejected with `405 graphql_method_not_allowed` before `policy.allow`; `query`/`operationName`/`variables`/`extensions` query params rejected (`400`). |
| Duplicate `Content-Type` / `Content-Encoding` smuggling | Scan `req.rawHeaders` directly (bypassing Node `req.headers` deduplication); reject any `content-encoding` and require strictly 1 RFC 9110 `application/json` (+ optional `charset=utf-8`). |
| Duplicate JSON keys & APQ (`extensions.persistedQuery`) | Reject `Object.hasOwn(parsed, 'extensions')` and unknown keys; re-serialize canonical `{ query, operationName?, variables? }` via `JSON.stringify()`. |
| JSON `\uD800` lone-surrogate hash differential & `__proto__` | Reject `\p{Cs}` across `query`, `operationName`, and iterative `variables` walk (plus `"__proto__"` keys) before SHA-256 `trustedDocuments` check. |
| Alias / inline fragment / named fragment mutation smuggling | Resolve real field names (ignoring aliases) through inline fragments and memoized named fragment spreads. |
| Binary fragment DAG ("Billion Laughs") & deep `ListType` DoS | Iterative 3-color DFS + memoized iterative worklists ($O(V + E)$); `maxDepth` on `SelectionSet`, `ListValue`, `ObjectValue`, and `ListType`; `maxTokens` and `maxQueryBytes`. |
| Block-string `\\"""` lexer differential | Exact Spec §2.9.4 scanning where `\"""` is the sole block-string escape. |
| `%23` (`#`) path collision in confirmation cache | `\0`-delimited internal cache keys (`graphql-mut\0${pathname}\0${field}`) with separate `display` label. |
