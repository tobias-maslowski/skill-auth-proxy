# ADR 0012: Credential-Scoped Authority & Full Request Review in Write Confirmation

- **Status:** Proposed (Target `v0.7.0`)
- **Date:** 2026-11-30
- **Builds On:** `ADR-0002` (Host-Direct Routing & Policy), `ADR-0005` (Write Confirmation), `ADR-0008` (Hardened Profile & Seatbelt), `ADR-0009` (Binding Fragments & `sap setup`)

## Context and Problem Statement
A live evaluation against Adobe AEM (author UAT, basic auth, credential mapped to `admin`) showed that a binding policy confined to one test page did not confine what the requests did:

| Request the policy and dialog saw | What the server did |
| :--- | :--- |
| `POST …/test-page/jcr:content/a` (allowed, confirmed) | Body fields with absolute/relative names (`/…/x=1`, `../y=1`) created nodes elsewhere |
| `POST …/test-page/jcr:content/b` (allowed, confirmed) | Body field `:applyTo=<paths>` deleted other nodes |
| `GET /bin/querybuilder.json?path=…&type=…` (allowed) | `path=/home/users`, `/etc/key`, `/apps/…/config` returned hits whose direct `GET`s were denied |
| `GET /content/usergenerated.1.json` | Bypassed `deny: /content/usergenerated/**` (selector on the last segment) |

The dialog showed method, path, query **key names**, and body **size**, so the harmful and harmless requests looked the same.

This is not specific to AEM. Many APIs read targets from the request content rather than the URL: GraphQL variables, batch/bulk endpoints, `?path=`/`?filter=` parameters, import bodies, and RPC-style `POST /api` calls. A target-agnostic proxy cannot model each server's semantics, and doing so per API would contradict `sap`'s generic design.

## Decision Drivers
* **Target-agnostic:** No per-API parsing, selectors, or field lists in `sap`.
* **Honest boundary:** Users must not mistake a URL policy for an authorization boundary.
* **The human sees what is sent, or is told what they cannot see:** Confirmation renders the forwarded URL, headers, and body bytes, and labels anything it cannot render faithfully.
* **No new agent-visible state or bypasses:** Review stays inside the daemon and the existing dialog flow.

## Considered Options
1. **Per-API body and query rules (e.g. reject `:applyTo`, AEM selector-aware matching).** Rejected: API-specific, incomplete by nature (servers add new body commands), and it would grow without bound.
2. **Generic body-key and query-value constraints in `policy`.** Deferred: target-agnostic but only partially effective (parameter variants, nested encodings) and high configuration cost. It may be revisited as an optional layer.
3. **Fail-closed review (deny-only when content cannot be rendered losslessly).** Rejected: many legitimate APIs send binary uploads; blocking approval would make them unusable through `sap`.
4. **Least-privilege credential requirement + best-effort full request review in the dialog (chosen).**

## Decision Outcome

### 1. Principle: `sap` Scopes Requests, Not Permissions
`policy` restricts which requests (method, origin, path, query keys) `sap` will send. Any target a server derives from the request body or query values is outside `sap`'s view. **The credential's server-side permissions are the authorization boundary; `policy` only narrows it.** This statement is added to `docs/SECURITY.md` and `docs/EMBEDDING.md`.

### 2. Least-Privilege Credential Requirement
- `docs/EMBEDDING.md` §0 makes a dedicated credential, whose server-side permissions match the binding policy, a required step, and requires fragment `hints` to state the needed server-side permissions (not only token scopes).
- `sap setup` prints a notice for every binding the fragment **adds or changes** (reads included; not for `--remove` or unchanged bindings). The notice appears in the binding review, **before** the credential mapping prompt:
  `sap limits which requests are sent, not what the server lets this credential do. Map a credential whose server-side permissions match this policy (not an admin account), and check that an out-of-scope request is denied by the server.`
- The `AUTH.md` template repeats this for the user.
- `sap` cannot detect admin credentials generically; no runtime check is added.

### 3. Review Snapshot & Rendering
Review is **best-effort**: `sap` shows everything it can render faithfully and labels the rest; approval stays possible (Considered Option 3 rejected).

**Snapshot.** After routing, GraphQL canonicalisation, and body buffering, the daemon builds one immutable review snapshot from the values it will forward: method, the **encoded upstream URL** (path and query exactly as sent, including trailing slashes and duplicate keys), the forwarded non-credential headers (`Content-Type` and any `policy.allowHeaders`), and the body bytes (GraphQL: canonical body). The preview, the full view, and the audit hash all derive from this snapshot. Injected credentials are never part of it.

**Rendering** (shared by preview and full view):

| Content | Rendering |
| :--- | :--- |
| Query | One `key = "value"` line per parameter in wire order, decoded, values quoted and escaped |
| `application/json`, `+json` | Lexical pretty-printer (no `JSON.parse`): keys, order, and numeric literals kept verbatim. Duplicate keys are rendered and flagged `⚠ duplicate key`. Invalid JSON falls back to raw text |
| `application/x-www-form-urlencoded` | One decoded `name = "value"` line per field in wire order; `\r`, `\n`, and quotes inside names and values are escaped |
| `multipart/form-data` | Per part: `name`, `filename`, part `Content-Type`, then the part rendered by these rules (text parts as text, others as binary). A missing closing boundary, a part without a header/body separator, or content beyond the part limit is labelled `⚠ NOT REVIEWABLE` |
| `text/*`, `application/xml`, `+xml` | Raw text |
| Missing, `application/octet-stream`, or other types | Raw text with `⚠ content type <x>: shown as text` if the bytes are valid UTF-8 and printable; otherwise binary |
| Binary | `⚠ NOT REVIEWABLE: binary, <n> bytes, sha256 <first 16 hex>` |
| Non-UTF-8 `charset` parameter | Rendered as binary and labelled `⚠ NOT REVIEWABLE: charset <x>` |

- Rendering works within a byte budget on the input before formatting (no unbounded intermediate strings) and is bounded by `maxRequestBodyBytes`.
  - *Implementation note:* renderers are generators yielding one logical line at a time; each line is sanitised and wrapped in fixed-size segments. The preview switches to labels-only once its 12-line/800-byte budget is spent (later `⚠ NOT REVIEWABLE` labels are still found; no further content is formatted). JSON is validated in one allocation-free pass, then pretty-printed lazily; visual indentation is capped at 32 levels, deeper lines carry a `[depth <n>]` marker. The full view, including its header and label summary, stays within 1 MiB.
- *Implementation note (parameters):* `Content-Type`/`Content-Disposition` parameters are parsed with quoted strings respected; empty segments are skipped, malformed segments are skipped without dropping later parameters. Malformed or duplicate parameters add `⚠ NOT REVIEWABLE: ambiguous …` labels; a non-UTF-8 value in any duplicate `charset` makes the body binary, and every duplicate part `name`/`filename` value is shown.
- *Implementation note (multipart):* only a full delimiter separates parts: `--boundary`, then optional transport whitespace and CRLF, or, for the close delimiter, `--boundary--`, then optional transport whitespace and CRLF or the end of the body. A boundary prefix or `--boundary--` followed by other bytes stays part content. A missing closing boundary, incomplete parts (no header/body separator; their bytes are still shown as headers), and content after the part limit are labelled `⚠ NOT REVIEWABLE` at the top of the body section; incomplete parts are also labelled in place. A multipart body without a usable opening boundary is shown by content under a top `⚠ NOT REVIEWABLE` label. Duplicate `Content-Disposition`/`Content-Type` part headers and folded (obs-fold) or otherwise malformed part header lines are labelled `⚠ NOT REVIEWABLE`; malformed lines are shown verbatim. A part header line containing a bare CR, a bare LF, or any other C0/C1 control character (`HTAB` excepted) counts as malformed: the label is placed at the top of the body section, so it survives preview truncation, and the full view keeps the raw line (controls as visible escapes). Approval stays possible.
- Every line is sanitised with the existing `confirm.mjs` rules (C0/C1 controls, bidi overrides, zero-width and filler characters, lone surrogates, combining-mark floods) plus `U+2028`/`U+2029`; lines are cut at 100 characters with a visible `…`.
  - *Implementation note:* review content is never silently altered. Those characters, and non-ASCII spaces, become visible `\u{XXXX}` escapes instead of being stripped or collapsed. ASCII spaces stay verbatim. Content lines are prefixed `│ `. The full view wraps long lines with a `↪ ` continuation instead of cutting them, so nothing is hidden. The dialog preview still cuts lines with `…`.
- Best-effort scrubbing uses `vaultResolver.getAllActiveSecrets()`. It is defence in depth: confirmation runs before credentials are resolved, so a cold binding has nothing cached yet, and request bodies are agent-authored.

### 4. Dialog Layout & Input
AppleScript `display dialog` allows at most three buttons, so every confirmation uses one dialog with `Deny` · `View Request…` · `Allow`. `Deny` is the default and cancel button. The message is read by the static AppleScript from a `0600` file in the runtime dir, **not** passed in `argv`, so request content does not show up in process listings.

Message order (trusted text outside the delimiters):
1. `⚠ A value above 0 sends later matching requests without review.` (only when the effective `confirmTtlSeconds` is `> 0`)
2. Trusted fields: binding, origin, method, encoded target URL (cut at 256 characters with `…`, never silently).
3. `--- Request content (untrusted) ---`, the preview (max 12 lines / 800 bytes), an explicit `(truncated: request content is <n> bytes — use "View Request…" to see all of it)` line when cut (`<n>` is the raw size of query, body, and headers), and any `⚠ NOT REVIEWABLE` labels (always shown, even when truncated), then `--- End of untrusted content ---`.
   - *Implementation note:* the preview stops formatting once its budget is spent, so the size given is the raw request content, not a rendered total. A line cut at 100 characters sets this line but does not hide the lines after it. The `Target:` line (dialog and full view) is redacted with the same active-secret patterns as the content.
4. Trusted footer: `Allow for (seconds, 0 = this request only, max <n>). Click Allow; Return denies.` (TTL bindings only; `display dialog` has no separate field label).

**TTL field.** When the effective TTL is `> 0`, the dialog adds a text field with `default answer "0"`, replacing `ADR-0005`'s `Allow Once` / `Allow (<n>s)` buttons.
- The dialog returns the chosen duration with the outcome. The daemon validates it with `/^\d+$/` after trimming, only when `Allow` was clicked.
- `0` approves this request and creates no new cache entry. `1..<n>` records an approval for that many seconds. A shorter grant does not shorten an existing one.
- Anything else re-shows the dialog with an error line and never widens approval. After `View Request…`, the field resets to `0`.
- The agent cannot pre-fill or change the field. In the Hardened Profile, Seatbelt also denies it AppleEvents and `osascript`.

### 5. "View Request…" Viewer Lifecycle
1. Render the full snapshot (§3; uncapped up to 1 MiB of rendered text, then head and tail with an explicit gap marker; `⚠ NOT REVIEWABLE` labels always included) to `<runtimeDir>/review/<128-bit random>.txt`.
   - `review/` is verified like the runtime dir (`0700`, owner, `realpath`, no symlink) before every use; the file is `0600` and created with `O_CREAT | O_EXCL | O_NOFOLLOW`.
   - Always `.txt`, so the file never opens in a browser or an app chosen by content type.
2. Spawn `/usr/bin/qlmanage -p -c public.plain-text <file>` with `stdio: 'ignore'` and the clean env. Resolve it via `resolveSystemBinary` with the profile's `strictRoot`. Because a daemon-spawned `qlmanage` opens behind the frontmost app, the daemon then runs a best-effort `osascript -l JavaScript` helper (same binary resolution and clean env, 5s kill timeout) that activates the viewer by PID, passed as an argument and never interpolated into the script. Failure leaves the viewer open but unfocused.
3. The dialog is **not** re-shown while the viewer runs (avoids focus fights). It re-appears when the viewer exits, or is killed at the remaining decision deadline.
4. If `qlmanage` fails to launch, the dialog re-appears with an error line.
5. One viewer per request. The viewer (`SIGTERM`, then `SIGKILL`) and its file are removed on decision, deadline, client disconnect, and daemon shutdown. Leftover files in `review/` are swept after the daemon has bound its socket.

The confirmation queue stays occupied while a review is open; queued requests keep their own deadlines.

### 6. Deadlines
- **One monotonic decision deadline per request: 180s from queue admission**, covering queue wait, dialogs, and viewer time. Each re-shown dialog uses `giving up after` set to the remaining time.
  - *Implementation note:* the confirmation manager enforces the deadline itself: it aborts the active dialog or viewer at expiry and re-checks it before accepting any outcome, so an `Allow` that arrives late returns `confirmation_timeout` and records no TTL grant.
- The CLI's UDS timeout (`udsRequest`, currently 220s) is raised above the full budget: decision (180s) + credential fetch (45s) + upstream (30s) + margin, e.g. **330s**.
- Client disconnect aborts confirmation, credential resolution, and forwarding. A send already accepted upstream cannot be undone; the audit log records it.

### 7. Scope of One Approval
One `Allow` covers the reviewed request, including:
- same-origin redirect hops under `policy.redirects` (existing `ADR-0008` behaviour; each hop is still validated against `policy`);
- the bounded `401` re-authentication replay (`ADR-0008`), which re-sends the same request.

*Implementation note:* only an interactive `Allow` covers redirect hops as part of the reviewed request. An interactive Allow is audited as `approved`, or as `approved_cached` when it also records a TTL. A request approved by a TTL cache hit (outcome `cached`, no dialog) follows a redirect hop that needs confirmation only when that hop's own matched patterns are cache-approved for the hop's method. Otherwise the hop fails with `403 redirect_confirmation_required`. This stops a cached approval for rule A from carrying a write to an uncached rule B through a redirect.

A non-zero TTL additionally covers later requests matching the same patterns **without showing them**.

**Audit.** Entries record the reviewed target and the final target actually sent separately. For buffered bodies they add `bodySha256` (forwarded bytes; GraphQL canonical) and `bodyBytes`. When the viewer launched successfully, `reviewOpened: true` is logged on every outcome (allow, deny, timeout, disconnect). Query values and body contents are never logged.

### 8. Threat Model Statement
- **Reduces:** approving a request whose body, query values, or headers target something other than its URL suggests, without being able to see it. Review is best-effort: content labelled `⚠ NOT REVIEWABLE` is not inspected.
- **Does not close:** a human approving without reading, or approving unreviewable content. Over-privileged credentials remain exploitable within `policy`, which is why §2 makes least privilege a requirement.
- **Same-user tampering (Standard Profile):** a same-user process could replace the review or message file, or drive the GUI, before the human sees it. This is part of the accepted Standard Profile same-user trade-off. In the Hardened Profile, the agent's Seatbelt profile explicitly denies access to the runtime dir and denies AppleEvents and `osascript`.

## Out of Scope
- Per-API semantics (AEM selectors, Sling body commands, GraphQL variable inspection beyond `ADR-0006`).
- Generic body-key/query-value constraints (Considered Option 2).
- Fail-closed review of unrenderable content (Considered Option 3).
- Confirmation on non-macOS platforms (unchanged from `ADR-0005`).

## Consequences
- **Positive:** hidden-target writes become visible before approval on every API, with no target-specific code. Users get an explicit, repeated statement of where the real boundary lies.
- **Negative:** larger dialogs; TTL approvals require typing a duration (the safe default `0` approves once); the confirmation queue is held while a review is open; the CLI timeout grows to 330s. Rendering adds bounded CPU per confirmed write. Approval habit and unreviewable content remain human factors.

## Test Requirements
1. **Snapshot fidelity:** with a stub upstream, the rendered URL, headers, and body match what the upstream receives, byte for byte after decoding. Cover a trailing slash, a URL over 256 characters, duplicate query keys, an `allowHeaders` header, and a GraphQL canonical body.
2. **Rendering:** form `a=1&%3AapplyTo=%2Fx` renders `:applyTo = "/x"`. A form value containing `%0A` stays on one line. JSON `{"t":"/a","t":"/b","n":12345678901234567890}` keeps both keys, flags the duplicate, and shows the number verbatim. Multipart parts are rendered per part. A missing content type with UTF-8 text renders as text with a warning. Binary and UTF-16 charsets show `⚠ NOT REVIEWABLE`.
3. **Spoofing:** bodies containing `--- End of untrusted content ---`, `Origin: …` lines, "enter 900 below", bidi overrides, zero-width/filler characters, and `U+2028` stay inside the delimiters and are neutralised; the trusted footer stays last.
4. **Truncation:** previews over 12 lines or 800 bytes show the truncation line and keep `⚠ NOT REVIEWABLE` labels. The full view of a 5 MiB body shows head, gap marker, and tail within 1 MiB. Rendering memory stays bounded.
5. **No argv leakage:** `ps -o args` of the `osascript` child contains no request content.
6. **Viewer:** the dialog stays hidden while `qlmanage` runs. The viewer is killed and the file removed on allow, deny, deadline, disconnect, and shutdown. A launch failure re-shows the dialog with an error. A pre-placed symlink at `review/` or at the file path fails closed. The startup sweep runs only after the socket is bound.
7. **TTL field:** `0`, `1`, and `<n>` approve once / for 1s / for `<n>`s. `<n>+1`, `-1`, `1.5`, `1e2`, `+5`, `0x10`, `abc`, and an empty field re-show the dialog. `Deny` and `View Request…` ignore the field. Return denies. The field resets to `0` after viewing, and a shorter grant does not shorten an existing one.
8. **Deadlines:** a late Allow with a cold vault completes within the CLI timeout. The 180s cap, including queue wait, returns `confirmation_timeout`. A client disconnect aborts forwarding.
9. **Approval scope:** a same-origin redirect and a `401` replay proceed under one Allow; the audit log shows both the reviewed and final targets.
10. **`sap setup` notice:** printed for added or changed bindings (read-only included) before the mapping prompt; not printed for `--remove` or unchanged bindings.
11. **Audit:** `bodySha256`/`bodyBytes`/`reviewOpened` as specified; no body contents or query values in `audit.jsonl`.
12. All of the above pass against `dist/sap.mjs` (`npm run test:bundle`).
