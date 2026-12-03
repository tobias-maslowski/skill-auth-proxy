# ADR 0015: User Policy Overlays for Plugin Bindings and Dialog Apply

- **Status:** Accepted (`v0.10.0`: §1–§9; `v0.11.0`: §10)
- **Date:** 2026-12-03
- **Builds On:** `ADR-0009` (Plugin Binding Fragments & `sap setup`), `ADR-0012` (Credential-Scoped Authority & Request Review), `ADR-0014` (Selective Binding Install)
- **Supersedes (in part):** `ADR-0009` *Out of Scope* item "User-side policy overrides surviving upgrades"; `ADR-0009` §4.1 (TTY as the only way to approve), for the setup runs listed in §10

## Context and Problem Statement
A plugin binding's policy is whatever the plugin's fragment ships. A user cannot change it in a way that lasts:
- Editing `bindings.<id>.policy` in `hosts.json` by hand is overwritten on the next upgrade, because `planFragmentInstall` (`src/cli/setup-plan.mjs`) rewrites every installed binding from the fragment.
- A local fragment cannot extend the binding either. Installing an existing binding ID fails with `binding_collision` (`ADR-0009`, `ADR-0014` §5).
- A second binding on the same origin needs its own credential, vault item and `sap_allowed_origin`, and only works for calls that pass its `-b` ID. The plugin's shipped skills never use that ID.

Users need two things the plugin author cannot ship for everyone:
1. **Tighten:** block an endpoint, or add a confirmation dialog for an endpoint the plugin allows without one. Examples: no `DELETE` at all, or a dialog on every write to a production instance.
2. **Widen:** allow an extra path or method on a plugin binding for their own work, without waiting for a plugin release. Example: a shipped skill hits `policy_denied` on a read endpoint the plugin did not list.

The goal: **a user can add reviewed allow and deny rules to a plugin binding; the rules survive upgrades; every upgrade shows their combined effect; and an upgrade that changes the binding's credential or origin, or newly denies what the user allowed, drops the user's widening instead of keeping it silently.**

A second problem is the hand-off. Today an agent drafts a change and then gives the human terminal commands to copy (`sap setup …`, `sap restart`, and in the Hardened Profile a long `sudo … --expect-base … --expect-config …` line). These commands are easy to cut off or mistype, and the TTY rule does not stop a same-UID agent anyway (`ADR-0009` §7). The second goal: **the human approves a change by reviewing it and pressing a button in a native dialog, without copying commands.**

## Decision Drivers
* **Human-only, reviewed changes:** overlays change policy, so they follow the `ADR-0009` §7 rule. Only `sap setup` writes them, after a human approves on a TTY or in a native dialog (§10), with the same review, escalation highlighting and atomic, lock-guarded commit.
* **Approval the agent cannot give:** a native dialog that the agent cannot answer through stdin is at least as strong a sign of a human as a TTY, which an agent can fake with `script`. The write confirmation dialog (`ADR-0005`, `ADR-0012`) already relies on this.
* **Unchanged runtime:** the daemon, router and error contract stay as they are. The daemon only ever evaluates a materialised `bindings.<id>.policy`.
* **The plugin's restrictions win:** an overlay cannot remove a plugin `deny` or a plugin `confirm`. It can only add rules.
* **Upgrade honesty:** an overlay approved for one credential, origin or policy must not quietly carry over to a different one.
* **No compatibility constraint:** `sap` has no external users yet. A new `hosts.json` key and fragment-independent file format are acceptable; older bundles are not considered (cf. `ADR-0014` Decision Drivers).

## Considered Options
1. **Local fragment with a new binding ID.** Rejected: see Context; it neither helps shipped skills nor avoids a second credential.
2. **Edit `bindings.<id>.policy` in place and diff it on upgrade (three-way merge).** Rejected: `hosts.json` would no longer separate plugin content from user content, so an upgrade cannot tell a user rule from an old plugin rule.
3. **Runtime merge (the daemon combines `bindings.<id>` with a separate overlay key on every request).** Rejected: adds policy logic to the hot path and to the Hardened Profile's root-owned daemon, for no gain over materialising at setup time.
4. **Tighten-only overlays (the `ADR-0009` deferred item).** Rejected as too narrow: the main real-world case is a shipped skill that needs one more read path.
5. **Stored overlay + materialised policy (chosen).** The overlay is stored per installed binding under `plugins.<pluginId>.overlays`. `sap setup` appends its rules to the plugin's policy when it writes `bindings.<id>`, and recomputes this on every upgrade.

For the approval hand-off:

6. **The daemon shows the dialog and writes `hosts.json`.** Rejected: the daemon would gain a socket-reachable way to change its own policy, and in the Hardened Profile it may not write the config (`ADR-0008` Seatbelt denials).
7. **Hardened `--dialog` through the macOS administrator prompt.** Rejected after review: the agent runs `sap setup` as its own child inside the `ADR-0008` Seatbelt profile (`src/cli/hardened-templates.mjs`). That profile denies `appleevent-send`, executing `osascript`, reading the active config and runtime dir, and writing the user config dir. Administrator privileges do not lift a sandbox the process inherited, and loosening those denials for this feature is not acceptable. A separately trusted approval helper outside the sandbox could do this later, but needs its own ADR.
8. **`sap setup --dialog` in the Standard Profile only: the CLI shows the review in a native dialog and writes on Apply. The Hardened Profile keeps the human-run terminal step (chosen).**

## Decision Outcome

### 1. Overlay File
Users (or an agent drafting for them) write a standalone overlay file:

```json
{
  "overlayVersion": 1,
  "plugin": "acme-tools",
  "bindings": {
    "acme-tools-gitlab": {
      "allow": [
        { "methods": ["GET"], "paths": ["/api/v4/projects/*/pipelines/**"] }
      ],
      "deny": [
        { "methods": ["DELETE"], "paths": ["/**"] }
      ]
    }
  }
}
```

- Top-level keys: `overlayVersion` (must be `1`), `plugin`, `bindings`. Unknown keys fail with `invalid_overlay`.
- `bindings` keys are **installed** binding IDs of that plugin, including `--as` instances. An ID that is not installed for the plugin fails with `invalid_argument`, listing the valid IDs.
- Each entry may contain only `allow` and `deny`, using the existing rule shapes (`ALLOWED_ALLOW_RULE_KEYS`, `ALLOWED_DENY_RULE_KEYS` in `src/proxy/config.mjs`). At least one non-empty list is required.
- **Writes need a dialog:** every overlay `allow` rule with `POST`, `PUT`, `PATCH` or `DELETE` must set `confirm: "dialog"`, otherwise `invalid_overlay`. A user widening was not reviewed by the plugin author, so the per-request review from `ADR-0012` is the minimum. This means "dialog unless an approval for the same pattern is still cached" (`ADR-0005`): the user may set `confirmTtlSeconds`, the defaults apply when they don't (`120` s, or `0` for `**` patterns and `DELETE`), and the shortest TTL of all matching rules wins, so a plugin TTL of `0` stays `0`.
- `deny` entries may use both existing forms: a path string (all methods) or `{ methods?, paths }`, where omitted `methods` means all methods.
- Overlays contain no secrets, vault references, origins, `auth`, `csrf`, `graphql`, `allowHeaders`, `allowQueryParams`, `redirects` or body limits. See §9.

### 2. Merge Semantics
`sap setup` materialises an installed binding as:

```
bindings.<id>        = fragment binding (as today)
bindings.<id>.policy.allow = fragment allow ++ overlay allow
bindings.<id>.policy.deny  = fragment deny  ++ overlay deny
```

Because of how `evaluatePolicy` (`src/proxy/router.mjs`) works, appending is enough and keeps the plugin's restrictions:
- Any matching `deny` rejects the request, so an overlay `allow` cannot undo a plugin `deny`, and an overlay `deny` always applies.
- `allow` rules add up. If any matching rule has `confirm: "dialog"`, the request gets a dialog, and the shortest TTL wins. An overlay rule can therefore add a dialog to an existing endpoint (a tightening), but never remove one.
- The materialised binding goes through full `validateHostsConfig` before commit, including the `ADR-0011` CSRF endpoint guards, which still block the token endpoint at runtime. GraphQL operation, trusted-document and mutation-confirmation checks are not part of `allow` and are not touched by overlays; tests must show an overlay cannot bypass them.

**Tightening vs. widening.** For review and for §5, a rule is classified as:
- *Tightening:* every overlay `deny` rule, and an overlay `allow` rule that has a `confirm` and whose every `(method, path)` is already allowed by the **current** plugin policy, ignoring plugin `deny` rules (a denied request stays denied either way).
- *Widening:* every other overlay `allow` rule.

An overlay `allow` rule always grants access on its own, whatever its `confirm`. A "tightening" `allow` rule is therefore only harmless while the plugin itself still allows the same requests, and its classification is recomputed against the new plugin policy on every upgrade (§5).

Containment and intersection use the same segment grammar as `matchSegments` (`*` = exactly one segment, `**` = zero or more):
- `allow` matching is case-sensitive, so containment of allow patterns compares segments exactly (`/Foo` does not cover `/foo`).
- `deny` matching is case-insensitive, so intersection with a deny pattern compares lower-cased segments.
- When containment cannot be proven, the rule is widening. When intersection cannot be ruled out, the rule is treated as intersecting.

### 3. Storage
`plugins.<pluginId>` gains an optional key:

```json
"plugins": {
  "acme-tools": {
    "bindings": { "acme-tools-gitlab": "acme-tools-gitlab" },
    "overlays": {
      "acme-tools-gitlab": {
        "allow": [ ... ],
        "deny": [ ... ],
        "basis": { "origin": "https://gitlab.example.com", "credentialUse": "<credentialUseKey>" }
      }
    }
  }
}
```

- `ALLOWED_PLUGIN_KEYS` becomes `{ bindings, overlays }`. Every `overlays` key must also be in that plugin's `bindings`.
- `basis` records the binding's origin and `credentialUseKey` when the overlay was approved. It is written by setup, never taken from the overlay file, and is used by §5.
- The daemon validates the shape but does not apply overlays. It only reads `bindings.<id>`.
- Personal bindings (not listed in any plugin) have no overlays; users edit them directly.

### 4. CLI
```
sap setup --overlay <overlay.json>
sap setup --overlay <overlay.json> --check
sap setup --remove-overlay <pluginId> [--binding <installedId>]...
```
Each write form also accepts `--dialog` (§10).
- `--overlay` **replaces** the stored overlay of each binding named in the file. Bindings not named keep their overlay. The file is not referenced afterwards.
- `--overlay` cannot be combined with a fragment argument, `--binding`, `--all`, `--as` or `--remove`. It needs no fragment. Setup recovers the plugin policy by removing the stored overlay rules from the end of `bindings.<id>.policy.allow` and `.deny`. If those trailing rules do not exactly match the stored overlay (for example after a hand edit), it fails with `overlay_out_of_sync` and asks the user to re-run setup with the plugin's fragment.
- `--overlay --check` needs no TTY and is agent-safe. It validates the file shape and the write-needs-dialog rule and prints `{"ok":true,"plugin":…,"bindings":[…]}`. Unlike `setup --check`, it **does** read `hosts.json` to verify the plugin and binding IDs, and it reports each rule's tightening or widening classification. It never writes.
- `--remove-overlay` without `--binding` removes all overlays of the plugin. Either form restores the plugin policy for the affected bindings, after review.
- `sap setup --remove <pluginId>` and `--remove --binding` also remove the matching overlays.

### 5. Upgrades
On every fragment install or upgrade, for each installed binding with a stored overlay, setup rewrites the binding from the fragment and appends the overlay again. Before that, it **reclassifies every overlay `allow` rule against the new plugin policy** (§2). A rule that was tightening before but is no longer contained (for example because the plugin removed `POST /legacy/*`) is now widening and follows the widening column. Then it checks for conflicts. Following the "drop widenings, keep tightenings" rule, conflicts never abort the upgrade:

| Change in this upgrade | Overlay `allow`, widening against the new plugin policy | Overlay `allow`, still tightening | Overlay `deny` |
| :--- | :--- | :--- | :--- |
| Binding removed from the fragment | dropped with the binding | dropped with the binding | dropped with the binding |
| No conflict below | kept | kept | kept |
| Origin changed (`basis.origin`) | **all dropped** | kept | kept |
| Credential use changed (`basis.credentialUse`, `ADR-0009` §4.5) | **all dropped** | kept | kept |
| New plugin `deny` rule intersects the rule's methods and paths | **that rule dropped** | kept | kept |
| Merged binding fails validation | **all dropped**, then revalidated | kept; if still invalid, setup aborts with the validation error | kept; as left |

- "Intersects" means some request may match both patterns (§2). A string-form deny or one without `methods` covers every method.
- Still-tightening `allow` rules are safe to keep after an origin or credential change, because the new plugin policy itself allows every request they match.
- After an upgrade, `basis` is updated to the new origin and credential use.
- Every installed binding has its own overlay, keyed by installed ID. Two `--as` instances of one source therefore have independent overlays, and an `--as` run that updates one instance leaves the overlays of the plugin's other bindings untouched.
- Dropped rules are removed from the stored overlay in the same atomic commit, so they do not return on the next upgrade.

### 6. Review Output
- **Applying an overlay:** setup shows the before and after policy of each affected binding, using the existing `ADR-0009` §4.6 diff. Overlay rules are tagged `(your overlay)`. Widening rules are highlighted as escalations, and the review repeats the `ADR-0012` statement that the URL policy is not an authorisation boundary.
- **Upgrade:** the review has two parts per binding, so a plugin change is never hidden behind an overlay rule. First the **plugin policy** diff (old fragment content vs. new), as today. Then the **effective** policy diff (old vs. new combined result). Kept overlay rules are tagged `(your overlay)`, and rules reclassified from tightening to widening are highlighted. Dropped rules appear in a separate highlighted *Dropped from your overlay* section with the reason from §5. If any widening was dropped, setup prints how to apply it again (`sap setup --overlay <file>`), which goes through a fresh review against the new binding.
- All overlay-sourced text is sanitised like fragment text.
- Escalation highlighting (`detectEscalations` in `src/cli/setup-plan.mjs`) is a reading aid, not a security classifier: it does not flag every widening (e.g. `POST /issues/*/comments` → `POST /**` without `confirm`). No approval decision may depend on it (§10.2).

### 7. Hardened Profile
Overlays change only the candidate `hosts.json`. The apply path (`--expect-base`/`--expect-config`) is unchanged, so `--overlay` and `--remove-overlay` print the same root apply command as other setup runs. `--dialog` is not available in the Hardened Profile (§10.4).

### 8. Threat Model Statement
- A prompt-injected agent gains nothing new. It can draft an overlay file, run `--overlay --check`, and open a `--dialog` review, but only a human can apply it, on a TTY or by pressing `Apply`. The review shows each widening. The agent can ask the human to press `Apply`, just as it can ask them to run a command today; the dialog makes the reviewed content harder to skip, not easier, because `Apply` only appears after the full review was opened (§10.2).
- An overlay cannot weaken a plugin's restrictions (§2). Writes added by an overlay always require a dialog (§1).
- Widening is tied to the origin and credential it was approved for, and is dropped when either changes or when the plugin newly denies it (§5). A rule kept as tightening is re-proven against each new plugin policy, so it can never restore access the plugin withdrew. Upgrades therefore never carry a widening across a credential or origin change without a new review.
- In the Standard Profile, a same-user process can still edit `hosts.json` directly. That is unchanged and documented in `docs/SECURITY.md`.
- A same-UID process that has macOS Accessibility permission can press dialog buttons. This already applies to the write confirmation dialog (`ADR-0005`), and in the Standard Profile such a process could edit `hosts.json` directly anyway. The Hardened Profile has no dialog path; its root step stays a human-run terminal command.

### 9. Out of Scope
- Overlays for `allowHeaders`, `allowQueryParams`, `redirects`, `graphql` (operations, trusted documents, mutations) and body-size limits. Each has its own widening and tightening semantics and can be added later in the same structure.
- Removing or replacing individual plugin rules. Overlays only append.
- Overlays for personal bindings.
- Overlays shipped inside fragments (plugins already control their own policy).
- `--dialog` for runs that need terminal input (§10.1), dialog approval on Linux or other non-macOS systems, and dialog approval in the Hardened Profile (§10.4).

### 10. Dialog Apply (`--dialog`)

#### 10.1 Scope
`--dialog` replaces the TTY review and `Write …?` question with a native dialog. It is allowed for:
- `--overlay <file>` and `--remove-overlay`;
- `--remove <pluginId>` with or without `--binding`;
- fragment upgrades (`sap setup <fragment>`, optionally with `--binding`/`--all`) **only if no binding needs a new secret mapping** (`ADR-0009` §4.4–4.5): no first install, no newly added binding, no credential-use change.

Anything that needs terminal input (the `ADR-0014` §3 chooser, a mapping prompt, `--as`) fails before any dialog with `setup_requires_tty`. The reason names the binding that needs a mapping. `--dialog` cannot be combined with `--check`.

`--dialog` does not need a TTY: the agent may run it. It fails closed with `confirmation_unavailable` on non-macOS systems, in headless or SSH sessions, and when `/usr/bin/osascript` is missing (`ADR-0005`), so the agent falls back to handing the human the terminal command.

#### 10.2 Dialog
- Setup builds the candidate and the full review text exactly as on a TTY (§6, `ADR-0009` §4.6), validates it, and only then shows the dialog. Nothing is written before `Apply`.
- The dialog reuses the `ADR-0012` mechanics: the static AppleScript, the `0600` message file in the runtime dir, `activate`, sanitising and visible escapes, and the Quick Look viewer (`review-viewer.mjs`) for the full text.
- Buttons: `Cancel` · `View Changes…` · `Apply`. `Cancel` is the default and cancel button.
- The message shows the plugin, the affected bindings, a count per change type (added, updated, removed, dropped overlay rules), and each escalation on its own line, cut at 100 characters with `…`. It ends with the `ADR-0012` statement that the URL policy is not an authorisation boundary.
- **No blind Apply:** the first dialog always shows only `Cancel` · `View Changes…`. `Apply` is offered only after the full review was opened in the viewer, for every run, because escalation detection cannot prove a change is safe (§6). After the viewer closes, the dialog appears again with all three buttons.
- One decision deadline of 180 s covers the dialog and the viewer (`CONFIRM_DECISION_TIMEOUT_MS`). A timeout counts as `Cancel`.
- Only one setup dialog runs at a time, through the existing setup lock. A second `--dialog` run fails at once with `setup_busy`.

#### 10.3 Apply (Standard Profile)
On `Apply`, setup performs the same atomic, lock-guarded commit as on a TTY. If `hosts.json` changed since the review was built, the commit aborts as today, so the user never approves one file and gets another. After a successful write, setup restarts a running Standard daemon (as `sap restart` does) and checks that `/__health` reports the new `configHash`. If no daemon is running, it skips the restart.

#### 10.4 Hardened Profile
`--dialog` fails before any dialog with `dialog_unavailable_hardened` when a Hardened install is active (the `hardened.json` marker exists, or `sap` is the hardened binary). The remediation tells the agent to hand the human the normal terminal flow. In the Hardened Profile the agent's `sap` runs inside the `ADR-0008` Seatbelt profile, which correctly blocks dialogs, `osascript` and config access (§ Considered Options 7). Nothing in this ADR relaxes those denials.

#### 10.5 Result Contract
Outcomes are reported separately, so the agent never assumes a state it cannot see:

| Outcome | stdout | stderr / exit | `hosts.json` |
| :--- | :--- | :--- | :--- |
| `Cancel`, timeout or closed dialog | 0 bytes | `setup_cancelled`, exit `130` | byte-identical |
| Refused before the dialog (TTY needed, unavailable, Hardened, busy) | 0 bytes | the specific error code, exit `1` or `2` | byte-identical |
| Commit aborted (`hosts.json` changed since the review) | 0 bytes | `config_changed`, exit `1` | byte-identical |
| Written and active | JSON as for a TTY run, plus `"approvedVia": "dialog"`, `"applied": true`, `"restarted": true\|false`, `"configHash"` | exit `0` | new content |
| Written, but restart or `configHash` check failed | JSON with `"applied": true`, `"active": false`, `"configHash"` and the restart error, plus `sap restart` in `nextSteps` | exit `1` | new content |

The byte-identical guarantee applies only to outcomes before the commit. Follow-up actions the agent cannot do (for example `sap login <id>` for OAuth) stay in `nextSteps`.
- Audit: setup appends one `audit.jsonl` record per dialog decision with `approvedVia`, outcome, plugin ID, binding IDs and `configHash`, but no policy content.

## Consequences
* **Positive:** Users can block or confirm endpoints, and add the paths they need, on plugin bindings without a second credential or a plugin release. Shipped skills benefit immediately because the binding ID stays the same. Upgrades stay reviewable, and widening never outlives the credential and origin it was approved for. With `--dialog` in the Standard Profile, an agent can prepare an overlay, removal or plugin upgrade and the human approves it in a dialog after reading the full review, with no commands to copy and no manual restart.
* **Negative:** `hosts.json` gains a key and setup gains pattern containment and intersection checks that must be hardened and tested. Users may keep local widenings instead of contributing them back to the plugin; the review and the `policy_denied` guidance in `docs/EMBEDDING.md` §6 should still point to the plugin first. `--dialog` adds a second approval path that needs the same hardening and tests as the TTY path. Hardened users keep the terminal hand-off. `docs/EMBEDDING.md` §0 and §6 must describe the `--dialog` hand-off and its fallback.

## Implementation Notes (`v0.10.0`)
- **§10 not implemented in `v0.10.0`:** `--dialog` was rejected like any unknown setup flag (`invalid_argument`, exit `2`). Implemented in `v0.11.0` (see below).
- **`--overlay --check` output:** `{"ok":true,"checked":true,"plugin":…,"configPath":…,"bindings":[{"binding":…,"rules":[{"list","index","classification","rule"}]}]}`. `bindings` carries the per-rule classification instead of a plain ID list. Deny rules are always `tightening`. In the Hardened Profile it reads the root `hosts.json`.
- **Error codes:** an overlay for a plugin that is not installed fails with `plugin_not_installed` (as `--remove` does), an unreadable or oversized file with `overlay_missing`/`invalid_overlay`, and a binding ID that is not installed with `invalid_argument` listing the valid IDs. `--remove-overlay` fails with `invalid_argument` for a plugin or binding that has no overlay, and when combined with anything but `--binding`.
- **Out-of-sync recovery on upgrade:** if a fragment upgrade finds trailing rules that do not match the stored overlay (hand edit), it does not abort. It rebuilds the binding from the fragment and re-applies the stored overlay, treating every plugin `deny` as new and classifying against the new plugin policy only (fail safe), and the review says so. This is the recovery path that `overlay_out_of_sync` points to. `--overlay` and `--remove-overlay` still fail with `overlay_out_of_sync`.
- **Validation of the merged binding:** the per-binding check in §5 uses `validateBindingDefinition`; the full `validateHostsConfig` (including CSRF origin guards) still runs on the whole candidate before the write, as for every setup run. A stored overlay whose tightening rules still fail validation aborts with `invalid_overlay` and points to `--remove-overlay`.
- **Absent lists:** materialising an overlay without `deny` leaves the plugin `policy.deny` as it was (absent stays absent). Stripping an overlay `deny` that leaves no plugin deny rules removes the `deny` key, so a plugin `"deny": []` comes back as an absent key (same policy). Empty overlay lists in the file are dropped; an entry with no rules left is rejected.
- **Review flow:** overlay runs keep both setup confirmations ("Continue…?" before, "Write…?" after the review) and skip the vault-item and `doctor --vault` hints (no mapping changes). Escalation highlighting is shown as a reading aid only; classification uses the containment check, never `detectEscalations`.
- **Containment budget:** containment explores a bounded state space (20 000 state sets); exceeding it, or any internal error, counts as widening. Intersection errors count as intersecting.

## Implementation Notes (`v0.11.0`)
- **Structure:** `runSetup` (`src/cli/setup.mjs`) now runs plan → review text → approve → commit. The TTY approver keeps the `v0.10.0` prompts and output byte for byte; the dialog approver lives in `src/cli/setup-dialog.mjs`. Stopping and restarting the Standard daemon moved from `bin/sap` to `src/cli/daemon-control.mjs` (`stopDaemon`, `restartStandardDaemon`, `restartIfRunning`), shared by `sap restart` and `--dialog`.
- **Review text:** dialog runs collect the review silently (nothing is printed to stderr). The full text shown in Quick Look is the TTY review plus the `ADR-0012` boundary statement at the end. The dialog lists escalations taken from the review's highlighted (`!`) lines, at most 10 (then `+N more`).
- **Two static scripts:** `SETUP_REVIEW_APPLESCRIPT` (`Cancel` · `View Changes…`, cannot return `APPLY`) and `SETUP_APPLY_APPLESCRIPT` (all three buttons), both reading the message from a `0600` file in `<runtimeDir>/review/` that is removed after each dialog. An `Apply` that was not offered is treated as `confirmation_unavailable`. A dialog that fails at display time (no GUI session) is `confirmation_unavailable`.
- **Availability:** headless/SSH detection uses the `SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY` environment variables; non-`darwin` and a missing `/usr/bin/osascript` fail likewise. No audit record is written when the dialog is unavailable or refused.
- **Hardened detection:** `dialog_unavailable_hardened` when `sap` runs as the hardened binary or the default `hardened.json` marker exists; checked before the availability preflight and before any file is written.
- **Order of refusals:** `--dialog --check` and a repeated `--dialog` are `invalid_argument` (exit `2`); `--as` and runs needing the chooser or a mapping are `setup_requires_tty` (exit `2`), the latter after the plan is built but before any dialog; `setup_busy` (exit `1`) when the setup lock is held. A `--dialog` run holds the setup lock from planning to commit, so a TTY run committing meanwhile also reports `setup_busy` after its 5 s wait (previously the untyped lock-timeout error). The lock's stale age is 15 minutes (staleness is otherwise decided by the owner PID), so an open dialog is not treated as stale.
- **Up to date:** a `--dialog` run with nothing to change shows no dialog and returns `ok:true, applied:false`.
- **Restart failure:** reported on stdout as `ok:false, applied:true, active:false, restarted:false, error, reason, configHash` with `sap restart` and `sap status` added to `nextSteps`, exit `1` (as the §10.5 table requires stdout JSON for this row). A hash mismatch after restart is `config_not_active`.
- **Audit:** records use `{"type":"setup","approvedVia":"dialog","outcome","pluginId","bindings","configHash","reviewOpened"}` via the existing `appendAuditLog`. Outcomes: `applied`, `cancelled`, `timeout`, `config_changed`, `write_failed`. `configHash` is the new hash for `applied` and the reviewed base hash otherwise.

## Test Requirements
1. Applying an overlay appends its rules to `bindings.<id>.policy`, stores it under `plugins.<id>.overlays.<id>` with `basis`, and leaves other bindings and `secrets.<id>` unchanged. Cancel leaves `hosts.json` byte-identical.
2. An overlay `allow` cannot reach a path the plugin denies, and an overlay `allow` without `confirm` does not remove a plugin dialog (router-level tests on the materialised policy).
3. Overlay write rules without `confirm: "dialog"`, unknown keys, unknown plugins or bindings, and empty overlays are rejected. `--overlay` with a fragment, `--binding`, `--all`, `--as` or `--remove` is rejected.
4. `--overlay --check` needs no TTY, writes nothing, and reports each rule's classification.
5. Upgrade without conflicts re-applies the overlay, and the diff compares the effective policies.
6. Upgrade with an origin or credential-use change drops all widening rules and keeps still-tightening rules. A new plugin `deny` intersecting a widening rule drops only that rule. A dialog-adding rule whose plugin permission was removed in the upgrade is reclassified as widening and dropped, and the plugin-policy diff shows the removal. Dropped rules are shown, removed from the stored overlay, and do not return on the next upgrade.
7. A binding removed from the fragment, `--remove`, `--remove --binding` and `--remove-overlay` remove the matching overlays. `--remove-overlay` restores the plugin policy.
8. Pattern containment and intersection: `*` (one segment), `**` (including zero segments), literal segments, case-sensitive allow containment (`/Foo` does not cover `/foo`), case-insensitive deny intersection, string-form denies and object denies without `methods` (all methods). Unprovable containment counts as widening; unprovable non-intersection counts as intersecting.
9. `validateHostsConfig` rejects `overlays` keys that are not in the plugin's `bindings` and unknown keys inside an overlay.
10. Hardened Profile: `--overlay` and `--remove-overlay` print the same `--expect-base`/`--expect-config` apply command and apply cleanly.
11. `--dialog` without a TTY: `Apply` writes the same `hosts.json` as the TTY path for an overlay, an overlay removal, `--remove` and a mapping-free upgrade. `Cancel`, timeout and a closed dialog leave `hosts.json` byte-identical, write 0 stdout bytes and exit `130`.
12. `--dialog` refuses runs that need a mapping, the chooser or `--as` with `setup_requires_tty` before showing a dialog. It refuses `--check` with `invalid_argument`, and fails with `confirmation_unavailable` on non-macOS or without `osascript`.
13. `Apply` is never offered before the viewer was opened, including for a widening that `detectEscalations` does not flag (`POST /issues/*/comments` → `POST /**`). Fragment and overlay text is sanitised in the dialog, never appears in the AppleScript source or `argv`, and the message file is `0600` and removed afterwards.
14. A change to `hosts.json` between review and `Apply` aborts the commit with `config_changed`. A second concurrent `--dialog` fails with `setup_busy`. After `Apply`, a running Standard daemon is restarted and reports the new `configHash`; a failed restart returns `applied: true, active: false` with exit `1`.
15. With a Hardened install present, `--dialog` fails with `dialog_unavailable_hardened` before any dialog and writes nothing.
16. Stripping overlay rules: plugin and overlay rules that are identical, an empty or absent overlay list, a trailing-rule mismatch (`overlay_out_of_sync`), replace and remove round trips, and recovery by re-running setup with the plugin's fragment.
17. Overlays cannot bypass GraphQL operation, trusted-document or mutation-confirmation checks, or the `ADR-0011` origin-wide CSRF token-endpoint guards.
18. Two `--as` instances of one source keep independent overlays, and an `--as` run that updates one instance leaves the other bindings' overlays unchanged.
19. Confirmation TTL: a plugin `confirmTtlSeconds: 0` stays `0` when an overlay rule on the same request sets a positive TTL, and overlay write rules without `confirmTtlSeconds` get the `ADR-0005` defaults (`120` s, `0` for `**` and `DELETE`).
