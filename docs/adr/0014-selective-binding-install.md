# ADR 0014: Selective Binding Install from Plugin Fragments

- **Status:** Accepted (`v0.9.0`)
- **Date:** 2026-12-02
- **Builds On:** `ADR-0002` (Host-Direct Routing), `ADR-0009` (Plugin Binding Fragments & `sap setup`), `ADR-0010` (Binding Readiness Pre-Flight)
- **Supersedes (in part):** `ADR-0009` §4.3 (an upgrade adds every new fragment binding) and §4.9 (no partial removal)

## Context and Problem Statement
`sap setup <fragment>` installs every binding in a fragment, and each new binding needs a secret mapping. A plugin covering many services (e.g. 10 bindings across Confluence, GitLab, Jira, SonarQube, and AEM) forces every user to create credentials, and accept policies, for services they never use.

The user cannot opt out of a binding today:
- Removing it from a local copy of the fragment does not help: `planFragmentInstall` (`src/cli/setup-plan.mjs`) plans a `remove` for any installed binding missing from the fragment, and every upgrade adds it back.
- Splitting the plugin into one plugin ID per service breaks existing installs and duplicates fragment content.

The goal: **a user installs only the bindings they need, upgrades never add bindings silently, and the policy surface accepted equals the surface selected.**

## Decision Drivers
* **Narrow, never widen:** Selection can only reduce what is installed. Adding a binding (a new credential and policy surface) always requires an explicit human choice, including on upgrades.
* **No config schema change:** Several plugins may vendor different `sap` versions against one `hosts.json`. `plugins.<id>` rejects unknown keys (`ALLOWED_PLUGIN_KEYS` in `src/proxy/config.mjs`), so a new key would make older vendored bundles fail closed on the whole file.
* **No version drift within a plugin:** All installed bindings of a plugin come from the same fragment, so the plugin's skills and policies never disagree.
* **Unchanged runtime:** The daemon, router, and error contract stay as they are.

## Considered Options
1. **Split plugins per service.** Rejected: breaks existing installs and duplicates fragment content.
2. **Persist the selection (`plugins.<id>.selected` or a `"follow": "all"` mode).** Rejected: breaks older vendored bundles (see Decision Drivers), and "follow all" would let a plugin upgrade add a credential surface without an explicit choice.
3. **Selection limits both install and update (unlisted installed bindings are left stale).** Rejected: produces mixed fragment versions inside one plugin.
4. **Selection is additive; the installed set is derived from `plugins.<id>.bindings`; every installed binding is always updated (chosen).**

## Decision Outcome

### 1. CLI
```
sap setup <fragment.json> [--binding <id>]... [--as <installedId>]
sap setup <fragment.json> --all
sap setup --remove <pluginId> [--binding <installedId>]...
sap setup --check <fragment.json> [--binding <id>]...
```
- `--binding` is repeatable and only valid after `setup` (the leading `-b` stays rejected for `setup`). On install it names **fragment (source) binding IDs**; with `--remove` it names **installed binding IDs** (which differ from source IDs for `--as` instances).
- `--all` selects every fragment binding. It cannot be combined with `--binding`, `--as`, `--remove`, or `--check`.
- An ID that is not in the fragment (install) or not installed for the plugin (remove) fails with `invalid_argument`, listing the valid IDs. Duplicate IDs fail with `invalid_argument`.
- Older bundles reject the new flags with `invalid_argument` (`Unexpected argument for setup`), so they fail closed rather than install everything.

### 2. Selection Semantics
The **installed source set** is `Object.values(plugins.<pluginId>.bindings)`. No new state is stored. After a run, the plugin's bindings are:

```
(installed source set ∩ fragment) ∪ selection
```

- **Every** binding in the result is (re)written from the fragment and goes through the existing `ADR-0009` §4.4–4.6 mapping, credential-use, and review steps.
- Installed bindings missing from the fragment are still planned as `remove` (unchanged).
- Selection is additive: listing a subset never removes installed bindings. Removal only happens through `--remove` (§4).
- A source ID already installed (directly or through an `--as` instance) is not installed again. Selecting it just updates it.

| Situation | No flags | `--binding x` | `--all` |
| :--- | :--- | :--- | :--- |
| First install (no `plugins.<id>`, or one with no bindings) | TTY chooser (§3) | install `x` | install all |
| Upgrade | update installed; list new as available | update installed + add `x` | update installed + add all available |

### 3. First Install Without Flags (closes open question 1)
`sap setup` already requires a TTY (`setup_requires_tty`), so there is no non-TTY default. On a first install without selection flags, it lists each fragment binding with its origin and `hints` text, then asks:

```
Install which bindings? Enter numbers or IDs (comma-separated), or "all":
```

There is **no default**: empty input re-prompts. An exact binding ID takes precedence over the `all` keyword. If any binding ID is all digits, the menu is not numbered and only IDs are accepted, so a number never means two things; and cancelling aborts with `setup_cancelled`. A fragment with exactly one binding skips the chooser (the review in `ADR-0009` §4.6 still asks for approval). An install must select at least one binding.

### 4. Upgrades and Partial Removal
- **Available bindings:** On an upgrade, fragment bindings that are not installed are listed in a separate *Available, not installed* section (ID, origin, hint; no policy), followed by how to add each one (*run setup for this fragment again with only `--binding <id>`*, i.e. without earlier `--as` or selection flags). Setup does not print a full command line: it cannot know the plugin's vendored wrapper path (`docs/EMBEDDING.md` §2), and echoing the fragment path would put untrusted bytes into the review. They are never prompted for or installed without `--binding`/`--all`.
- **Rename signal:** If one run both removes bindings (gone from the fragment) and lists available ones, setup prints a highlighted note: *"`old-id` was removed from the plugin and bindings are available that you have not installed. If one of them replaces a removed binding, re-run with `--binding <id>`."* It cannot pair old and new IDs, because the previous fragment's uninstalled bindings are not recorded (§2). This prevents a rename from silently dropping a service.
- **All installed bindings dropped:** if an upgrade removes every installed binding, `plugins.<pluginId>` is deleted too (as with `--remove`), so the next run without flags is a first install and opens the chooser (§3).
- **`--remove <pluginId> --binding <installedId>`:** removes only the named bindings and their `secrets.<id>` mappings, after review and approval, in one atomic commit (`ADR-0009` §4.7). No fragment is needed. Vault items and tokens are untouched. Removing the last binding also deletes `plugins.<pluginId>`, the same as `--remove <pluginId>` alone.

### 5. `--as` Instances
`--as <installedId>` requires exactly one selected binding: either one `--binding`, or a single-binding fragment (today's rule). Otherwise it fails with `as_requires_single_binding`. Collision rules are unchanged, plus:
- `--as` cannot name **another** binding of the same fragment (`binding_collision`). Otherwise `sap -b <thatId>` in the plugin's skills would reach the wrong source's credential.
- Selecting a source whose ID is already used by an `--as` instance of another source (possible when an upgrade adds that source) fails with `binding_collision` instead of repointing that instance.
- An explicit `--binding x` installs `x` under its own ID even when an `--as` instance of `x` exists, because skills call `-b x`. `--all` and the installed source set (§2) count a source as installed under any ID.

### 6. Review Output
- Policy diffs are shown only for bindings that this run adds, updates, or removes.
- Shared-origin warnings (`findSharedOrigins`) are computed on the candidate `hosts.json`, so they already cover only installed bindings. No change is needed.
- **Skill portability:** Without `-b`, a request goes to whichever single binding is installed for that origin. Under selective install, that may be a different service's binding: one from the same fragment, another plugin, or personal config. Fragment-backed skills must therefore always call `sap -b <id>` (requests and `ready`), whatever the fragment size. Otherwise a skill can use another service's credential while its own binding is not installed, and fails with `409 ambiguous_binding` once both are. `--check` prints these groups (§7) so plugin authors can verify this.

### 7. `--check`
`--check` still validates the whole fragment and returns every binding ID. It adds:
- `sharedOrigins`: groups of fragment binding IDs that share an origin (for the `-b` rule in §6).
- `--binding <id>` validation: unknown IDs fail with `invalid_argument`, so plugin CI can verify the per-service setup commands it documents.

`--check` still reads no `hosts.json` and needs no TTY.

### 8. Runtime and Error Contract (unchanged)
Calls to an unselected binding fail as today. With `-b` they fail with `unknown_binding`. Without `-b` they fail with `host_not_configured` only when **no** binding is installed for the origin; otherwise the call goes to the binding that is installed (§6). `sap ready` reports the same. Since `v0.9.1` this also holds when `hosts.json` does not exist yet (Standard Profile): instead of starting a daemon that would fail, the CLI returns the same `host_not_configured`/`unknown_binding` JSON with an extra `"config": "missing"` field and exit code 1, and `sap login <id>` returns `unknown_binding`. Any other config problem (permissions, symlink, invalid JSON) still fails loudly at daemon startup, and the Hardened Profile is unchanged. The daemon does not know the fragment path, so it cannot suggest the setup command. Consumer plugins handle this in their skills: `docs/EMBEDDING.md` §6 maps these two errors to *"run `sap setup <fragment> --binding <id>`"* with the skill's own binding ID.

### 9. Groups (closes open question 3)
Named binding groups in fragments (e.g. `"groups": { "aem": [...] }` with `--binding @aem`) are **out of scope**. Repeating `--binding` covers environment pairs, and a fragment extension needs its own schema and version-skew review.

### 10. Threat Model Statement
Selection only shrinks the installed policy surface. A prompt-injected agent gains nothing from it: `sap setup` stays human-run (`ADR-0009` §7), and upgrades can no longer add bindings without the human naming them, a stricter property than `ADR-0009`. `--remove --binding` uses the same reviewed, atomic, lock-guarded commit as a full removal. Fragment-sourced text in the chooser and the *Available* section is sanitised like all other review output.

### 11. Version Skew
- `hosts.json` and the fragment format are unchanged: selection adds no keys, so it raises no reader's minimum version. A file written by this flow loads in any bundle that supports the features its installed bindings use (e.g. `csrf` needs `>= v0.7`).
- A fragment works with older `sap` (which installs all bindings). Plugins that document `--binding` must vendor `>= v0.9.0`.

## Implementation Notes (deviations)
- **`--as` runs touch only their instance:** as in `ADR-0009`, an `--as` run adds or updates only the named instance. The plugin's other installed bindings are updated by the next run without `--as`.
- **Chooser attempts:** like the other setup prompts, the chooser gives up after 3 empty or invalid answers with `setup_cancelled` (nothing written).
- **CSRF origin guards after a partial removal or install:** `ADR-0011` reserves a binding's token endpoint and token header across its origin, so a sibling binding cannot read *that binding's* token. If the binding with the `csrf` block is not installed (never selected, or removed), it has no credential or session, so there is no token to protect; the surviving binding can still reach only what its own policy allows, with its own credential. This was already the case under `ADR-0009` when an upgrade removed a binding, so no guard is carried over for uninstalled bindings.
- **Reserved IDs:** plugin and `--as` IDs named `__proto__`, `constructor`, or `prototype` are rejected (`invalid_fragment`), because `parseJsonStrict` would refuse the written `hosts.json` on the next read (pre-existing since `ADR-0009`).
- **Hardened CLI handoff:** `bin/sap` now forwards `targetUser` from the root-owned `hardened.json` marker to setup (`hardenedInstallFromMarker`); before, every Hardened `sap setup` from the CLI failed with `invalid_argument` (pre-existing since `ADR-0009`).
- **JSON summary:** install results include `available` (fragment binding IDs not installed), including the `changed: false` result.
- **Hardened Profile:** selection only changes the candidate content; the apply path (`--expect-base`/`--expect-config`) is unchanged. `test/v06-hardened-apply.test.mjs` covers a selective install, an add, and a partial removal through the real marker handoff (Test Requirement 9).
- **Version skew (Test Requirement 8):** checked manually against older commits, since the suite does not ship old bundles. `v0.8.0` (`d886cd3`) rejects `setup --binding` with `invalid_argument` (exit 2) and leaves `hosts.json` unchanged. A `hosts.json` written by selective install, add, and partial removal passes `validateHostsConfig` at `v0.6.0` (`ab0d580`) and `v0.8.0`.

## Consequences
* **Positive:** Users install only the services they use; upgrades never widen the credential or policy surface silently; no config schema change; existing installs keep working (an all-bindings install simply stays all-bindings until the plugin adds a new binding).
* **Negative:** **Behaviour change:** after an upgrade, newly added fragment bindings are no longer installed automatically, even for users who originally installed all of them. Users must run `--binding <id>` or `--all`. Plugin docs and release notes must call this out. Setup also gains a chooser and partial-removal path that must be hardened and tested.

## Test Requirements
1. `--binding x` on a first install of an N-binding fragment installs only `x`, prompts only for its mapping, and records only `x` in `plugins.<id>.bindings`. The review shows no policy for the other bindings.
2. TTY chooser: no default, empty input re-prompts, `all` installs every binding, cancel leaves `hosts.json` byte-identical, and a single-binding fragment skips the chooser.
3. Upgrade without flags updates every installed binding, installs no new binding, and lists new bindings with their add commands. A binding missing from the fragment is still removed, and a removal together with a new binding prints the rename note.
4. Upgrade with `--binding y` adds `y`, keeps existing mappings, and still updates the other installed bindings. `--all` adds every available binding.
5. `--remove p --binding x` removes only `x` and its mapping without needing a fragment. Removing the last binding deletes `plugins.p`. An unknown installed ID fails with `invalid_argument`.
6. Unknown and duplicate `--binding` IDs, `--all` with `--binding`/`--as`/`--remove`, and `--as` with more than one selected binding are all rejected. `--as` with exactly one `--binding` on a multi-binding fragment installs that instance.
7. `--check` returns all IDs and `sharedOrigins`, validates `--binding` IDs, and touches no `hosts.json`.
8. A `v0.8` bundle passed `--binding` fails with `invalid_argument` and writes nothing. A `hosts.json` written by this flow, with bindings that use no `>= v0.7` features, loads under a `v0.6` daemon.
9. Hardened Profile: a partial install or removal prints the same `--expect-base`/`--expect-config` apply command and applies cleanly.
