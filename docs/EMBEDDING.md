# Embedding `sap` in a Consumer Plugin

`skill-auth-proxy` (`sap`) is a standalone, zero-dependency Node.js CLI and Unix Domain Socket (UDS) authentication daemon. Consumer plugins (such as an internal company skill suite) do **not** need users to install `skill-auth-proxy` as a second plugin—instead, vendor the single-file `dist/sap.mjs` bundle directly inside your plugin.

> **Agents:** when asked to onboard a plugin to `sap`, work through [§0](#0-onboarding-checklist-for-agents) top to bottom inside the plugin repository. §1–§6 are the reference for each step.

---

## 0. Onboarding Checklist (for Agents)

> [!IMPORTANT]
> **Human-only boundary.** Only edit files in the plugin repository. Never run `sap setup` (except `--check`, and `--dialog` where the user approves in a native dialog, see step 9), `sap login`, or `sap install`. Never edit `hosts.json`, run `op`, or read, print, or ask for secrets. Never put secret values or vault, item, or account references into the plugin. Those steps belong to the user; list them in the hand-off (step 9).

1. **Inventory credentialed calls.** Search skills, agents (`agents/*.agent.md`), scripts, MCP configs, `instructions.md`, and the README for `Authorization`, `Bearer`, `curl -u`, custom token headers, `op run`, `op read`, `op://`, credential wrappers (e.g. `creds-run.sh`), and `*_TOKEN`/`*_API_KEY`/`*_PASSWORD`/`*_SECRET` env vars. For each call, record the origin, auth scheme, HTTP methods, path patterns, and whether it writes or uses GraphQL.
2. **Check fit.** Migrate only calls to `https://` origins whose auth is `bearer`, `basic`, `header`, `oauth`, or `cookie`. For MCP servers, first decide whether to migrate at all ([§7](#7-replacing-mcp-servers-with-sap-skills)); by default, migrate only local servers that hold credentials. Leave everything else (mTLS, signed requests, non-HTTP CLIs, MCP servers kept or failing §7) unchanged, and list it as *not migrated* in the hand-off.
3. **Vendor the runtime** ([§1](#1-build--vendor-the-single-file-runtime)) and **add the wrapper** ([§2](#2-add-a-plugin-anchored-wrapper-scriptssap)). Both must be mode `0755`, and the vendored version must be `>= 0.7.0` (needed for `sap ready` and `csrf`). Do not add `bin.sap` to `plugin.json`.
4. **Write `config/sap-fragment.json`** ([§4](#4-ship-a-binding-fragment--authmd-v06-adr-0009)):
   - Use one binding per origin and credential, with binding IDs prefixed by the plugin ID.
   - Apply least privilege: `allow` only the methods and paths from step 1. Prefer allow-lists to `deny` rules: servers may map other URL forms (selectors, extensions, aliases) to a denied resource.
   - Add `"confirm": "dialog"` on write rules. A read-only `POST` (e.g. a search endpoint) is not a write for this purpose: leave `confirm` off and say so in `hints`, otherwise users get a dialog per query.
   - Use `policy.graphql` for GraphQL endpoints (see `hosts.example.json`).
   - If writes need an anti-CSRF token, add a `csrf` block ([§4](#4-ship-a-binding-fragment--authmd-v06-adr-0009)) instead of fetching the token in the skill.
   - In `hints`, describe a **dedicated, least-privilege credential** whose server-side permissions match the policy (not an admin account), plus its scopes. `sap` limits which requests are sent, not what the server lets the credential do: targets the server reads from the body or query values (e.g. batch endpoints, `?path=`, GraphQL variables) are outside the policy ([ADR-0012](adr/0012-credential-scoped-authority-and-request-review.md)).
   - Never include `secret`, `secrets`, `ttlSeconds`, or provider item references.
5. **Rewrite the calls:**

   | Before | After |
   | :--- | :--- |
   | `curl -sf -H "Authorization: Bearer $TOKEN" https://api.example.com/v1/items` | `"${PLUGIN_ROOT}/scripts/sap" -b <bindingId> get 'https://api.example.com/v1/items' \| jq -e .` |
   | `curl -X POST -H 'Content-Type: application/json' -d '{"a":1}' <url>` | `"${PLUGIN_ROOT}/scripts/sap" -b <bindingId> post '<url>' --json '{"a":1}'` |
   | `curl -X PUT --data-binary @file <url>` | `"${PLUGIN_ROOT}/scripts/sap" -b <bindingId> put '<url>' -d @- < file` |
   | `op run -- <cmd>` / `creds-run.sh <cmd>` | Drop the wrapper; call `sap` directly |

   Vendoring a bundle is a file copy (`cp` + `chmod 0755`); the create/edit-only rule applies to hand-written files. Bump the plugin version if the plugin's own rules require it for behaviour changes.

   Plan for a **hybrid state**: calls that stay unmigrated (git over HTTPS, `basic` with empty password, MCP servers kept by choice) keep their credential env vars and wrappers. Keep their setup documented, remove only the credential setup of migrated sources, and say in the hand-off which tokens are still needed.

   Constraints to plan for:
   - **Binding IDs are not skill names.** If the plugin's skills share the binding prefix (e.g. an `acme-` plugin with an `acme-gitlab` binding), skill-reference linters may flag backticked binding IDs; adjust the linter or pick a distinct prefix.
   - **Restrictions `policy` cannot express** (a Jira project key in a JQL query, a Kibana index in a body, a GitLab commit path) belong in `hints` as least-privilege credential requirements.
   - **Always pass `-b <bindingId>`** in skill calls and `ready` checks. Without `-b`, a request goes to whichever single binding is installed for that origin, which may be another service's credential: a binding from the same fragment the user did not choose (e.g. Jira and a wiki on one host, or AEM UAT and PROD), another plugin's, or a personal one. Once two are installed it fails with `409 ambiguous_binding` ([ADR-0014](adr/0014-selective-binding-install.md) §6). `sap setup --check` lists same-fragment groups as `sharedOrigins`. Document `-b` in the §6 block and every example.
   - **Responses are body-only**: headers such as `Link` or `X-Next-Page` are not readable, so paginate with query parameters (`page=`, `startAt=`, cursors in the body).
   - **`basic` auth needs both fields non-empty** (`usernameField` and `passwordField` items). APIs that take a token as username with an empty password (e.g. SonarQube) do not fit: list them as *not migrated* or use `bearer`/`header` if the server accepts it.

   Single-quote URLs. Never pass `Authorization`, `Cookie`, or `X-SAP-*` headers (`sap` rejects them). Use `-H` only for non-auth headers.
6. **Add the [§6](#6-skillmd-snippet-calling-apis-with-sap) block** to every `SKILL.md` that calls `sap`. If workflow skills delegate to per-service skills, put the full block in the service skills and have the workflow skills reference them instead of duplicating it.
7. **Write `AUTH.md`** from the [§4](#4-ship-a-binding-fragment--authmd-v06-adr-0009) template. Remove obsolete token env vars, credential setup scripts, and `op run` instructions.
8. **Verify** (agent-runnable):
   - Repeating the step 1 search finds no leftovers in migrated skills or scripts.
   - `"${PLUGIN_ROOT}/scripts/sap" version` prints `{"version":"0.9.x",...}` or later (`--binding` and the setup chooser need `>= 0.9.0`). This checks the CLI the wrapper actually runs: if it delegates to a Hardened `/usr/local/bin/sap` (§2), that install must be upgraded too (`sudo sap install --hardened`), not just the vendored bundle.
   - `config/sap-fragment.json` parses as JSON, has a top-level `"plugin"` ID, and contains no secret keys. Run `"${PLUGIN_ROOT}/scripts/sap" setup --check config/sap-fragment.json` (agent-safe: no TTY, reads/writes no `hosts.json`); it must print `{"ok":true,...}`. Add `--binding <id>` for every ID that `AUTH.md` or a skill prints, so a typo fails here. The real install (`sap setup`) stays human-only.
9. **Hand off to the user.** Report what was migrated and what was not. Then give them the exact commands from the `AUTH.md` template to run themselves in a terminal:
   - `<abs path>/scripts/sap setup <abs path>/config/sap-fragment.json` (`sap` is not on `PATH`: resolve `<abs path>` to the plugin's installed directory and print the full absolute command so the user can copy-paste it; never a bare `sap` or a relative `./scripts/sap`). It asks which bindings to install; for a multi-service plugin, also list the per-service form `... --binding <id>`
   - add the printed `sap_allowed_origin` field to each vault item
   - `sap login <binding>` for OAuth bindings
   - `sap doctor --vault <binding>` (plus `sap doctor --probe <binding>` for bindings with `csrf`)
   - a smoke-test call

   In the Hardened Profile the user runs `/usr/local/bin/sap setup ...` instead (see §4); mention it in the hand-off.

   The first install always needs the terminal (binding choice and vault-item mapping). For later **plugin upgrades without new bindings, overlays and removals**, an agent may run `"<abs path>/scripts/sap" setup <args> --dialog` itself (`sap >= 0.11.0`, macOS, Standard Profile, [ADR-0015](adr/0015-user-policy-overlays-for-plugin-bindings.md) §10): the user reads the full review and clicks `Apply` in a native dialog, and `sap` restarts a running daemon. Handle the result as described in the §6 `--dialog` line.

   `sap setup` is the authoritative fragment validator. If it rejects the fragment, ask the user to paste the error (it contains no secrets) and fix the fragment.

---

## 1. Build & Vendor the Single-File Runtime

From `skill-auth-proxy`:

```bash
npm run build
# Emits:
#   dist/sap.mjs         (executable, unminified ESM, zero runtime deps, Node >= 22.14)
#   dist/sap.mjs.sha256  (reproducible checksum)
```

Copy `dist/sap.mjs` into your consumer plugin at `vendor/sap.mjs` (keep it executable: `chmod 0755 vendor/sap.mjs`).

**Updating the vendored copy:** rebuild (or download the release asset), verify `dist/sap.mjs.sha256`, overwrite `vendor/sap.mjs`, and re-run `chmod 0755`. Then bump your plugin version and, if you ship a binding fragment, check it with `"$PLUGIN_DIR/scripts/sap" setup --check <fragment.json>`. Users get the new CLI with the plugin update. A newer Standard Profile daemon replaces an older one automatically (§3), and a Hardened Profile daemon only changes via `sudo sap install --hardened`. After a plugin update users re-run the same `sap setup` line, which updates every installed binding and keeps their item mapping unless the origin or auth changed. New fragment bindings are listed as available but never installed by an update; users add them with `--binding <id>` or `--all` ([ADR-0014](adr/0014-selective-binding-install.md)). Call this out in the plugin's release notes.

> [!IMPORTANT]
> **Do NOT export `bin: { "sap": ... }` in your consumer `plugin.json`**, and **never invoke `./bin/sap` relative to `$PWD`** in skills.
> - Exporting `bin.sap` from multiple plugins causes PATH collisions and can shadow a system-installed `/usr/local/bin/sap` (`v0.5` Hardened Profile).
> - Invoking `./bin/sap` in an agent shell resolves against `$PWD` (the repository the agent is currently inspecting), which would allow an untrusted repo to hijack execution.

---

## 2. Add a Plugin-Anchored Wrapper (`scripts/sap`)

Create an executable wrapper at `scripts/sap` inside your consumer plugin:

```bash
#!/usr/bin/env bash
set -euo pipefail
unset NODE_OPTIONS

# 1. Resolve system node from hardcoded system directories (never caller $PATH)
SYSTEM_NODE=""
for cand in /opt/homebrew/bin/node /usr/local/bin/node /usr/bin/node; do
  if [[ -f "$cand" && -x "$cand" ]]; then
    SYSTEM_NODE="$cand"
    break
  fi
done
if [[ -z "$SYSTEM_NODE" ]]; then
  echo '{"error":"node_not_found","reason":"Trusted system node (>=22.14) not found in /opt/homebrew/bin, /usr/local/bin, or /usr/bin"}' >&2
  exit 2
fi

# 2. Resolve wrapper path and check for root-owned Hardened Profile /usr/local/bin/sap (v0.5+)
RESOLVED="$("$SYSTEM_NODE" -e '
const fs = require("node:fs");
const path = require("node:path");
const isRootSafe = (st) => st.uid === 0 && (st.mode & 0o022) === 0;
const selfReal = fs.realpathSync(process.argv[1]);
let hardened = "";
try {
  const dirSt = fs.lstatSync("/usr/local/bin");
  const binSt = fs.lstatSync("/usr/local/bin/sap");
  const realBin = fs.realpathSync("/usr/local/bin/sap");
  const realSt = fs.lstatSync(realBin);
  const realDirSt = fs.lstatSync(path.dirname(realBin));
  if (
    dirSt.isDirectory() && isRootSafe(dirSt) &&
    (binSt.isSymbolicLink() ? binSt.uid === 0 : binSt.isFile() && isRootSafe(binSt)) &&
    realSt.isFile() && (realSt.mode & 0o111) !== 0 && isRootSafe(realSt) &&
    realDirSt.isDirectory() && isRootSafe(realDirSt)
  ) {
    hardened = realBin;
  }
} catch {}
process.stdout.write(hardened || path.resolve(path.dirname(selfReal), "../vendor/sap.mjs"));
' "$0")"

if [[ "$RESOLVED" == *.mjs ]]; then
  exec "$SYSTEM_NODE" "$RESOLVED" "$@"
else
  exec "$RESOLVED" "$@"
fi
```

Make it executable (`chmod 0755 scripts/sap`).

**`PLUGIN_ROOT`.** Neither Copilot CLI nor Claude Code guarantees a `PLUGIN_ROOT` variable to a skill's shell, so define how skills resolve it. Claude Code sets `CLAUDE_PLUGIN_ROOT`; Copilot CLI installs plugins under `${COPILOT_HOME:-$HOME/.copilot}/installed-plugins/<marketplace>/<plugin>/`, or `.../installed-plugins/_direct/<url-derived-name>/` for direct (git URL) installs. Document one resolution snippet in each skill's §6 block, e.g.:

```bash
PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(dirname "$(dirname "$(find "${COPILOT_HOME:-$HOME/.copilot}/installed-plugins" "$HOME/.claude/plugins" -path '*<plugin-name>*/scripts/sap' 2>/dev/null | head -1)")")}"
```
Use `find`, not shell globs: an unmatched glob aborts the command in zsh. Agent shell state does not persist between commands, so repeat the resolution line in the same command as every `sap` call (or in a small helper the §6 block tells the agent to source). Verify the Claude Code path layout on your install; the `find` above does not assume one.

Wherever this guide writes `"${PLUGIN_ROOT}/scripts/sap"`, it means the resolved absolute path. Hand-off commands to the user must always contain the fully resolved absolute path, never the variable or a relative path.

Your plugin's `SKILL.md` files then call:

```bash
"${PLUGIN_ROOT}/scripts/sap" -b acme-github get 'https://api.github.com/user/repos?per_page=10' | jq -e '.[].full_name'
```

*(If your organization standardizes on a global Homebrew/npm/Hardened install of `sap`, skills can simply call `sap -b <bindingId> get 'https://...' | jq -e ...`; `-b` is still required.)*

---

## 3. Multi-Plugin Coexistence & Version Skew

All `sap` instances on a user's machine share `~/.skill-auth-proxy/proxy.sock` (plus `~/.config/skill-auth-proxy/hosts.json` in Standard Profile, or `/usr/local/etc/skill-auth-proxy/hosts.json` in Hardened Profile).

- **Zero thrashing:** If Plugin A vendors `sap v0.4.0` and Plugin B vendors `sap v0.5.0`, the newer CLI automatically performs a one-way upward upgrade of a Standard Profile daemon (under `proxy.lock`, waiting for in-flight requests/prompts to finish), and the older CLI then silently reuses the newer daemon. Prerelease CLIs (e.g., `0.5.0-dev`) never auto-upgrade a stable release daemon.
- **Hardened Profile coexistence (`v0.5+`):** When `sudo sap install --hardened` is installed on the host:
  1. The wrapper in §2 automatically delegates to `/usr/local/bin/sap` (which carries a root-owned `hardened.json` marker ignoring `SKILL_AUTH_PROXY_SOCK` and rejecting runtime `--socket` overrides).
  2. Even if an older or newer plugin-vendored `vendor/sap.mjs` connects directly to `proxy.sock`, `ensureProxy()` inspects `health.hardened === true` (and handles `EPERM`) so user-owned plugin bundles **never** terminate or downgrade the `launchd`-managed Hardened daemon. Upgrades happen exclusively via `sudo sap install --hardened`, and policy updates to `/usr/local/etc/skill-auth-proxy/hosts.json` are reloaded via `sap restart`.
- **Fail-closed safety:** If a daemon uses an incompatible UDS `protocolVersion` or a `hosts.json` contains unknown policy fields from a newer version, `sap` fails closed with structured JSON on `stderr` and `0` bytes on `stdout`.
- **Trust assumption:** In Standard Profile, all installed plugins execute under the same user UID and are mutually trusted; in Hardened Profile (`v0.5`), root-owned code/config paired with `/usr/local/etc/skill-auth-proxy/agent-sandbox.sb` enforces full `T2` OS-level containment.

---

## 4. Ship a Binding Fragment & `AUTH.md` (`v0.6+`, ADR-0009)

Plugins no longer ask users to hand-merge JSON. Ship a **binding fragment** (plugin-owned policy only; it must never contain `secret`, `secrets`, `ttlSeconds`, or provider item references) and let the user run the built-in, human-only `sap setup`, which merges it into their `hosts.json`, asks for the secret mapping using the provider's own fields, shows a full security review, and writes atomically. Plugins must vendor `sap >= 0.6.0` (older bundles reject the `secrets`/`plugins` keys and fail closed). Users install only the bindings they need ([ADR-0014](adr/0014-selective-binding-install.md)); plugins that document `--binding`, `--all`, or `--remove <plugin> --binding` must vendor `sap >= 0.9.0` (older bundles reject these flags with `invalid_argument`).

`config/sap-fragment.json`:
```json
{
  "fragmentVersion": 1,
  "plugin": "acme",
  "bindings": {
    "acme-github": {
      "origin": "https://api.github.com",
      "auth": { "type": "bearer", "field": "token" },
      "policy": {
        "allow": [{ "methods": ["GET"], "paths": ["/user", "/repos/acme/**"] }],
        "deny": ["/gists/**"]
      }
    }
  },
  "hints": { "acme-github": "Fine-grained PAT with read access to the acme org" },
  "providerHints": { "1password": { "account": "acme.1password.com" } }
}
```

Auth shapes (`auth` block; `field`/`usernameField`/`passwordField` name vault item fields, never values):

| `type` | Keys |
| :--- | :--- |
| `bearer` | `field` |
| `basic` | `usernameField`, `passwordField` (both non-empty at runtime) |
| `header` | `headerName`, `field`, optional `prefix` (e.g. `PRIVATE-TOKEN`, `X-Figma-Token`) |
| `cookie`, `oauth` | see `hosts.example.json`; `cookie` logins may add `then` follow-up steps (optional `successLocation`) and `totp` seed fields for second factors ([ADR-0013](adr/0013-multi-step-cookie-login-and-totp.md)) |

Other binding keys: `maxRequestBodyBytes` / `maxResponseBodyBytes` (defaults 2 MiB / 10 MiB; raise the latter for large API responses), and `policy.allowHeaders` (extra caller headers to forward; auth, forbidden, and `X-SAP-*` headers are rejected).

`hints` are display-only text; `providerHints` may only suggest fields a provider marks as `hintable` (for 1Password: `account`); `sap setup` asks the user to accept each suggestion explicitly.

**Anti-CSRF tokens (`v0.7+`, [ADR-0011](adr/0011-anti-csrf-token-injection.md)).** A fragment binding may carry a `csrf` block. The daemon fetches the token after policy and confirmation, injects it on write methods, and scrubs it, so the agent never sees it. Minimal AEM example (basic or cookie auth):

```json
"csrf": {
  "source": { "type": "json", "path": "/libs/granite/csrf/token.json", "pointer": "/token" },
  "header": "CSRF-Token"
}
```

`source.type` is `json` (`path` + RFC 6901 `pointer`), `header` (`path` + response header `name`), or `cookie` (jar cookie `name`; requires `auth.type: "cookie"`, see `hosts.example.json`); `json`/`header` sources may add static non-secret `source.headers`. Optional: `methods` (default all of `POST`/`PUT`/`PATCH`/`DELETE`), `ttlSeconds` (`30`–`3600`, default `300`), `refreshOnStatus` (subset of `400`/`403`/`419`, default `[403]`). `header` must not be an auth, forbidden, baseline, or `policy.allowHeaders` header. Callers can no longer set that header, and a `json` token `path` is `policy_denied` to callers. `sap setup` shows an added `csrf` block, or a changed `source`/`header`, as an escalation.

````markdown
## Authentication Setup

This plugin uses `sap` (bundled in `vendor/sap.mjs`, system Node >= 22.14 required) to call APIs without exposing tokens to the agent.

### 1. Install the plugin's bindings (run this yourself, in a terminal; agents cannot)
```bash
PLUGIN_DIR="$(dirname "$(dirname "$(find ~/.copilot/installed-plugins ~/.claude/plugins -path '*acme*/scripts/sap' 2>/dev/null | head -1)")")"
"$PLUGIN_DIR/scripts/sap" setup "$PLUGIN_DIR/config/sap-fragment.json"
```
`sap` is deliberately not on your `PATH`; the first line finds the installed plugin (replace `acme` with the plugin's directory name, which must be distinctive; check `echo "$PLUGIN_DIR"` prints an absolute path, not `.`, which means nothing matched, e.g. the plugin is not installed or not yet updated to the migrated version). Paste both lines as-is into a terminal: users never need to know the path. Agents that hit `host_not_configured` or `unknown_binding` should print this same pair of lines with the real directory already resolved, adding `--binding <the skill's binding ID>` to the second: on an existing install, a run without selection flags does not add missing services.
Choose the bindings (services) you use when asked, or name them directly with `--binding <id>` (repeatable; e.g. `--binding acme-github`); `--all` installs every binding. Review the shown policy, enter your vault/item when asked, and confirm. Re-run the same command after plugin updates: it updates the bindings you installed and keeps your item mapping unless the origin or auth changed. New bindings are listed as available but only installed when you add them with `--binding <id>`. Remove one binding with `"$PLUGIN_DIR/scripts/sap" setup --remove acme --binding <id>`, or all with `"$PLUGIN_DIR/scripts/sap" setup --remove acme` (`acme` is the fragment's top-level `"plugin"` ID, not a binding ID).

Map a dedicated credential with only the server-side permissions described in the hints, not an admin account: `sap` limits which requests are sent, not what the server lets the credential do.

### 2. Bind the vault item to its origin
`sap setup` prints the exact `sap_allowed_origin` value; add it as a custom text field on the item.

### 3. Activate & verify
(Same terminal session, so `PLUGIN_DIR` from step 1 is still set; otherwise repeat its first line.)
```bash
"$PLUGIN_DIR/scripts/sap" restart
"$PLUGIN_DIR/scripts/sap" login acme-github        # OAuth bindings only
"$PLUGIN_DIR/scripts/sap" doctor --vault acme-github
"$PLUGIN_DIR/scripts/sap" -b acme-github get 'https://api.github.com/user' | jq -e '.login'
```
In the Hardened Profile, run `/usr/local/bin/sap setup ...` instead of the vendored wrapper (the wrapper refuses with `hardened_profile_detected`); it prints the exact `sudo /usr/local/bin/sap install --hardened --user <you> --config ... --expect-base <sha256> --expect-config <sha256>` command that applies the change.
````

**User policy overlays (`v0.10+`, [ADR-0015](adr/0015-user-policy-overlays-for-plugin-bindings.md)).** Users can add their own `allow`/`deny` rules to an installed plugin binding without editing the fragment or waiting for a plugin release. The overlay file names the plugin and installed binding IDs (including `--as` instances):

```json
{
  "overlayVersion": 1,
  "plugin": "acme",
  "bindings": {
    "acme-github": {
      "allow": [{ "methods": ["GET"], "paths": ["/repos/acme/*/actions/**"] }],
      "deny": [{ "methods": ["DELETE"], "paths": ["/**"] }]
    }
  }
}
```

- Rules are appended to the plugin's rules. Any matching `deny` still rejects, so an overlay can never undo a plugin `deny` or remove a plugin dialog. Overlay `allow` rules with `POST`/`PUT`/`PATCH`/`DELETE` must set `"confirm": "dialog"`. Only `allow` and `deny` are supported (no `graphql`, `allowHeaders`, `csrf`, origins or secrets).
- `sap setup --overlay <file>` (human, TTY) reviews and applies it, tagging overlay rules `(your overlay)` and highlighting widenings; it replaces the stored overlay of each binding named in the file. `sap setup --remove-overlay <plugin> [--binding <id>]...` restores the plugin policy. `--remove` and `--remove --binding` also remove the matching overlays.
- `sap setup --overlay <file> --check` is agent-safe (no TTY, never writes). It reads `hosts.json` to check the plugin and binding IDs and prints each rule as `tightening` or `widening`.
- Plugin upgrades re-apply the overlay. Widening rules are dropped when the binding's origin or credential use changes or a new plugin `deny` intersects them; setup lists them under *Dropped from your overlay*, and they must be re-applied with `--overlay` after a fresh review.
- Plugins that document overlays must vendor `sap >= 0.10.0`.
- **Dialog apply (`v0.11+`, macOS, Standard Profile):** add `--dialog` to `--overlay`, `--remove-overlay`, `--remove [--binding]` or a fragment upgrade that needs no new vault-item mapping. No terminal is needed, so an agent can run it; the user approves after opening the full review (`View Changes…`, then `Apply`), and `sap` restarts a running daemon and checks it serves the new config. It fails before any dialog with `setup_requires_tty` (first install, new binding, origin/credential change, `--as`), `confirmation_unavailable` (not macOS, SSH/headless, no `osascript`), `dialog_unavailable_hardened` (Hardened install: use the terminal flow) or `setup_busy`; `--check --dialog` is rejected.

---

## 5. Security Boundary Note

- **Standard Profile (`v0.1.x`):** Ensure your consumer plugin is installed in a user-owned, non-workspace-writable directory (outside `$PWD`).
- **Hardened Profile (`v0.5`):** When root-owned `/usr/local/bin/sap` is installed on the host, the wrapper in §2 automatically delegates to it with zero changes to your skills.

---

## 6. `SKILL.md` Snippet: Calling APIs with `sap`

Paste this block (adjusting the plugin ID) into every skill that calls `sap`. It gives the agent the runtime contract at the moment it needs it:

````markdown
## Calling APIs
Call APIs only through `"${PLUGIN_ROOT}/scripts/sap" -b <bindingId> <get|head|post|put|patch|delete> '<https URL>' [-H 'Key: Val'] [--json '<json>' | -d @-]` and pipe JSON output to `jq -e`. Always pass this skill's `-b <bindingId>` (one of `acme-*`); without it the call may use another service's credential. `sap` injects credentials. Never add `Authorization`/`Cookie` headers, read tokens, or run `op`.

Before a multi-step workflow, run `"${PLUGIN_ROOT}/scripts/sap" -b <bindingId> ready '<https origin>'` once per binding the workflow uses. If it fails, stop and give the user its `remediation`. `"state":"cold"` is fine; a biometric prompt may follow. Do not run `ready` before every request.

On failure, `sap` writes nothing to stdout and prints `{"error","reason","remediation"}` JSON to stderr:
- `host_not_configured`, `unknown_binding`, `auth_required`, `origin_mismatch`, `vault_*`, `daemon_upgrade_required`: setup is needed. Stop and show the user the `remediation` and `AUTH.md`, and print the fully resolved absolute `"${PLUGIN_ROOT}/scripts/sap" setup ...` command (the user has no `sap` on `PATH`). For `host_not_configured` and `unknown_binding`, the user may not have installed this service (on a fresh machine with no `hosts.json` at all, `sap` and `sap ready` return these same codes, with `"config": "missing"`, rather than a startup failure): print `"${PLUGIN_ROOT}/scripts/sap" setup "${PLUGIN_ROOT}/config/sap-fragment.json" --binding <this skill's binding ID>`. Never run `sap setup`/`sap login` or edit config yourself.
- Unexpected `sap` behavior (unknown command or flag, or a daemon/CLI version-skew error): the vendored `vendor/sap.mjs` may be outdated. Run `"${PLUGIN_ROOT}/scripts/sap" version`; a current build prints `repository` and `update` fields, an older one does not. Tell the user to update the plugin, or its maintainer to refresh the bundled `sap` from `https://github.com/tobias-maslowski/skill-auth-proxy`. Do not try to patch or replace it yourself.
- `ambiguous_binding`: a call is missing `-b`; retry with this skill's `-b <bindingId>` (one of `acme-*`).
- `policy_denied`: this plugin does not permit the call. Do not work around it or retry with another binding. Tell the user which method and path were denied; the fix belongs in the plugin first (ask its maintainer to add the rule). As a local stopgap, the user may add a personal overlay: you may draft an overlay file and check it with `"${PLUGIN_ROOT}/scripts/sap" setup --overlay <file> --check`, but only the user applies it: with `sap >= 0.11.0` run `"${PLUGIN_ROOT}/scripts/sap" setup --overlay <file> --dialog` so the user can review and approve it in a dialog (see the next line); otherwise give the user `"${PLUGIN_ROOT}/scripts/sap" setup --overlay <file>` to run in a terminal (`sap >= 0.10.0`). Never edit `hosts.json`.
- `sap setup … --dialog` (overlay, `--remove-overlay`, `--remove`, or a plugin upgrade with no new binding): exit `0` with `"applied":true` means approved and active; tell the user about any remaining `nextSteps` (e.g. `sap login`). Exit `130` (`setup_cancelled`): the user cancelled or let it time out; do not retry unless asked. `"active":false`: written but not active; ask the user to run `sap restart`. `setup_requires_tty`, `confirmation_unavailable`, `dialog_unavailable_hardened`: print the same command without `--dialog` (Hardened: `/usr/local/bin/sap setup …`) for the user to run in a terminal. `setup_busy`: another setup is open; wait for the user. `config_changed`: `hosts.json` changed meanwhile; re-run once.
- `confirmation_denied`, `confirmation_timeout`: the user declined or ignored the write dialog. Do not retry unless asked.
- *(Include the next line only if a binding has a `csrf` block.)* `csrf_fetch_failed`, `csrf_token_missing`, `csrf_token_invalid`: the proxy could not obtain the anti-CSRF token. Usually the write was not sent; but if the `reason` says the original request was already sent and rejected (a token refresh after an upstream rejection), the write may have reached the API, so do not blindly retry. Show the user the `remediation`; never fetch or pass the token yourself.
- `upstream_http_error`, `upstream_redirect`: the API's own response. Handle it like a normal HTTP error.
````

---

## 7. Replacing MCP Servers with `sap` Skills

An MCP server that only wraps a remote HTTPS API can be replaced by a `SKILL.md` that calls the API through `sap`. Types move into per-operation reference files that the agent loads only when needed. `sap` itself stays untyped: it enforces origin, auth, and policy, while the upstream API validates payloads.

### 7.1 Should You Migrate?

Migration is a trade, not an upgrade. You give up typed tool calls and vendor maintenance; in return you gain credential isolation and policy. Decide per server:

| Migrate | Keep the MCP server |
| :--- | :--- |
| **Local (`stdio`) server holding credentials** in env vars, config, or a wrapper the agent's shell can reach (the main case) | **Vendor-hosted remote server with OAuth**: it already keeps tokens out of the shell, and the vendor maintains it |
| You need path-level `allow`/`deny`, write-confirmation dialogs, or to restrict it to a few operations | Rich or heavily used tools where typed calls and server-side multi-step logic make the agent more reliable |
| Thin, rarely used server whose process, startup, and auth upkeep outweigh its value | The client already loads tools on demand and the server holds no local secrets |

If the "keep" column applies, stop here and list the server as *kept (by choice)* in the hand-off.

### 7.2 Fit Checklist

Migrate a server only if **every** item holds; otherwise keep it and list it as *not migrated*.

1. **Remote HTTPS API only.** Every tool maps to calls against a remote API. Tools that drive local state (browser automation, local files, IDE, desktop apps) cannot move.
2. **Fixed `https://` origins**, known when the fragment is written. Hosts chosen at runtime, or plain `http://`, are not supported. Use one binding per environment (e.g. `acme-aem-uat`, `acme-aem-prod`).
3. **Supported auth:** `bearer`, `basic`, `header`, `oauth` (2.1 + PKCE / device grant), or `cookie` (declarative login). Request signing (AWS SigV4, HMAC), mTLS, and client-minted JWTs are not supported. Writes that need an anti-CSRF token use a binding `csrf` block (§4, `v0.7+`, [ADR-0011](adr/0011-anti-csrf-token-injection.md)) with a `json`, `header`, or `cookie` source; HTML-embedded and per-response rotating tokens are not supported. Whether a server enforces one depends on its configuration (e.g. AEM author UAT accepted basic-auth writes without `CSRF-Token`), so verify with one sandbox write.
4. **Thin tools.** Each tool is one or a few HTTP calls, and any orchestration (pagination, chaining IDs) fits in skill instructions plus `jq`. Tools with heavy client-side logic stay MCP.
5. **Plain request/response.** No SSE, streaming, or WebSockets. Bodies fit `maxRequestBodyBytes` (default 2 MiB) and `maxResponseBodyBytes` (default 10 MiB).
6. **Accepted paths.** No path segment contains an encoded `/`, `\`, `;`, or `%`, or is `.`/`..`. For GitLab, look up the numeric project ID once (`projects?search=<name>` or `groups/<id>/projects`) and use `projects/<id>`; instead of `repository/files/<a%2Fb>` use `repository/tree?path=<dir>` plus `repository/blobs/<sha>/raw`; a branch name containing `/` cannot be a path segment, so pass it as a query value (`?ref=`). Auth or override query keys are blocked.
7. **Same-origin redirects only** (opt in with `policy.redirects`). Cross-origin redirects (e.g. to pre-signed storage URLs) fail with `upstream_redirect`.
8. **Policy-expressible.** Reads and writes map to `policy.allow` method + path rules, with `confirm` on writes. For GraphQL, use `policy.graphql` (`allowOperations`, `allowMutations`, `trustedDocuments`). If tools take target paths or IDs in the body or query values (e.g. AEM Sling POST `:applyTo`, QueryBuilder `path=`), the policy cannot confine them: require a least-privilege credential and keep `confirmTtlSeconds: 0` on those write rules ([ADR-0012](adr/0012-credential-scoped-authority-and-request-review.md)).

### 7.3 Migration Steps

1. **List the server's tools.** For each tool, record the HTTP method, path template, query parameters, body shape, and response fields used, taken from the server's source or the API's OpenAPI/GraphQL schema. Drop tools that are unused or fail §7.2.
2. **Write the fragment** (§4) with `allow` rules covering exactly the listed operations.
3. **Write one reference file per operation**, e.g. `skills/<name>/references/<operation>.md`:

   ````markdown
   # updatePageProperty
   `POST https://author.example.com/content/<site>/<page>/jcr:content` (write, confirm dialog)

   | Param | In | Type | Required | Notes |
   | :--- | :--- | :--- | :--- | :--- |
   | `site`, `page` | path | string | yes | No `/`, `;`, `%` in a segment |
   | `jcr:title` | body (form) | string | no | |

   ```bash
   "${PLUGIN_ROOT}/scripts/sap" -b acme-aem-uat post 'https://author.example.com/content/acme/home/jcr:content' \
     -H 'Content-Type: application/x-www-form-urlencoded' -d 'jcr:title=Home' | jq -e .
   ```
   Response: JSON status object; failure = non-zero exit (see §6).
   ````

   Keep each file small: only the fields the skill needs, taken from the MCP tool's `inputSchema` or the OpenAPI operation. Never include secrets or real tenant data.
4. **Write `SKILL.md`** containing the §6 block and an operation index: one line per operation with a short description and a link to its reference file. The agent reads a reference file only when it uses that operation.
5. **Verify parity.** For each read operation, compare the `sap` output with the MCP tool's output on the same input. The user runs the writes, approving each confirm dialog. Then remove the MCP server from the plugin's MCP config and its credential setup from `AUTH.md`.
