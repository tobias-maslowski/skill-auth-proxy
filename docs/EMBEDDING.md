# Embedding `sap` in a Consumer Plugin

`skill-auth-proxy` (`sap`) is a standalone, zero-dependency Node.js CLI and Unix Domain Socket (UDS) authentication daemon. Consumer plugins (such as an internal company skill suite) do **not** need users to install `skill-auth-proxy` as a second plugin—instead, vendor the single-file `dist/sap.mjs` bundle directly inside your plugin.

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

Make it executable (`chmod 0755 scripts/sap`). Your plugin's `SKILL.md` files then call:

```bash
"${PLUGIN_ROOT}/scripts/sap" get 'https://api.github.com/user/repos?per_page=10' | jq -e '.[].full_name'
```

*(If your organization standardizes on a global Homebrew/npm/Hardened install of `sap`, skills can simply call `sap get 'https://...' | jq -e ...`.)*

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

Plugins no longer ask users to hand-merge JSON. Ship a **binding fragment** (plugin-owned policy only; it must never contain `secret`, `secrets`, `ttlSeconds`, or provider item references) and let the user run the built-in, human-only `sap setup`, which merges it into their `hosts.json`, asks for the secret mapping using the provider's own fields, shows a full security review, and writes atomically. Plugins must vendor `sap >= 0.6.0` (older bundles reject the `secrets`/`plugins` keys and fail closed).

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

`hints` are display-only text; `providerHints` may only suggest fields a provider marks as `hintable` (for 1Password: `account`); `sap setup` asks the user to accept each suggestion explicitly.

````markdown
## Authentication Setup

This plugin uses `sap` (bundled in `vendor/sap.mjs`, system Node >= 22.14 required) to call APIs without exposing tokens to the agent.

### 1. Install the plugin's bindings (run this yourself, in a terminal; agents cannot)
```bash
./scripts/sap setup "$PLUGIN_DIR/config/sap-fragment.json"
```
Review the shown policy, enter your vault/item when asked, and confirm. Re-run the same command after plugin updates; your item mapping is kept unless the origin or auth changed. Remove with `./scripts/sap setup --remove acme`.

### 2. Bind the vault item to its origin
`sap setup` prints the exact `sap_allowed_origin` value; add it as a custom text field on the item.

### 3. Activate & verify
```bash
./scripts/sap restart
./scripts/sap login acme-github        # OAuth bindings only
./scripts/sap doctor --vault acme-github
./scripts/sap -b acme-github get 'https://api.github.com/user' | jq -e '.login'
```
In the Hardened Profile, run `/usr/local/bin/sap setup ...` instead of the vendored wrapper (the wrapper refuses with `hardened_profile_detected`); it prints the exact `sudo /usr/local/bin/sap install --hardened --user <you> --config ... --expect-base <sha256> --expect-config <sha256>` command that applies the change.
````

---

## 5. Security Boundary Note

- **Standard Profile (`v0.1.x`):** Ensure your consumer plugin is installed in a user-owned, non-workspace-writable directory (outside `$PWD`).
- **Hardened Profile (`v0.5`):** When root-owned `/usr/local/bin/sap` is installed on the host, the wrapper in §2 automatically delegates to it with zero changes to your skills.
