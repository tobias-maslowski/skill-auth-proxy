# Embedding `sap` in a Consumer Plugin

`skill-auth-proxy` (`sap`) is a standalone, zero-dependency Node.js CLI and Unix Domain Socket (UDS) authentication daemon. Consumer plugins (such as an internal company skill suite) do **not** need users to install `skill-auth-proxy` as a second plugin—instead, vendor the single-file `dist/sap.mjs` bundle directly inside your plugin.

---

## 1. Build & Vendor the Single-File Runtime

From `skill-auth-proxy`:

```bash
npm run build
# Emits:
#   dist/sap.mjs         (executable, unminified ESM, zero runtime deps, Node >= 22)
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

# Resolve this wrapper's canonical path (immune to CDPATH and symlinks)
SELF_REAL="$(node -e 'const fs=require("node:fs"); console.log(fs.realpathSync(process.argv[1]))' "$0")"
SCRIPT_DIR="$(dirname -- "$SELF_REAL")"

# 1. Always prefer root-owned Hardened Profile binary if installed (v0.5+)
if [[ -x /usr/local/bin/sap ]]; then
  exec /usr/local/bin/sap "$@"
fi

# 2. Prefer a globally installed sap binary on PATH (never functions/aliases, never inside $PWD, never self)
if global_sap="$(type -P sap 2>/dev/null || true)" && [[ -n "$global_sap" ]]; then
  real_pwd="$(pwd -P)"
  real_pwd_prefix="${real_pwd%/}/"
  global_abs="$(node -e 'const path=require("node:path"); console.log(path.resolve(process.argv[1]))' "$global_sap" 2>/dev/null || true)"
  real_sap="$(node -e 'const fs=require("node:fs"); console.log(fs.realpathSync(process.argv[1]))' "$global_sap" 2>/dev/null || true)"
  if [[ -n "$global_abs" && -n "$real_sap" && "$global_abs" != "$real_pwd_prefix"* && "$real_sap" != "$real_pwd_prefix"* && "$real_sap" != "$SELF_REAL" ]]; then
    exec "$real_sap" "$@"
  fi
fi

# 3. Fall back to this plugin's vendored single-file runtime (anchored to SELF_REAL, never $PWD)
exec "$SCRIPT_DIR/../vendor/sap.mjs" "$@"
```

Make it executable (`chmod 0755 scripts/sap`). Your plugin's `SKILL.md` files then call:

```bash
"${PLUGIN_ROOT}/scripts/sap" get 'https://api.github.com/user/repos?per_page=10' | jq -e '.[].full_name'
```

*(If your organization standardizes on a global Homebrew/npm/Hardened install of `sap`, skills can simply call `sap get 'https://...' | jq -e ...`.)*

---

## 3. Multi-Plugin Coexistence & Version Skew

All `sap` instances on a user's machine share `~/.skill-auth-proxy/proxy.sock` and `~/.config/skill-auth-proxy/hosts.json`.

- **Zero thrashing:** If Plugin A vendors `sap v0.1.3` and Plugin B vendors `sap v0.2.0`, the newer CLI automatically performs a one-way upward upgrade of the daemon (under `proxy.lock`, waiting for in-flight requests/prompts to finish), and the older CLI then silently reuses the newer daemon.
- **Fail-closed safety:** If a daemon uses an incompatible UDS `protocolVersion` or a `hosts.json` contains unknown policy fields from a newer version, `sap` fails closed with structured JSON on `stderr` and `0` bytes on `stdout`.

---

## 4. Consumer `AUTH.md` Template (Share With Your Colleagues)

Include a short `AUTH.md` (or README section) in your consumer plugin so colleagues can safely **merge** your plugin's bindings into their existing `~/.config/skill-auth-proxy/hosts.json` without overwriting personal bindings:

````markdown
## Authentication Setup

This plugin uses `sap` (bundled in `vendor/sap.mjs`, Node >= 22 required) to authenticate API calls via 1Password without exposing tokens to the agent environment.

### 1. Ensure `~/.config/skill-auth-proxy/hosts.json` exists with private permissions
```bash
mkdir -p ~/.config/skill-auth-proxy
chmod 0700 ~/.config/skill-auth-proxy
touch ~/.config/skill-auth-proxy/hosts.json
chmod 0600 ~/.config/skill-auth-proxy/hosts.json
```

### 2. Merge these bindings into `~/.config/skill-auth-proxy/hosts.json`
*(Do NOT overwrite an existing `hosts.json` with `cp`—merge under `providers` and `bindings`, using plugin-namespaced binding IDs and explicit per-binding `secret.account` so work credentials never collide with personal 1Password accounts.)*

```json
{
  "providers": {
    "1password": {}
  },
  "bindings": {
    "acme-github": {
      "origin": "https://api.github.com",
      "secret": {
        "account": "acme.1password.com",
        "vault": "Engineering",
        "itemId": "GitHub-Work-PAT"
      },
      "auth": { "type": "bearer", "field": "token" },
      "policy": {
        "allow": [
          { "methods": ["GET"], "paths": ["/user", "/repos/acme/**"] }
        ],
        "deny": ["/gists/**"]
      }
    }
  }
}
```

### 3. Bind the 1Password item to its origin
In 1Password, add a custom text field on the item:
- **Field name:** `sap_allowed_origin`
- **Value:** `https://api.github.com`

### 4. Verify
```bash
./scripts/sap doctor
./scripts/sap -b acme-github get 'https://api.github.com/user' | jq -e '.login'
```
````

---

## 5. Security Boundary Note

- **Standard Profile (`v0.1.x`):** Ensure your consumer plugin is installed in a user-owned, non-workspace-writable directory (outside `$PWD`).
- **Hardened Profile (`v0.5`):** When root-owned `/usr/local/bin/sap` is installed on the host, the wrapper in §2 automatically delegates to it with zero changes to your skills.
