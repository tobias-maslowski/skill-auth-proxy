# `skill-auth-proxy` (`sap`)

A zero-dependency local auth proxy that lets AI agent skills call authenticated HTTPS APIs **without credentials ever entering the agent's shell, environment, or transcript**.

```bash
sap get 'https://api.github.com/user/repos?per_page=5' | jq -e '.[].full_name'
```

Skills stay plain `SKILL.md` files with real URLs. `sap` sends the request over a private Unix socket to a local daemon. The daemon matches the origin to a binding in `hosts.json`, enforces that binding's policy, and fetches the secret from 1Password after checking the vault item belongs to that origin. It then calls the API and scrubs secrets from the response. On HTTP `>= 300`, stdout stays empty and a JSON error goes to stderr.

## Quickstart

Requires system Node.js `>= 22.14` and 1Password CLI (`op`) in `/opt/homebrew/bin`, `/usr/local/bin`, or `/usr/bin` (version-manager shims are ignored).

```bash
mkdir -p -m 0700 ~/.config/skill-auth-proxy
install -m 0600 hosts.example.json ~/.config/skill-auth-proxy/hosts.json   # then edit bindings + secrets
# On each 1Password item add the custom field: sap_allowed_origin = https://api.github.com
./bin/sap doctor                           # check binaries, permissions, and hosts.json schema
./bin/sap doctor --vault github-personal   # verify 1Password lookup + sap_allowed_origin
./bin/sap get 'https://api.github.com/user' | jq -e .login
```

Supports `bearer`, `basic`, `header`, `oauth` (`sap login [--device | --no-browser] <binding>`), and `cookie` sessions (including multi-step login and TOTP); see [`hosts.example.json`](hosts.example.json).

## Pre-flight, Writes & CSRF

```bash
sap [-b <binding>] ready 'https://api.github.com'   # {"ready":true,...,"state":"warm"|"cold"}; else exit 1 + remediation
```

`ready` checks only the daemon's memory: no vault read, prompt, or network call. Writes with `"confirm": "dialog"` show one macOS dialog (`Deny` · `View Request…` · `Allow`) with the request content; `View Request…` opens the full request in Quick Look. Bindings with `confirmTtlSeconds > 0` add a duration field that defaults to `0` (this request only). The daemon allows 180 s for a decision; the CLI waits up to 330 s per request. A binding's `csrf` block makes the daemon fetch and inject anti-CSRF tokens the agent never sees (errors: `csrf_fetch_failed`, `csrf_token_missing`, `csrf_token_invalid`; check with `sap doctor --probe <binding>`). `policy` limits which requests are sent, not what the credential may do server-side, so map least-privilege credentials.

## Onboard a Plugin

Plugins bundle `sap` as a single file (`dist/sap.mjs`) and ship a binding fragment installed via `sap setup` (with `--overlay` for user policy tweaks and `--dialog` for native macOS approval), so users don't install `sap` separately. To migrate a plugin, ask your agent:

> Follow https://github.com/tobias-maslowski/skill-auth-proxy/blob/main/docs/EMBEDDING.md to onboard this plugin to sap.

## Status & Platforms

Pre-1.0 (`0.x`): macOS with 1Password is the primary tested setup. Native confirmation/setup dialogs and the Hardened Profile (LaunchAgent + Seatbelt) are macOS-only; the Standard Profile runs on Linux as well.

## Docs

- [`docs/EMBEDDING.md`](docs/EMBEDDING.md): onboarding checklist, vendoring, binding fragments, `sap setup`, user policy overlays (`sap setup --overlay`), dialog apply (`sap setup --dialog`), replacing MCP servers
- [`docs/SECURITY.md`](docs/SECURITY.md): threat model, security controls, Hardened Profile (`sap install --hardened`); report vulnerabilities via [`SECURITY.md`](SECURITY.md)
- [`docs/adr/`](docs/adr/): design decisions
- [`skills/example-github/SKILL.md`](skills/example-github/SKILL.md): example skill

## Development

```bash
npm test             # adversarial test suite (zero deps)
npm run build        # dist/sap.mjs + dist/sap.mjs.sha256 (run npm install first for esbuild)
npm run test:bundle  # suite against the bundle
```

Licensed under the [MIT License](LICENSE).
