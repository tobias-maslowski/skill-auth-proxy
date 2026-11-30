# ADR 0008: Hardened Profile Installer, OS Sandbox Templates, & Declarative Cookie Sessions

- **Status:** Accepted (Implemented in `v0.5.0`)
- **Date:** 2026-11-28
- **Builds On:** `ADR-0001` (UDS & Host-Pinned Auth), `ADR-0002` (Host-Direct Routing), `ADR-0003` (Pluggable Secret Providers), `ADR-0004` (Embeddable Single-File Distribution), `ADR-0005` (Write Confirmation & Vault Diagnostics), `ADR-0006` (GraphQL Policy & Trusted Documents), `ADR-0007` (OAuth 2.1 + PKCE & Device Grant)

## Context and Problem Statement
Through `v0.4.0`, `skill-auth-proxy` (`sap`) enforces Unix Domain Socket (UDS) transport, Construct-Don't-Filter RFC 3986 path building, unconditional vault-carried origin binding (`sap_allowed_origin` / `urls[]`), out-of-band macOS write confirmation (`ADR-0005`), GraphQL AST policy (`ADR-0006`), human-initiated OAuth 2.1 (`ADR-0007`), and multi-encoding response byte scrubbing. Two roadmap milestones remain to complete the `v0.5` security and compatibility architecture:

1. **Tier-2 (`T2`) Same-UID Prompt-Injection Resistance (Hardened Profile):**
   In the Standard Profile (`v0.1`–`v0.4`), `sap` code, `~/.config/skill-auth-proxy/hosts.json`, and Homebrew binaries (`/opt/homebrew/bin`) are owned by the user UID. An unconfined same-UID shell—or a weakly sandboxed agent—can edit `hosts.json` policies, replace user-owned scripts, signal the daemon (`SIGTERM`), redirect `SKILL_AUTH_PROXY_SOCK`, read `~/.skill-auth-proxy/login.token`, or invoke `op` directly. Achieving hard `T2` containment on macOS requires:
   - Root-owned (`uid === 0`, non-group/world-writable) runtime code (`/usr/local/lib/skill-auth-proxy`), CLI entrypoint (`/usr/local/bin/sap`), and configuration (`/usr/local/etc/skill-auth-proxy/hosts.json`).
   - Strict `uid === 0` (`strictRoot: true`) verification across `node`, secret-provider binaries (`op`), `osascript`, daemon entrypoint, and `hosts.json`.
   - A `root:wheel` `/Library/LaunchAgents` service running the daemon *outside* the agent's sandbox inside the target console user's `gui/<uid>` Aqua session (required on macOS so 1Password Desktop App biometric IPC and `osascript` confirmation dialogs work, since XNU Seatbelt sandboxes are irrevocably inherited by child processes and `root` cannot attach to a user's 1Password Desktop IPC).
   - An empirically verified macOS XNU Seatbelt (`.sb`) profile for coding agents whose **sole** network egress is `connect()` to `~/.skill-auth-proxy/proxy.sock` while blocking reads of `login.token`/`audit.jsonl`/`hosts.json`/Keychains/1Password data, writes outside `$PWD`, AppleEvents, 1Password Mach XPC lookups, signaling outside the sandbox, and copying or executing `op`/`launchctl`/`security`/`osascript`.

2. **Declarative Cookie-Jar Sessions & Bounded Same-Origin Redirects:**
   Legacy internal web applications and enterprise portals (e.g., self-hosted wikis, Jenkins, Grafana, Rails/Django/Spring internal tools) authenticate by posting credentials to a session endpoint that issues `Set-Cookie` headers (often on a `302`/`303` redirect) rather than accepting `Authorization` headers, and legitimately redirect paths within the same origin (`301`/`302`/`303`/`307`/`308`). Today, `sap` has no cookie-session auth type (`Cookie` is an immutable forbidden request header and `Set-Cookie*` is stripped) and unconditionally stops on every `3xx` (`redirect: "manual"`). Supporting legacy endpoints safely requires a host-only in-memory cookie jar strictly partitioned by `(bindingId, origin)`, declarative login execution with vault-origin verification and login-response token/cookie scrubbing, and an opt-in, bounded same-origin redirect follower that re-validates every hop through the full RFC 3986 segment and policy engine.

## Decision Drivers
* **Security (Fail-Closed by Default):** Zero privilege-escalation, symlink/TOCTOU, or plist/SBPL injection vectors in `sap install --hardened`; strict `uid === 0` binary/script/config verification in `--hardened` mode with zero environment-variable backdoors; empirically verified XNU Seatbelt rules; host-only `(bindingId, origin)` cookie isolation with strict `Secure`, `Domain`, `Path`, size, count, and TTL bounds; zero raw cookie or login-token leakage to stdout, stderr, headers, or logs; and full RFC 3986 + `policy` re-evaluation on every redirect hop.
* **Lightweight:** 100% Node `>= 22.14` built-ins at runtime (`node:*` + global `fetch`), zero npm runtime dependencies, static top-level imports bundling cleanly into unminified `dist/sap.mjs`.
* **Convenience & CI Testability:** Seamless `SAP_PROTOCOL_VERSION = 1` backwards compatibility with `v0.1`–`v0.4` configs and embedded consumer-plugin wrappers (`docs/EMBEDDING.md`); `--dry-run` and `--prefix` support plus dependency-injected `expectedRootUid` in internal JS APIs so 100% of unit and integration tests run in non-root CI without weakening CLI runtime checks.

---

## Decision Outcome — Part A: Hardened Profile Installer & Runtime Mode

### A.1 Filesystem Layout, Ownership Invariants, & `hardened.json` Marker
For a configured `--prefix` (default `"/usr/local"`, resolved canonical absolute path) and `--plist-dir` (default `"/Library/LaunchAgents"` on macOS):

| Path | Type | Owner | Mode | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `<prefix>/lib/skill-auth-proxy/` | Directory | `0:0` (`root:wheel`) | `0755` | Immutable runtime installation root |
| `<prefix>/lib/skill-auth-proxy/sap.mjs` *(or `bin/sap` + `src/**` + `package.json` when installed from unbundled source)* | File(s) | `0:0` | `0755` (`0644` for lib `.mjs`/`.json`) | Hardened CLI & daemon entrypoint with shebang rewritten to `#!<resolvedRootNodeBin>\n` (never `/usr/bin/env`) |
| `<prefix>/lib/skill-auth-proxy/hardened.json` | File | `0:0` | `0644` | Immutable marker pinning `{ hardened: true, version, prefix, configPath, socketPath, targetUser, targetUid, nodeBin, plistPath, label }` |
| `<prefix>/bin/sap` | Symlink | `0:0` (`lchown`) | symlink | Relative symlink `-> ../lib/skill-auth-proxy/sap.mjs` (or `../lib/skill-auth-proxy/bin/sap`), compatible with `docs/EMBEDDING.md` §2 |
| `<prefix>/etc/skill-auth-proxy/` | Directory | `0:0` | `0755` | Root-owned configuration directory |
| `<prefix>/etc/skill-auth-proxy/hosts.json` | File | `0:0` | `0644` | Root-owned policy & vault-coordinate config (readable by `gui/<uid>` LaunchAgent; contains zero plaintext secrets; unreadable inside Seatbelt) |
| `<prefix>/etc/skill-auth-proxy/agent-sandbox.sb` | File | `0:0` | `0644` | Parameterized (`-D WORKSPACE_DIR=...`) macOS Seatbelt profile for wrapping coding agents |
| `<plistDir>/com.skill-auth-proxy.daemon.plist` | File | `0:0` | `0644` | Root-owned macOS LaunchAgent definition loaded into `gui/<targetUid>` (`LimitLoadToSessionType = Aqua`) |
| `<targetHome>/.skill-auth-proxy/` | Directory | `<targetUid>:<targetGid>` | `0700` | Per-user UDS runtime dir (`proxy.sock`, `login.token`, `audit.jsonl`, `daemon.err.log`, `proxy.lock`) |

* **Why `/Library/LaunchAgents` + `0644 root:wheel` `hosts.json`:**
  1. On macOS, 1Password Desktop App biometric IPC (`op`) and `/usr/bin/osascript` Aqua write-confirmation dialogs (`ADR-0005`) require executing as the logged-in console user inside `gui/<uid>`. `launchd` runs `/Library/LaunchAgents/*.plist` as `<uid>` (and normal macOS users are in `staff` `gid 20` / `admin` `gid 80`, **not** `wheel` `gid 0`, so `0640 root:wheel` or `0600 root:wheel` would fail with `EACCES`).
  2. `hosts.json` contains **zero secret values**—only vault item references and origin/path policies—and `(mode & 0o022) === 0` with `uid === 0` prevents any non-root user or process from modifying or replacing it, while `agent-sandbox.sb` explicitly denies `(file-read* (literal "<prefix>/etc/skill-auth-proxy/hosts.json"))` so sandboxed agents cannot even inspect vault coordinates.
  3. Because macOS Seatbelt sandboxes are irrevocably inherited across `fork()`/`exec()`, a Seatbelt-sandboxed agent **cannot** self-spawn an unsandboxed daemon. Running the daemon continuously via `/Library/LaunchAgents` outside the agent's sandbox ensures `proxy.sock` is always warm while keeping secrets in an isolated, unsandboxed `env -i --disable-sigusr1` process that the sandboxed agent cannot signal (`EPERM`).

### A.2 CLI Grammar & `sap install --hardened` / `sap uninstall --hardened` (`src/cli/install.mjs`, `bin/sap`)
* **Syntax:**
  ```text
  sap install --hardened [--config <path>] [--prefix <absPath>] [--plist-dir <absPath>] [--seatbelt-out <path>] [--user <username>] [--dry-run]
  sap uninstall --hardened [--prefix <absPath>] [--plist-dir <absPath>] [--user <username>] [--purge-config] [--dry-run]
  ```
* **CLI Argument Validation (`exit 2` + structured JSON on `stderr`, `0` stdout bytes on error):**
  - `sap install` and `sap uninstall` **require** `--hardened` (`invalid_argument` if omitted).
  - Reject `-b`/`--binding`, `--socket`, duplicate flags, empty option values, unknown flags, and positional arguments.
  - `--prefix` and `--plist-dir` must be absolute paths without `\0`, control chars (`CONTROL_RE`), `"`, or `\`, and must not equal `/`.
* **Privilege & Platform Rules:**
  - **Live mode (`!dryRun`):**
    1. Requires `platform === 'darwin'` (`exit 1`, `unsupported_platform` on non-macOS, since LaunchAgents and Seatbelt are macOS kernel facilities; `--dry-run` works on all platforms so developers/CI can generate and inspect plans).
    2. Requires `os.userInfo().uid === 0` (`exit 1`, `root_required`, remediation: `"Run: sudo sap install --hardened ..."`). There is **no** CLI flag or environment variable to bypass `uid === 0` (`expectedRootUid` is strictly an internal JS parameter on `installHardened()` / `uninstallHardened()` for non-root unit/integration tests).
* **Target Console User Resolution (`resolveTargetUser`):**
  Running under `sudo` sets `os.userInfo()` to `root` (`/var/root`). To avoid generating a broken `/var/root` LaunchAgent:
  1. If `--user <username>` is passed: validate `/^[A-Za-z_][A-Za-z0-9._-]{0,63}$/` and `username !== 'root'`; look up `{ uid, gid, homedir }` via OS directory services (`/usr/bin/id` + `/usr/bin/dscl . -read /Users/<username> NFSHomeDirectory` on macOS, `getent passwd` fallback on Linux, spawned with `env: {}` via verified `/usr/bin` binaries—never trusting `$HOME`). Require `uid > 0`.
  2. Else if `currentUid() === 0`: read `process.env.SUDO_USER` / `process.env.SUDO_UID`; if absent or `'root'`/`'0'`, fail closed (`exit 2`, `user_required`, `"Pass --user <username> when running as root without sudo"`). Look up `SUDO_USER` via OS directory services and verify the OS-reported `uid` equals `Number(SUDO_UID)` (when `SUDO_UID` is set).
  3. Else (`--dry-run` as non-root without `--user`): use `os.userInfo()`.
  4. Validate `homedir` is absolute, canonical (`!CONTROL_RE.test(homedir)`), and `Buffer.byteLength(path.join(homedir, '.skill-auth-proxy', 'proxy.sock')) <= 103`.
* **Fail-Closed Preflight Checks:**
  1. **Config Source Resolution & Schema Validation:**
     - Resolve source config in order: explicit `--config <path>` $\rightarrow$ existing `<prefix>/etc/skill-auth-proxy/hosts.json` (idempotent upgrade) $\rightarrow$ `<targetHome>/.config/skill-auth-proxy/hosts.json`. If none exists, fail closed (`exit 1`, `config_missing`, `"Pass --config <path/to/hosts.json>"`).
     - Open source config with `O_RDONLY | O_NOFOLLOW`, verify `fstatSync(fd).isFile()`, parse UTF-8 JSON, and validate via `validateHostsConfig()` before writing anything.
  2. **Root-Owned Binary Verification (`strictRoot: true`):**
     - Resolve `node` strictly from `['/usr/local/bin', '/usr/bin']` with `{ strictRoot: true }` (rejecting user-owned `/opt/homebrew/bin/node` and dynamic-library Cellar paths) and verify `isNodeVersionSupported()` (`>= 22.14.0 < 23.0.0 || >= 23.7.0`).
     - Run `provider.doctorCheck(cfg, { strictRoot: true, requiresWrite })` for every configured provider in `hosts.json` (e.g., requiring `0755 root:wheel` `/usr/local/bin/op` from 1Password's `.pkg` installer rather than user-writable `/opt/homebrew/bin/op`, and `op >= 2.23.0` if any OAuth binding is present).
     - If any binding uses `confirm: "dialog"`, verify `/usr/bin/osascript` (`strictRoot: true`).
     - *(In `--dry-run` mode, missing root-owned binaries on a developer/CI machine do not abort plan generation; they are recorded in `warnings[]` and `preflight` while invalid `hosts.json` or unsafe paths still fail closed.)*
* **Atomic, Symlink/TOCTOU-Safe Installation Procedure:**
  1. **Ancestor Hygiene:** Walk existing ancestors of `<prefix>`, `<plistDir>`, and optional `--seatbelt-out` up to `/`: fail closed if any ancestor is a symlink (except macOS `uid === 0` OS symlinks `/tmp`, `/var`, `/etc`) or a world-writable non-sticky directory (`(mode & 0o002) !== 0 && (mode & 0o1000) === 0`).
  2. **Root-Owned Directories (`ensureRootDir`):** Create `<prefix>`, `<prefix>/bin`, `<prefix>/lib`, `<prefix>/lib/skill-auth-proxy`, `<prefix>/etc`, `<prefix>/etc/skill-auth-proxy`, and `<plistDir>` step-by-step (`mode: 0o755`), verifying `lstatSync(dir)` is a real directory (`!isSymbolicLink()`), setting `chownSync(dir, expectedRootUid, 0)` (when running as root) and `chmodSync(dir, 0o755)`.
  3. **Atomic File Writes (`atomicWriteRootFile`):** Never write directly to destination paths (preventing symlink-clobber and partial-read races). In the destination's already-verified root-owned directory:
     - Verify `lstatSync(dest)` (if present) is not a directory.
     - Open `<dest>.tmp.<pid>.<randomHex>` with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, write bytes, `fchmodSync(fd, mode)`, `fchownSync(fd, expectedRootUid, 0)` (when root), `fsyncSync(fd)`, `closeSync(fd)`, and `renameSync(tmpPath, dest)` (POSIX `rename(2)` atomically replaces any preexisting file or symlink at `dest` without following it).
  4. **Shebang Pinning:** When writing `<prefix>/lib/skill-auth-proxy/sap.mjs` (bundled mode) or `<prefix>/lib/skill-auth-proxy/bin/sap` (unbundled source mode, copying `src/**` and minimal `package.json` cleanly), replace byte-0 `#!/usr/bin/env node\n` with `#!${resolvedNodeBin}\n` so direct invocations of `<prefix>/bin/sap` never consult `/usr/bin/env` or caller `$PATH`.
  5. **Atomic `<prefix>/bin/sap` Symlink:** Create `<prefix>/bin/.sap.tmp.<pid>.<hex>` symlink pointing to `../lib/skill-auth-proxy/sap.mjs` (or `../lib/skill-auth-proxy/bin/sap`), call `fs.lchownSync(tmpLink, expectedRootUid, 0)` (when root), and `fs.renameSync(tmpLink, '<prefix>/bin/sap')`.
  6. **User Runtime Dir Preparation:** If `<targetHome>/.skill-auth-proxy` does not exist, create it (`0700`, `O_NOFOLLOW`/`lstatSync` verified, `chownSync` to `targetUid:targetGid`). If it already exists, verify via `lstatSync` that it is a non-symlink directory owned by `targetUid` with mode `0700` (never blindly `chown`ing an untrusted symlink!).
  7. **`launchctl` Activation:** On macOS (`!dryRun`), check `launchctl print gui/<targetUid>`: if active, run `launchctl bootout gui/<targetUid> <plistPath>` (best-effort), `launchctl bootstrap gui/<targetUid> <plistPath>`, and `launchctl kickstart -k gui/<targetUid>/com.skill-auth-proxy.daemon`, then poll `probeHealth(targetSocketPath)` up to 5s to confirm `health.ok === true && health.hardened === true`. If `gui/<targetUid>` is not logged in, return `launchdStatus: "installed_pending_login"`.
  8. **Structured Output:** Emit JSON summary to `stdout` (`exit 0`): `{ ok: true, dryRun, prefix, targetUser, targetUid, paths, launchdStatus, ...(dryRun ? { plistXml, seatbeltProfile, warnings } : {}) }`.

### A.3 Hardened Runtime Verification & Symlink-Parent Fix (`runtime.mjs`, `daemon.mjs`, `router.mjs`)
1. **Fix Search-Directory & Symlink Target Parent-Directory Checks in `resolveSystemBinary()` (`src/shared/runtime.mjs`):**
   Tighten `resolveSystemBinary(name, { dirs = SYSTEM_BIN_DIRS, strictRoot = false, expectedRootUid = 0 })` (and `isTrustedModeAndOwner(st, { myUid, myGid, strictRoot, expectedRootUid = 0 })` checking `st.uid === expectedRootUid && (st.mode & 0o022) === 0` when `strictRoot` is true):
   - For each `dir` in `dirs`: verify `const dirLinkStat = fs.lstatSync(dir)` (if symlink, require trusted owner) and `const realDirStat = fs.lstatSync(fs.realpathSync(dir))` (`realDirStat.isDirectory() && isTrustedModeAndOwner(realDirStat, opts)`).
   - For `candidate = path.join(dir, name)`: check `const linkStat = fs.lstatSync(candidate)`: if `linkStat.isSymbolicLink()`, require `strictRoot ? linkStat.uid === expectedRootUid : (linkStat.uid === 0 || linkStat.uid === info.uid)`.
   - Resolve `const realPath = fs.realpathSync(candidate)` and require **both** `fs.lstatSync(realPath)` (`isFile() && (mode & 0o111) !== 0 && isTrustedModeAndOwner`) **and** `fs.lstatSync(path.dirname(realPath))` (`isDirectory() && isTrustedModeAndOwner`), closing symlink-into-writable-parent TOCTOU bypasses.
2. **`verifyHardenedConfigFile(configPath, { expectedRootUid = 0 })` (`src/shared/runtime.mjs`):**
   - Check parent directory `path.dirname(path.resolve(configPath))` and ancestors: immediate config directory must be a non-symlink directory (`realpathSync(dir) === dir` modulo macOS OS root symlinks `/tmp -> /private/tmp`, `/var -> /private/var`, `/etc -> /private/etc`) with `st.uid === expectedRootUid && (st.mode & 0o022) === 0`; no ancestor may be a non-OS symlink or world-writable non-sticky directory.
   - Open `configPath` with `fs.openSync(resolved, O_RDONLY | O_NOFOLLOW)` (atomic symlink rejection), inspect `const st = fs.fstatSync(fd)`: require `st.isFile()`, `st.uid === expectedRootUid`, `(st.mode & 0o022) === 0`, and `(st.mode & 0o111) === 0` (`0644`/`0640`/`0600` accepted; group/world-writable or executable rejected), read raw bytes from `fd`, and close `fd`.
   - `loadRouterConfig(configPath, { verifyPermissions = true, hardened = false, expectedRootUid = 0, providers })` uses `verifyHardenedConfigFile` when `hardened === true` (reading bytes directly from the verified `fd`) and `verifyPrivateFile` when `hardened === false`.
3. **Exact Hardened Daemon Startup Sequence (`sap __serve --hardened` in `src/proxy/daemon.mjs`):**
   - Extend `parseServeArgs(argv)` to accept `--hardened` (boolean, default `false`) and `--target-uid <uid>` (positive integer `1..2147483647`, default `null`), rejecting duplicates and invalid values.
   - `runProxyDaemon(argv, { expectedRootUid = 0 })` executes in this exact fail-closed order:
     1. **Environment Allowlist Gate:** Check `findUnexpectedEnvKeys(process.env)` (`exit 78` on any unexpected variable).
     2. **Argument Parse & Multi-User LaunchAgent Guard:** Parse `argv`. If `targetUid !== null && currentUid() !== targetUid` (e.g., another console user `bob` logs into macOS while `/Library/LaunchAgents/com.skill-auth-proxy.daemon.plist` was provisioned for `alice`), immediately `process.exit(0)` without touching `alice`'s directories or sockets (paired with `KeepAlive: { SuccessfulExit: false }` in the plist so `launchd` does not respawn in `bob`'s session!).
     3. **Strict-Root Binary & Script Self-Verification (`hardened === true`):** Verify `process.execPath` (`verifyTrustedExecutablePath`) and `process.argv[1]` (`verifyTrustedScriptPath`) with `{ strictRoot: true, expectedRootUid }`.
     4. **Config Load & Server Construction (Before Touching Socket/Lock):** Call `const state = loadRouterConfig(configPath, { hardened, expectedRootUid })` and `proxy = createProxyServer({ state, auditLogPath, strictRoot: hardened, hardened, idleTimeoutMs: hardened ? 0 : undefined, onIdle: hardened ? null : shutdown })` so an invalid/tampered `hosts.json` aborts (`exit 1`) before touching `proxy.lock` or `socketPath`.
     5. **Runtime Dir & `daemon.err.log` Setup (`hardened === true`):** Call `validateSocketPath(socketPath, { createParent: true })` (`0700` dir owned by `currentUid()`, no symlinks), open `<runtimeDir>/daemon.err.log` via `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW` (`0o600`), verify `errStat.isFile() && errStat.uid === currentUid()`, enforce `0o600` mode, truncate if `> 1 MiB`, and route hardened daemon error/warning output to it (avoiding `launchd` `StandardErrorPath` symlink races).
     6. **Locked Stale-Socket Recovery & `proxy.listen(socketPath)`:** When `hardened === true`, acquire `<runtimeDir>/proxy.lock` (`acquireLock`): probe `GET /__health` on `socketPath` (if already live with `ok: true`, release lock and `process.exit(0)`); if `socketPath` exists (`lstatSync(socketPath).isSocket()`) and `/__health` fails, `unlinkSync(socketPath)` (recovering cleanly after power loss / `SIGKILL`), call `await proxy.listen(socketPath)` (`0600` socket + `0600` `login.token`), and release `proxy.lock` in `finally`.
        - `GET /__health` advertises `hardened: true` (`false` in Standard Profile).
        - Process-exit `idleTimeoutMs` is `0` in `--hardened` mode so `proxy.sock` stays warm for Seatbelt clients, while the 60s `evictTimer` remains active so `positiveCache`, `retiredSecrets`, `approvalCache`, OAuth sessions, and cookie jars still purge strictly at `secretTtlSeconds`.
4. **Hardened CLI Detection, Unbundled Resolution, & Corrupt-Marker Fail-Closed (`bin/sap`):**
   - Resolve `selfRealPath = fs.realpathSync(fileURLToPath(import.meta.url))` and compute candidate `<installRoot>`:
     - Bundled (`IS_BUNDLED === true` or `path.basename(selfRealPath) === 'sap.mjs'`): `installRoot = path.dirname(selfRealPath)`.
     - Unbundled source (`path.basename(path.dirname(selfRealPath)) === 'bin'`): `installRoot = path.dirname(path.dirname(selfRealPath))`.
   - Probe `markerPath = path.join(installRoot, 'hardened.json')` via `fs.lstatSync(markerPath)`:
     - **Only** when `lstatSync` throws `ENOENT` does `bin/sap` run in Standard Profile.
     - If `markerPath` exists (`!ENOENT`), validate it via `verifyHardenedConfigFile(markerPath, { expectedRootUid })` and parse/validate its JSON schema (`hardened === true`, canonical `prefix`, `configPath`, `targetUid`, etc.). **Any permission, symlink, ownership, read, or JSON/schema error MUST fail closed immediately** (`exit 1`, `0` stdout bytes, `stderr` JSON `{"error": "corrupt_hardened_install", ...}`)—**never** silently downgrading to Standard Profile!
   - When `hardenedMeta` is active:
     - **Unconditionally ignore `process.env.SKILL_AUTH_PROXY_SOCK`** (`ADR-0001` §1).
     - Default `configPath` to `hardenedMeta.configPath` and `socketPath` to `hardenedMeta.socketPath || defaultPaths().socketPath` (derived strictly from `os.userInfo().homedir`).
     - **Reject runtime `--socket` CLI overrides** (`exit 2`, `hardened_socket_override_forbidden`, `"--socket override is forbidden in Hardened Profile"`), preventing a prompt-injected agent from pointing `/usr/local/bin/sap` at a rogue mock socket inside `$PWD`.

### A.4 LaunchAgent Plist, `/usr/bin/env -i` Isolation, `__CF_USER_TEXT_ENCODING`, & Lifecycle Commands
* **Generated `/Library/LaunchAgents/com.skill-auth-proxy.daemon.plist`:**
  Because `launchd` loads `/Library/LaunchAgents` across console users and injects `gui/<uid>` session variables (`PATH`, `XPC_FLAGS`, `XPC_SERVICE_NAME`, `SSH_AUTH_SOCK`, plus any `launchctl setenv` variables such as `NODE_OPTIONS` or `OPENSSL_CONF`) into child processes, the plist scopes loading to `Aqua`, uses `KeepAlive: { SuccessfulExit: false }` (restarting crashes/`SIGKILL` automatically while letting non-target console users exit `0` cleanly via `--target-uid` without respawning), and invokes SIP-protected `/usr/bin/env -i` **before** `node`:
  ```xml
  <?xml version="1.0" encoding="UTF-8"?>
  <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
  <plist version="1.0">
  <dict>
    <key>Label</key>
    <string>com.skill-auth-proxy.daemon</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>ProgramArguments</key>
    <array>
      <string>/usr/bin/env</string>
      <string>-i</string>
      <string>HOME=/Users/alice</string>
      <string>USER=alice</string>
      <string>LOGNAME=alice</string>
      <string>TMPDIR=/tmp</string>
      <string>LANG=en_US.UTF-8</string>
      <string>/usr/local/bin/node</string>
      <string>--disable-sigusr1</string>
      <string>/usr/local/lib/skill-auth-proxy/sap.mjs</string>
      <string>__serve</string>
      <string>--hardened</string>
      <string>--target-uid</string>
      <string>501</string>
      <string>--socket</string>
      <string>/Users/alice/.skill-auth-proxy/proxy.sock</string>
      <string>--config</string>
      <string>/usr/local/etc/skill-auth-proxy/hosts.json</string>
      <string>--audit-log</string>
      <string>/Users/alice/.skill-auth-proxy/audit.jsonl</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
      <key>SuccessfulExit</key>
      <false/>
    </dict>
  </dict>
  </plist>
  ```
  - Note: `TMPDIR=/tmp` is passed to `node` at boot (always extant), while `buildCleanEnv()` inside `daemon.mjs` dynamically resolves `/usr/bin/getconf DARWIN_USER_TEMP_DIR` (`0700`, `uid`-verified) whenever spawning `op` or `osascript`. Every XML value is escaped via `escapePlistXml()` and rejected if containing XML-illegal control characters.
* **Bounded `__CF_USER_TEXT_ENCODING` Allowance (`src/shared/runtime.mjs`):**
  - On macOS (`platform === 'darwin'` only), CoreFoundation / `launchd` may inject `__CF_USER_TEXT_ENCODING` (`0x<uid_hex>:<region>:<encoding>`, e.g., `0x1F5:0x0:0x0` or `0x1F5:0:0`).
  - Tighten `CF_ENCODING_RE` in `src/shared/runtime.mjs` from unbounded `+` to bounded `/^0x[0-9A-Fa-f]{1,8}:(?:0x[0-9A-Fa-f]{1,8}|\d{1,10}):(?:0x[0-9A-Fa-f]{1,8}|\d{1,10})$/` (max 34 ASCII chars; zero paths, flags, or shell metacharacters) and allow `platform` injection in `findUnexpectedEnvKeys(env, { platform })` for cross-platform unit tests. Any malformed/oversized `__CF_USER_TEXT_ENCODING`, non-`darwin` platform, or any other extra env key (`XPC_*`, `PATH`, `NODE_OPTIONS`, etc.) causes immediate exit `78` (`unsafe_environment`).
* **`ensureProxy()`, `sap stop`, & `sap restart` Under Hardened / `launchd` / `EPERM`:**
  1. **`ensureProxy()` (`src/cli/ensure-proxy.mjs`):**
     - If `existing?.ok && existing.hardened === true` and `compat.action === 'upgrade'` (same `protocolVersion`): **return `existing` immediately** without acquiring `proxy.lock` or sending `SIGTERM`. A user-owned or plugin-vendored CLI must **never** terminate and downgrade a hardened daemon (`sudo sap install --hardened` is the sole upgrade path).
     - If no daemon is running and either `hardenedMode === true` or `acquireLock` fails with `EPERM`/`EACCES` (e.g., inside Seatbelt when the LaunchAgent was unloaded): throw structured `hardened_daemon_not_running` with remediation `"Start the LaunchAgent outside the sandbox: launchctl kickstart -k gui/$(id -u)/com.skill-auth-proxy.daemon"`.
  2. **`sap stop` (`bin/sap`):**
     - If `health?.hardened === true` or `process.kill(health.pid, 'SIGTERM')` throws `EPERM`: fail closed (`exit 1`, `0` stdout bytes) with `{"error": "hardened_daemon_managed", "reason": "Hardened daemon is managed by launchd and cannot be stopped via sap stop", "remediation": "Run: sudo sap uninstall --hardened"}`.
  3. **`sap restart` (`bin/sap`):**
     - If `health?.hardened === true` on `darwin`: execute `/bin/launchctl kickstart -k gui/<currentUid()>/com.skill-auth-proxy.daemon` (resolved via `resolveSystemBinary('launchctl', { dirs: ['/bin'], strictRoot: true })`; note `kickstart -k` terminates and restarts the service regardless of `SuccessfulExit: false`) and poll `probeHealth(socketPath)` up to 5s. If `launchctl` fails (e.g., `EPERM` inside Seatbelt) or `SIGTERM` throws `EPERM`, fail closed (`exit 1`, `0` stdout bytes) with `hardened_daemon_managed` and actionable remediation.

### A.5 Empirically Verified macOS Seatbelt (`.sb`) Agent Sandbox Profile
`generateSeatbeltProfile({ socketPath, runtimeDir, userHome, prefix })` emits `<prefix>/etc/skill-auth-proxy/agent-sandbox.sb` (invoked via `/usr/bin/sandbox-exec -f /usr/local/etc/skill-auth-proxy/agent-sandbox.sb -D WORKSPACE_DIR="$(pwd -P)" <agent-cmd>`):

```scheme
(version 1)
(allow default)

;; 1. Network egress lockdown: ONLY UDS connect() to proxy.sock is permitted.
;;    (system-socket remains allowed so Node/libuv event-loop socketpairs work.)
(deny network-inbound)
(deny network-outbound)
(deny network-bind)
(allow network-outbound (remote unix-socket (path-literal "/Users/alice/.skill-auth-proxy/proxy.sock")))

;; 2. Signal, AppleEvent, & 1Password Mach XPC isolation:
;;    - Block signaling processes outside this sandbox (including same-UID LaunchAgent).
;;    - Block OSAKit / JXA / AppleEvents GUI scripting bypasses without /usr/bin/osascript.
;;    - Block Mach XPC lookups to 1Password Desktop / Browser Helper services.
(deny signal)
(allow signal (target same-sandbox))
(deny appleevent-send)
(deny mach-lookup
  (global-name-prefix "2BUA8C4S2C.com.1password")
  (global-name-prefix "com.1password"))

;; 3. Filesystem write containment: restrict writes to WORKSPACE_DIR and temp dirs only.
(deny file-write*)
(allow file-write* (subpath (param "WORKSPACE_DIR")))
(allow file-write* (subpath "/private/tmp"))
(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (literal "/dev/tty"))

;; 4. Explicit last-match-wins denials (enforced even if WORKSPACE_DIR is overly broad):
;;    - Allow stat/lstat/realpath metadata on ~/.skill-auth-proxy so bin/sap can verify 0700 mode,
;;      while blocking file-read-data (login.token, audit.jsonl, daemon.err.log, readdir) and all writes.
(deny file-read-data (subpath "/Users/alice/.skill-auth-proxy"))
(deny file-write* (subpath "/Users/alice/.skill-auth-proxy"))
(allow file-read-metadata (subpath "/Users/alice/.skill-auth-proxy"))

;;    - Hide hosts.json vault coordinates and protect sap configs, LaunchAgents, Keychains, & 1Password data.
(deny file-read* (subpath "/Users/alice/.config/skill-auth-proxy"))
(deny file-write* (subpath "/Users/alice/.config/skill-auth-proxy"))
(deny file-read* (literal "/usr/local/etc/skill-auth-proxy/hosts.json"))
(deny file-write* (subpath "/usr/local/etc/skill-auth-proxy"))
(deny file-write* (subpath "/usr/local/lib/skill-auth-proxy"))
(deny file-write* (subpath "/Users/alice/Library/LaunchAgents"))
(deny file-read*
  (subpath "/Users/alice/Library/Keychains")
  (subpath "/Users/alice/Library/Application Support/1Password")
  (subpath "/Users/alice/Library/Group Containers/2BUA8C4S2C.com.1password")
  (subpath "/Users/alice/.config/op"))
(deny file-write*
  (subpath "/Users/alice/Library/Keychains")
  (subpath "/Users/alice/Library/Application Support/1Password")
  (subpath "/Users/alice/Library/Group Containers/2BUA8C4S2C.com.1password")
  (subpath "/Users/alice/.config/op"))

;; 5. Defense in depth: block both reading (preventing copy-to-/private/tmp-and-exec) and
;;    direct execution of secret providers, keychain CLI, launchctl, and osascript.
;;    Seatbelt matches the symlink-resolved path, so install-time resolved targets and
;;    version-stable install roots are denied alongside the well-known paths.
(deny file-read-data
  (literal "/opt/homebrew/bin/op")
  (literal "/usr/local/bin/op")
  (literal "/usr/bin/op")
  (literal "/bin/launchctl")
  (literal "/usr/bin/security")
  (literal "/usr/bin/osascript")
  (subpath "/opt/homebrew/Caskroom/1password-cli")
  (subpath "/usr/local/Caskroom/1password-cli")
  ;; + one (literal "<realpath>") per resolveSeatbeltDenyTargets() entry
  )
(deny process-exec
  ;; identical filter list
  )
```
* **Two Layers Against Secret-Provider Access:**
  1. **Resource boundary (primary):** the `mach-lookup` deny on the 1Password XPC services and the `file-read*`/`file-write*` denies on the Keychain and 1Password data/config directories cut `op` off from the desktop app, whatever path or copy it runs from. Test 11 proves this empirically by copying the real `op` binary into `WORKSPACE_DIR` and running `account list` with an attacker-chosen `--config` and `TMPDIR=/private/tmp`: it MUST see 0 accounts. Removing the `mach-lookup` deny alone makes this probe fail.
  2. **Binary denylist (defense in depth):** XNU Seatbelt evaluates file rules against the vnode's resolved path, so a `(literal ...)` on a symlink never matches. Homebrew's `/opt/homebrew/bin/op` (and Intel `/usr/local/bin/op`) are symlinks into `Caskroom/1password-cli/<version>/op`. The denylist is generated from `SEATBELT_DENIED_BINARIES` / `SEATBELT_DENIED_SUBPATHS`, plus `resolveSeatbeltDenyTargets()`, which `realpath`s every denied binary at install time and adds a `(literal ...)` for any target not already covered. Because targets can move after install (re-link, a different package manager), `sap doctor --hardened` runs `seatbelt_deny_targets`: it parses the installed profile's `file-read-data` and `process-exec` forms and fails if any denied binary's current realpath is not covered by **both**, with the remediation `sudo sap install --hardened`.
* **SBPL Injection Guard:** `assertSafeSbplPath()` rejects any path containing `"`, `\`, `\0`, or control characters before emitting `(literal ...)` / `(subpath ...)` / `(path-literal ...)`. If the target user's resolved `DARWIN_USER_TEMP_DIR` (`/private/var/folders/.../T`, strictly the `/T` subdirectory—**never** parent `/private/var/folders` which holds `/0` and `/C` system/app caches!) is known at generation time, `(allow file-write* (subpath "<darwinUserTempDir>"))` is included alongside `/private/tmp`.

### A.6 `sap doctor` Hardened-Profile Diagnostics & `sudo` UID Handling (`src/cli/doctor.mjs`, `bin/sap`)
* Extend `sap doctor` CLI grammar to accept `[--hardened] [--prefix <absPath>]` (also auto-enabled when invoked via a `hardened.json`-marked binary).
* **Cross-UID `sudo sap doctor --hardened` Support:** Add optional `{ expectedOwnerUid = currentUid() }` to `verifyPrivateDir`, `verifyPrivateFile`, `validateSocketPath`, `validateExistingSocketPath`, and `checkOptionalPrivateFile`. When `hardened === true` and `currentUid() === expectedRootUid` (e.g., an admin running `sudo sap doctor --hardened` as `uid 0`) and `hardenedMeta?.targetUid` is known (and `socketPath` defaults to `<targetHome>/.skill-auth-proxy/proxy.sock`), `runDoctorChecks` sets `runtimeOwnerUid = hardenedMeta.targetUid` so `socket_path` and `path_hygiene` validate `<targetHome>/.skill-auth-proxy` against the console user's UID rather than falsely failing against `uid 0`.
* When `hardened === true` in `runDoctorChecks({ ..., hardened = false, prefix = '/usr/local', plistDir = '/Library/LaunchAgents', expectedRootUid = 0, runtimeOwnerUid })`:
  - `node_binary`: resolves `node` from `['/usr/local/bin', '/usr/bin']` with `{ strictRoot: true, expectedRootUid }`.
  - `hardened_install`: verifies `<prefix>/lib/skill-auth-proxy` (`0755`), installed entrypoint (`0755`, pinned `#!<rootNode>` shebang), `hardened.json` (`0644`, valid JSON + `targetUid`), `<prefix>/bin/sap` (`root`-owned symlink resolving inside `<prefix>/lib/skill-auth-proxy`), `<prefix>/etc/skill-auth-proxy/agent-sandbox.sb` (`0644`), and (on `darwin`) `<plistDir>/com.skill-auth-proxy.daemon.plist` (`0644`), all owned by `expectedRootUid` with `(mode & 0o022) === 0`.
  - `seatbelt_deny_targets`: re-resolves every `SEATBELT_DENIED_BINARIES` entry with `realpath` and fails if the installed `agent-sandbox.sb` no longer denies both `file-read-data` and `process-exec` on the resolved path (remediation: `sudo sap install --hardened`).
  - `hosts_permissions`: runs `verifyHardenedConfigFile(configPath, { expectedRootUid })`.
  - `provider_<id>` & `confirm_dialog`: forward `{ strictRoot: true, expectedRootUid }`.
  - `daemon`: requires `health?.ok === true` **and** `health.hardened === true` (failing closed if a non-hardened daemon is bound to `socketPath`).

---

## Decision Outcome — Part B: Declarative Cookie Jar & Same-Origin Redirect Policy

### B.1 `hosts.json` Schema Extensions (`src/proxy/router.mjs`)
Extend `bindings.<id>.auth` with `type: "cookie"` and `bindings.<id>.policy` with optional `redirects` (strictly validated with `assertNoUnknownKeys`; 100% backward compatible with `v0.1`–`v0.4`):

```json
{
  "providers": {
    "1password": { "account": "acme.1password.com" }
  },
  "bindings": {
    "internal-portal": {
      "origin": "https://portal.internal.example.com",
      "secret": {
        "vault": "Engineering",
        "itemId": "Portal-Service-Account"
      },
      "secretTtlSeconds": 600,
      "auth": {
        "type": "cookie",
        "login": {
          "url": "https://portal.internal.example.com/api/v1/session",
          "method": "POST",
          "format": "json",
          "fields": {
            "username": "username",
            "password": "password"
          },
          "extraParams": {
            "remember": false
          },
          "headers": {
            "X-Requested-With": "XMLHttpRequest"
          },
          "successStatuses": [200, 204, 302, 303],
          "requiredCookies": ["__Host-sid"]
        }
      },
      "policy": {
        "allow": [
          { "methods": ["GET"], "paths": ["/api/v1/reports", "/api/v1/reports/**"] }
        ],
        "deny": ["/api/v1/admin/**"],
        "redirects": {
          "mode": "same-origin",
          "maxHops": 3
        }
      }
    }
  }
}
```

#### B.1.1 `auth.type = "cookie"` Validation Rules (`validateCookieAuthConfig`)
* `ALLOWED_AUTH_KEYS.cookie = new Set(['type', 'login'])`; `auth.login` must be a non-null plain object validated against `new Set(['url', 'method', 'format', 'fields', 'extraParams', 'headers', 'successStatuses', 'requiredCookies'])`.
* **`login.url` (required):** Validated by `assertCanonicalHttpsEndpointUrl()`. **Must share the exact canonical `origin` of `binding.origin`** (`new URL(login.url).origin === origin`; rejected at config load otherwise).
* **`login.method` (optional, default `"POST"`):** Must equal `"POST"` (credentials are never sent via `GET` query strings).
* **`login.format` (optional, default `"json"`):** `"json"` (`application/json; charset=utf-8`) or `"form"` (`application/x-www-form-urlencoded`).
* **`login.fields` (required):** Non-empty plain object (`1..8` own keys) mapping payload field name $\rightarrow$ vault field label/ID:
  - Payload keys: non-empty string (`<= 128` chars), `!CONTROL_RE.test(k)`, not in `{ "__proto__", "constructor", "prototype" }`.
  - Vault field names: non-empty string (`<= 128` chars), `!CONTROL_RE.test(v)`, must not equal `"sap_allowed_origin"`.
* **`login.extraParams` (optional, default `{}`):** Plain object (`0..16` own keys) of static non-secret primitives (`string` without `CONTROL_RE` `<= 512` chars, finite `number`, or `boolean`); keys must not be `"__proto__"`/`"constructor"`/`"prototype"` or collide with `login.fields` keys. If `login.format === "form"`, boolean/number values stringify via `String(v)`.
* **`login.headers` (optional, default `{}`):** Plain object (`0..16` own keys) of static login-request headers; header names must match `HEADER_NAME_RE`, lowercased, and must not be `content-type` (owned by `login.format`) or match `isForbiddenHeader(h)` (`authorization`, `cookie`, `host`, `x-sap-*`, `x-forwarded-*`, `proxy-*`, etc.); values must be strings (`<= 1024` chars) without `CONTROL_RE`.
* **`login.successStatuses` (optional, default `[200, 201, 204, 302, 303]`):** Non-empty array (`1..16` integers), each in `[200..299]` or `{ 301, 302, 303, 307, 308 }`, deduplicated.
* **`login.requiredCookies` (optional, default `[]`):** Array (`0..16` entries) of valid RFC 6265 cookie-name tokens (`/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/`), deduplicated.

#### B.1.2 `policy.redirects` Validation Rules (`validateRedirectsPolicy`)
* Add `'redirects'` to `ALLOWED_POLICY_KEYS`. When omitted, `policy.redirects` is `null` (0 redirects followed; identical to `v0.1`–`v0.4`).
* When present: plain object validated with `assertNoUnknownKeys(r, new Set(['mode', 'maxHops']), `${label}.redirects`)`:
  - `mode` (required): `"off"` or `"same-origin"`.
  - When `mode === "off"`: `maxHops` must be `undefined` or `0` (normalized to `null`).
  - When `mode === "same-origin"`: `maxHops` (optional, default `3`) must be an integer `1 <= maxHops <= 5`. Normalized to `{ mode: 'same-origin', maxHops }`.

### B.2 Host-Only In-Memory Cookie Jar (`src/proxy/cookies.mjs`)
`createCookieJar({ now = () => Date.now(), onRetireSecret = null })` manages session state strictly in daemon RAM (zero disk persistence):

1. **Strict `(bindingId, origin)` Isolation:**
   - Partition key: `partitionKey = "${bindingId}\0${origin}"` stored in a `Map` (each partition holds `{ sessionExpiresAt, cookies: Map<"${name}\0${path}", CookieEntry>, loginTokens: Set<string>, vaultSecrets: Set<string>, originSource: string | null, nextSeq: number }`).
   - Two bindings targeting the same `origin` never share cookies.
2. **`Set-Cookie` Extraction, Raw-Candidate Scrub Extraction, & Strict Parsing (`ingestSetCookies`):**
   - Extract raw header strings via `res.headers.getSetCookie()` (never comma-splitting `res.headers.get('set-cookie')`).
   - **Pre-Filter Candidate Secret Extraction (`extractRawSetCookieSecrets`):** Before attribute validation (so cookies rejected for missing `Secure`, invalid `Domain`, etc., or present on failed login / unfollowed `3xx` responses are still scrubbed!), split each `Set-Cookie` string on the first `;` and `=`, trim ASCII OWS (`[\x20\x09]`), and return all candidate `value` and `${name}=${value}` strings where `Buffer.byteLength(value, 'utf8') >= 8`.
   - Per `Set-Cookie` string, **reject and do not store** any header that violates:
     - **Byte & Control-Char Guards:** `Buffer.byteLength(raw, 'utf8') > 4096` (`MAX_SET_COOKIE_BYTES`), or `CONTROL_RE.test(raw)` (blocks `\r`, `\n`, `\0`, C0/C1 controls, `\p{Cf}`, `\p{Cs}`).
     - **Name & Value Validation:** Split on first `;` into `nameValue` and attributes; split `nameValue` on first `=` (reject if no `=`). `name` (trimmed of ASCII `[\x20\x09]`) must match `/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/`. `value` (trimmed of leading/trailing ASCII `[\x20\x09]` per RFC 6265 §5.2, `<= 4096` bytes) must contain no control chars (`CONTROL_RE`) or `;`.
     - **Duplicate-Attribute & Prefix Smuggling Guards:**
       - Scan **every** `;`-separated attribute in the header: reject the entire `Set-Cookie` header if `Domain` appears more than once, `Path` appears more than once, `Max-Age` appears more than once, or `Expires` appears more than once (eliminating duplicate-attribute parser differentials such as `Domain=evil.com; Domain=portal.internal.example.com` or `Path=/admin; Path=/`).
       - Detect prefixes **ASCII case-insensitively** (`const lowerName = asciiLower(name)`): `isHostPrefix = lowerName.startsWith('__host-')`, `isSecurePrefix = lowerName.startsWith('__secure-')`.
     - **Unconditional `Secure` Requirement:** Attribute list **must** include `Secure` (ASCII case-insensitive; required for all cookies including `__Host-*` and `__Secure-*`).
     - **No `Domain` Widening (Host-Only Enforcement):**
       - If `isHostPrefix === true`: **reject** if *any* `Domain` attribute is present, or if `Path` attribute is absent or not explicitly `"/"`.
       - Otherwise, if a `Domain` attribute is present: **reject** if `Domain` is empty, starts with `"."` (e.g., `Domain=.example.com`), or `asciiLower(Domain) !== new URL(origin).hostname`. Every accepted cookie is stored strictly host-only inside `(bindingId, origin)`.
     - **`Path` Validation & RFC 6265 §5.1.4 Default-Path:**
       - If `Path` attribute is present and non-empty: **reject** if `!rawPath.startsWith('/')`, `rawPath.includes('\\')`, `rawPath.includes('//')`, `CONTROL_RE.test(rawPath)`, or `rawPath.split('/').some((s) => s === '.' || s === '..')`. Normalize trailing `/` (preserving `"/"` for root).
       - If `Path` attribute is absent or empty: compute RFC 6265 §5.1.4 `default-path` from the request pathname (`"/"` if `!reqPathname.startsWith('/')` or `reqPathname.lastIndexOf('/') === 0`, else `reqPathname.slice(0, reqPathname.lastIndexOf('/'))`).
     - **`Max-Age` & `Expires` Precedence & Deletion:**
       - `Max-Age` (takes precedence over `Expires` when present): must match `/^-?\d{1,12}$/` (malformed `Max-Age` rejects the cookie). If `Number(maxAge) <= 0`: delete any existing `(name, path)` entry in the partition (retiring `old.value` and `${old.name}=${old.value}` if `Buffer.byteLength(old.value) >= 8`) and do not store.
       - Else if `Expires` is present: parse via `Date.parse(rawExpires)` (reject cookie if `Number.isNaN(ts)`); if `ts <= now()`, delete existing `(name, path)` (retiring old secret) and do not store.
     - **TTL Ceiling Aligned With `secretTtlSeconds`:**
       - Effective cookie expiry: `expiresAt = Math.min(partition.sessionExpiresAt, cookieExpiryMs ?? partition.sessionExpiresAt)`, where `partition.sessionExpiresAt = sessionCreatedAt + binding.secretTtlSeconds * 1000`. Cookies never outlive `binding.secretTtlSeconds`.
     - **Count & Header Size Caps:**
       - `MAX_COOKIES_PER_BINDING = 32`: before inserting a new `(name, path)` key when `partition.cookies.size >= 32`, purge expired entries; if still `>= 32`, evict the oldest `createdSeq` entry (retiring its secret value).
       - Overwriting an existing `(name, path)` entry preserves its original `createdSeq` (RFC 6265 §5.3 step 11.3) and retires the outgoing `old.value` if `old.value !== newValue` and `>= 8` bytes.
3. **Session Validity Check (`hasValidSession`) & Boundary-Safe `Cookie` Serialization (`getCookieHeader`):**
   - `hasValidSession(bindingId, origin, requiredCookies = [])`: purges expired entries (`t >= c.expiresAt`, retiring values `>= 8B`) in `(bindingId, origin)`, then returns `true` iff `partition` exists, `t < partition.sessionExpiresAt`, `partition.cookies.size > 0`, and **every** cookie name in `requiredCookies` has at least one non-expired entry in `partition.cookies` with `c.value.length > 0`. (Ensures mid-TTL `Max-Age=60` expiry or `Max-Age=0` server logout automatically triggers re-login on the next request instead of dispatching unauthenticated calls!)
   - `pathMatches(reqPathname, cookiePath)` returns `true` iff `reqPathname === cookiePath || cookiePath === '/' || (reqPathname.startsWith(cookiePath) && (cookiePath.endsWith('/') || reqPathname[cookiePath.length] === '/'))` (so `cookiePath = "/api"` matches `"/api"` and `"/api/v1"`, **never** `"/api-admin"`).
   - `getCookieHeader(bindingId, origin, reqPathname)`: filters non-expired cookies matching `reqPathname`, sorts by `(b.path.length - a.path.length) || (a.createdSeq - b.createdSeq)`, formats `${c.name}=${c.value}` joined by `"; "`, and enforces `Buffer.byteLength(header, 'utf8') <= 8192` (`MAX_COOKIE_HEADER_BYTES`; throwing `502 cookie_header_too_large` if exceeded). Returns `null` when 0 cookies match `reqPathname`.

### B.3 Declarative Login Execution, Singleflight Locking, & Token/Cookie Scrubbing (`vault.mjs`, `cookies.mjs`, `daemon.mjs`)
1. **2-Tier Singleflight Session Lock (`cookieSessionLocks` $\prec$ `authLocks`) & Return Contract:**
   - Fast path in `resolveCredentials(binding)` for `auth.type === 'cookie'`: if `!force && cookieJar.hasValidSession(binding.id, binding.origin, binding.auth.login.requiredCookies)`, return `{ type: 'cookie', headerName: null, headerValue: null, cookieJar, secrets: cookieJar.getPartitionSecrets(binding.id, binding.origin), originSource: partition.originSource }`.
   - On cache/session miss or `force: true`, serialize session establishment per `binding.id` via `cookieSessionLocks` (re-checking `hasValidSession` after acquiring the lock unless `force === true`; incrementing `pendingLocks` so `/__health` reports `busy: true`), while acquiring `authLocks` **only** around `provider.fetchItem()`—never across `POST login.url` network I/O.
2. **Declarative Login Execution Steps:**
   1. Fetch `vaultItem` via `runProviderOp(binding, { notify })` and enforce `verifyBindingOrigins(vaultItem, binding, provider)` (`403 origin_mismatch` on failure—before contacting `login.url`).
   2. Extract every vault field in `binding.auth.login.fields` via `extractFieldValue(vaultItem, vaultField)` (`502 secret_missing` / `ambiguous_field`). Require **at least one** extracted field value to satisfy `Buffer.byteLength(val, 'utf8') >= 8` (`502 secret_too_short` otherwise—allowing short usernames like `"tobi"` while guaranteeing secret entropy on passwords/keys). Collect all extracted values `>= 8` bytes (plus form-encoded body if `format === "form"`) into `vaultSecrets`.
   3. Construct body (`JSON.stringify({ ...extraParams, ...resolvedFields })` for `"json"`; `new URLSearchParams([...extraEntries, ...fieldEntries]).toString()` for `"form"`) and headers (`content-type` + `login.headers`, zero `Cookie` header).
   4. Call `fetchImpl(login.url, { method: 'POST', headers, body, redirect: 'manual', signal })` with a **15-second** timeout (`504 cookie_login_timeout`), streaming and capping decompressed response bytes at **`64 KiB`** (`502 cookie_login_response_too_large`).
   5. Extract raw candidate secrets (`>= 8B`) from `res.headers.getSetCookie()` via `extractRawSetCookieSecrets` and retire them into `retiredSecrets` immediately if login fails so no leaked `Set-Cookie` can ever escape unredacted.
   6. Verify `login.successStatuses.includes(res.status)`. If not: scrub status/error context against `[...vaultSecrets, ...rawSetCookieSecrets]` and throw `VaultError(res.status === 401 || res.status === 403 ? 'cookie_login_rejected' : 'cookie_login_failed', `Declarative cookie login failed with HTTP ${res.status}`, 502, 'Verify vault credentials and login configuration in hosts.json')` (**zero** raw login response body or headers ever emitted).
   7. Initialize a fresh `(binding.id, binding.origin)` partition with `sessionExpiresAt = now() + binding.secretTtlSeconds * 1000` (retiring any prior partition's cookies/tokens) and ingest `res.headers.getSetCookie()` using `new URL(login.url).pathname` for default-path calculation.
   8. **Soft-Fail `200` & Weak-Cookie Guards:**
      - Require `partition.cookies.size > 0` (`502 cookie_login_no_cookies`).
      - Require every cookie name in `login.requiredCookies` to be present in `partition.cookies` with a **non-empty** `value` (`value.length > 0`; else evict partition and throw `502 cookie_login_missing_cookie`).
      - Require **at least one** accepted cookie in `partition.cookies` to satisfy `Buffer.byteLength(cookie.value, 'utf8') >= 8` (else evict partition and throw `502 cookie_login_weak_cookie`: `"Declarative cookie login did not yield any session cookie >= 8 bytes"`, defeating soft-fail `200` error pages setting `sid=""` or `locale=en` and guaranteeing primary session cookies meet the `>= 8B` redaction floor).
   9. **Login-Response Token Scrubbing:** If the login response body is non-empty JSON, walk up to depth `8` / `256` keys and collect any string values (`>= 8` bytes, max `16` tokens) under keys matching `/(?:token|secret|session|sid|jwt|key|auth|csrf)/i` into `partition.loginTokens`. Store `vaultSecrets` in `partition.vaultSecrets` and discard the raw login response body immediately.
   10. Record secret-free audit entry `{ bindingId: binding.id, origin: binding.origin, method: 'POST', pathname: '/__cookie/login', queryKeys: [], status: res.status, decision: 'allow', cookie: { event: 'login', status: res.status, cookieCount: partition.cookies.size } }`.
3. **Header Attachment, Scrubbing, `Set-Cookie*` Stripping, `401` Re-Auth, `sap unlock`, & `sap doctor --vault`:**
   - **Header Attachment (`forward.mjs`):** For `cred.type === 'cookie'`, compute `cookieHdr = cred.cookieJar.getCookieHeader(binding.id, origin, hopPathname)` per hop and set `headers.cookie = cookieHdr` **only when `cookieHdr !== null`** (never emitting `undefined` header keys/values when a subpath has no matching cookies). For all other auth types, set `headers[cred.headerName] = cred.headerValue`.
   - **Scrubbing:** `getAllActiveSecrets()` unions vault secrets (`positiveCache`, `unpersistedRotatedTokens`, `retiredSecrets`) with all active cookie values (`>= 8B`), `${name}=${value}` composites (`value >= 8B`), `partition.loginTokens` (`>= 8B`), and `partition.vaultSecrets` (`>= 8B`) from `cookieJar`. On every upstream hop/response, `forwardUpstream()` extracts raw candidate `Set-Cookie` secrets (`extractRawSetCookieSecrets`, covering even rejected `Set-Cookie` headers!) and—for `cookie` bindings—ingests valid `Set-Cookie` headers into `cookieJar` **before** building final `buildRedactionPatterns`, then strips `Set-Cookie` and `Set-Cookie2`.
   - **Bounded `401` Re-Auth (`daemon.mjs`):** When a proxied request on `auth.type === "cookie"` returns HTTP `401`, evict `(binding.id, binding.origin)` (retiring secrets); if `claimCookie401Retry(binding.id)` succeeds (**at most 1 re-login & replay per binding per 60s window**, max 1 retry per HTTP request), call `resolveCredentials(binding, { force: true })` and replay `forwardUpstream()` once with the buffered `reqBody` (without re-prompting `confirm: "dialog"`). If the replay also returns `401`, evict the jar again and return that `401`.
   - **`sap unlock` (`POST /__unlock`):** Calls `resolveCredentials(b, { force: true })`, executing live vault verification + fresh declarative login (`{ ok: true, provider, originSource, cookieCount }`).
   - **`sap doctor --vault` (`POST /__verify`):** Strictly non-mutating and zero upstream login POSTs—fetches `vaultItem` (`notify: false`), verifies `verifyBindingOrigins`, and validates all `login.fields` exist, are unconcealed, and include at least one secret `>= 8` bytes.

### B.4 Opt-In Same-Origin Redirect Policy (`src/proxy/forward.mjs`, `src/proxy/router.mjs`, `src/proxy/daemon.mjs`)
When `binding.policy.redirects?.mode === 'same-origin'`, `forwardUpstream()` executes a bounded hop loop (`0..maxHops`, sharing a single `30_000`ms `AbortController` timeout budget across the entire chain, with `visitedSet = new Set([`${routed.method} ${routed.upstreamUrl}`])` seeded **before hop 0** so an immediate self-redirect `GET /a -> 302 /a` fails on hop 1 with `502 redirect_loop_detected`):

1. **Eligible Statuses & GraphQL Prohibition:**
   - Only HTTP `{ 301, 302, 303, 307, 308 }` with a non-empty `Location` header are redirect candidates (`300`, `304`, `305`, etc. are returned immediately).
   - If `routed.isGraphql === true`: **never** follow redirects (return scrubbed `3xx` immediately).
2. **Grammar-First `Location` Validation & Cross-Origin Fail-Closed Handling (`resolveRedirectHop`):**
   - Reject `rawLocation` if `Buffer.byteLength(rawLocation, 'utf8') > 8192`, `!PRINTABLE_NON_SPACE_ASCII_RE.test(rawLocation)` (`/^[\x21-\x7E]+$/`—blocks CRLF/controls, raw spaces, non-ASCII, **and** `undici`'s `", "` comma-space join of duplicate `Location` headers!), or `rawLocation.includes('\\')` (`502 invalid_redirect_location`, `x-skill-proxy-error: '1'`, cancelling `res.body`).
   - Split once on `#`: `const noFrag = rawLocation.split('#')[0]`. Reject if `noFrag === ''` (e.g., `Location: #frag` $\rightarrow$ `502 invalid_redirect_location`).
   - **Case 1 — Scheme-Prefixed URL (`/^[A-Za-z][A-Za-z0-9+.-]*:/`):**
     - Must match `/^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#\\]*)([/?].*)?$/` (rejecting relative-with-scheme forms like `https:foo/bar` without `//` immediately with `502 invalid_redirect_location`).
     - Let `rawScheme = m[1].toLowerCase()`, `rawAuthority = m[2]`, `rest = m[3] ?? ''`. Reject `!rawAuthority` or `rawAuthority.includes('@')` (`502 invalid_redirect_location`).
     - Validate authority via `u = new URL(`${rawScheme}://${rawAuthority}`)`: reject if parse fails, `u.username || u.password || u.pathname !== '/' || u.search || u.hash || !u.hostname || u.hostname.endsWith('.')`, or `rawAuthority.toLowerCase().replace(rawScheme === 'https' ? /:443$/ : /:80$/, '') !== u.host` (`502 invalid_redirect_location`).
     - **If `u.origin !== binding.origin`** (including `http://` scheme downgrade on the same hostname, port change, or external host): **STOP immediately without following** and return the `3xx` response (`Set-Cookie*` stripped, `Location` and body scrubbed) so `bin/sap` writes `0` bytes to `stdout`, emits `{"error": "upstream_redirect", "status": <3xx>, "location": "<scrubbed>"}` on `stderr`, and exits `3`!
     - Construct `rawTarget = rest === '' ? '/' : rest.startsWith('?') ? '/' + rest : rest` directly from `m[3]` (handling `:443` and uppercase authorities cleanly while preserving raw `..`/`%2e%2e`/`//` verbatim for step 4!).
   - **Case 2 — Protocol-Relative (`noFrag.startsWith('//')`):**
     - Match `/^\/\/([^/?#\\]*)([/?].*)?$/`, reject `!m || !m[1] || m[1].includes('@')` (`502 invalid_redirect_location`), validate `new URL('https://' + m[1])` identically to Case 1; if `u.origin !== binding.origin` $\rightarrow$ stop and return scrubbed `3xx` (`upstream_redirect`); else `rawTarget = !m[2] ? '/' : m[2].startsWith('?') ? '/' + m[2] : m[2]`.
   - **Case 3 — Origin-Form (`noFrag.startsWith('/')`):**
     - Use `noFrag` verbatim as `rawTarget`.
   - **Case 4 — Relative-Path Reference (e.g., `items/42` or `?page=2`):**
     - Split on first `?` into `relPath` and `relQuery`. If `relPath === ''`, reuse current hop's path with `?${relQuery}`. Otherwise reject `relPath` if it contains `//`, `;`, `%2e` (ASCII case-insensitive), `%2f` / `%5c` (ASCII case-insensitive), or `.` / `..` segments (`502 invalid_redirect_location`), join onto current hop's directory prefix, and form `/joinedPath${relQuery ? '?' + relQuery : ''}`.
3. **Method, Body, & Header Transition Semantics (RFC 9110 §15.4):**
   - **`303 See Other`:** If `currentMethod !== 'GET' && currentMethod !== 'HEAD'`, rewrite `nextMethod = 'GET'`, set `nextBody = Buffer.alloc(0)`, and strip payload headers (`content-type`, `if-match`).
   - **`301 Moved Permanently` & `302 Found`:**
     - If `currentMethod === 'GET' || currentMethod === 'HEAD'`: keep `currentMethod`.
     - If `currentMethod === 'POST'`: rewrite `nextMethod = 'GET'`, set `nextBody = Buffer.alloc(0)`, and strip payload headers (`content-type`, `if-match`).
     - If `currentMethod` is `PUT`, `PATCH`, or `DELETE`: **do NOT auto-replay or silently downgrade**—stop and return the scrubbed `3xx` response (`upstream_redirect`)!
   - **`307 Temporary Redirect` & `308 Permanent Redirect`:** Preserve `nextMethod = currentMethod`, `nextBody = currentBody`, and `forwardHeaders`.
4. **Full Per-Hop RFC 3986 & Policy Re-Validation:**
   - Validate `(nextMethod, rawTarget)` through `routeRequest()`'s exact Construct-Don't-Filter pipeline against `binding`:
     - Single-decode segment validation (rejecting `.`, `..`, `%2e%2e`, `//`, `/ \ ; %`, `CONTROL_RE` $\rightarrow$ `502 invalid_redirect_location`).
     - Reject if `nextSegments` matches `binding.policy.graphql?.paths` (`403 redirect_graphql_forbidden`).
     - Enforce `isDeniedByPolicy(binding.policy, nextMethod, nextSegments)` and `evaluatePolicy(binding.policy, nextMethod, nextSegments)` (`403 redirect_policy_denied` if the hop target/method is disallowed!).
     - Rebuild query parameters via `URLSearchParams`, enforcing `BLOCKED_QUERY_KEYS` and `binding.policy.allowQueryParams` (`403 redirect_query_param_denied` / `400`).
     - **Write-Confirmation Escalation Guard (`confirm.mjs`):** Export existing `isCacheApproved(bindingId, method, matchedPatterns)` on `createConfirmationManager()`. If `hopEval.confirm?.mode === 'dialog'` and `!mgr.isCacheApproved(binding.id, nextMethod, hopEval.confirm.matchedPatterns)`, **fail closed** with `403 redirect_confirmation_required` (`"Redirect target ${nextMethod} ${nextPathname} requires interactive write confirmation; request the target URL directly"`). (If `hopEval.confirm?.mode === 'notify'`, dispatch best-effort notification.)
5. **Loop / Hop Caps, Cookie Updates, & Audit Hygiene:**
   - Drain/cancel `res.body` on every followed `3xx` hop. On `auth.type === "cookie"`, ingest `res.headers.getSetCookie()` on each hop and recompute `Cookie` for `nextPathname` (`headers.cookie` omitted when `getCookieHeader` returns `null`).
   - Check `visitedKey = "${nextMethod} ${nextUpstreamUrl}"`: if `visitedSet.has(visitedKey)`, fail closed immediately with `502 redirect_loop_detected`; otherwise `visitedSet.add(visitedKey)`.
   - If `hops === maxHops` and the response is still an eligible same-origin `3xx`: fail closed with `502 too_many_redirects` (`x-skill-proxy-error: '1'`, `0` stdout bytes).
   - `audit.jsonl` records `pathname` and `queryKeys` of the final settled hop plus `redirectCount: hops` (when `hops > 0`)—never query values, `Location` secrets, or cookies.

---

## Security Invariants & Threat Mitigations

| Threat / Edge Case | Mitigation |
| :--- | :--- |
| Symlink / TOCTOU race during `sap install --hardened` or `hosts.json` load | Ancestor symlink/world-write check; root-owned `0755` dirs; `O_CREAT \| O_EXCL \| O_NOFOLLOW` temp file + `fsync` + atomic `rename` in same dir; `O_RDONLY \| O_NOFOLLOW` + `fstatSync` on `hosts.json`. |
| `resolveSystemBinary` symlinked search dir or target in writable parent dir | Fixed in `runtime.mjs`: verify search `dir` `lstat`/`realpath`, symlink `lstat` owner, **and** `lstatSync(path.dirname(realpathSync(candidate)))` via `isTrustedModeAndOwner`. |
| Unbundled `hardened.json` path miss or tampered `hardened.json` fallback | Resolve `<installRoot>` across both `sap.mjs` and `bin/sap`; any non-`ENOENT` `hardened.json` error aborts fail-closed (`exit 1` `corrupt_hardened_install`). |
| `sudo` `/var/root` misrouting, multi-user LaunchAgent loop, or `sudo doctor` UID mismatch | OS `dscl`/`id` lookup for `--user`/`SUDO_USER`; `LimitLoadToSessionType=Aqua` + `--target-uid` clean `exit 0` under `KeepAlive: { SuccessfulExit: false }`; `runtimeOwnerUid = hardenedMeta.targetUid` in `sudo sap doctor --hardened`. |
| `launchd` `gui/<uid>` injecting `XPC_*`, `PATH`, `SSH_AUTH_SOCK`, `NODE_OPTIONS`, or `StandardErrorPath` symlink race | LaunchAgent invokes `/usr/bin/env -i` before `node --disable-sigusr1`; bounded `CF_ENCODING_RE` (`<= 34` chars, `darwin` only); daemon validates `hosts.json` *before* lock/socket and opens `0600` `O_NOFOLLOW` `daemon.err.log` itself. |
| Seatbelt bypass via JXA AppleEvents, 1Password Mach XPC, Keychain read, or `cp op /private/tmp/op` | Empirically verified XNU Seatbelt: `(deny appleevent-send)`, `(deny mach-lookup ...1password...)`, `(deny file-read*)` on `Keychains` & `1Password` dirs, `(deny file-read-data)` + `(deny process-exec)` on `op`/`launchctl`/`security`/`osascript`, `(deny signal)` + `same-sandbox`. |
| Plugin CLI auto-downgrading hardened daemon or overriding `--socket` / `SKILL_AUTH_PROXY_SOCK` | `ensureProxy()` reuses `health.hardened === true` daemons without `SIGTERM`; `hardened.json` ignores `SKILL_AUTH_PROXY_SOCK` and rejects runtime `--socket`. |
| Cookie tossing, duplicate `Domain`/`Path` smuggling, `__hOsT-` case bypass, mid-TTL `Max-Age` expiry, or `<8B` soft-fail login | `${bindingId}\0${origin}` jar; reject duplicate `Domain`/`Path`/`Max-Age`/`Expires`, missing `Secure`, case-insensitive `__host-` violations, and `Domain` widening; `hasValidSession()` re-logs in on mid-TTL cookie expiry; login requires `>= 1` cookie `>= 8B` and non-empty `requiredCookies`. |
| Raw/rejected cookie or login-response token leaking to agent stdout/stderr/headers/logs | Login body discarded after `Set-Cookie` + JSON token extraction; `Set-Cookie*` stripped; active, retired, **and rejected** `Set-Cookie` values (`>= 8B`), `name=value` composites, and login JSON tokens scrubbed across all encodings. |
| Redirect SSRF, `https:rel` / `:443` / duplicate `Location` / `#frag` differentials, `%2e%2e` traversal, or `DELETE` `302` replay | Grammar-first `Location` parser (`^[\x21-\x7E]+$`, strict `scheme://authority`, `:443` handling, empty `#frag` reject); pre-seeded `visitedSet`; raw path validated without `new URL()` dot-collapsing; per-hop `policy`/GraphQL/`isCacheApproved` checks; no `PUT`/`PATCH`/`DELETE` replay on `301`/`302`. |

---

## Decision Outcome — Part C: TDD Test Plan & Adversarial Corpus

Bump `package.json` `version` and `SAP_VERSION` (`src/shared/version.mjs`) to `'0.5.0'` (`SAP_PROTOCOL_VERSION = 1`). Neon implementers MUST write failing tests first in the two dedicated suites below and verify both `npm test` and `npm run test:bundle` (`SAP_BIN=dist/sap.mjs`).

### C.1 `test/v05-hardened.test.mjs`
1. **CLI Flag Validation & Non-Root Fail-Closed Guards:**
   - `sap install` / `sap uninstall` without `--hardened` exits `2` (`0` stdout bytes); rejects `-b`, `--socket`, duplicate flags, relative `--prefix`, and `--user root`.
   - Live `sap install --hardened` as non-root (`uid !== 0`) exits `1` (`root_required`, `0` stdout bytes) with zero filesystem writes.
   - `SAP_BIN __serve --hardened` on user-owned (`uid !== 0`) config/script exits `1` (`startup_failed`), proving no env-var backdoor weakens `uid === 0` at the CLI boundary.
2. **`sap install --hardened --dry-run`, Unbundled/Bundled Marker Detection, & Injectable Lifecycle:**
   - `--dry-run --prefix <tmp> --config <hosts.json>` succeeds without root (`exit 0`), validates `hosts.json` schema (failing closed on invalid schema), emits valid LaunchAgent `.plist` XML (verified via `/usr/bin/plutil -lint -` on macOS) with `LimitLoadToSessionType = Aqua`, `KeepAlive: { SuccessfulExit: false }`, `--target-uid`, and `/usr/bin/env -i` `ProgramArguments`, and emits parameterized `agent-sandbox.sb`.
   - `installHardened({ prefix, plistDir, configSourcePath, targetUser, expectedRootUid: currentUid(), ... })` works in **both** bundled (`sap.mjs`) and unbundled (`bin/sap` + `src/**`) layouts, resolving `<installRoot>/hardened.json` accurately in both modes; tampered/symlinked/corrupt `hardened.json` fails closed (`exit 1`, `corrupt_hardened_install`) instead of falling back to Standard Profile.
   - `uninstallHardened` cleanly boots out and removes runtime/symlink/plist while preserving `hosts.json` unless `purgeConfig: true`.
   - Target user resolution: `SUDO_USER`/`SUDO_UID` mismatch rejected; `root` without `--user` or `SUDO_USER` rejected (`user_required`); XML/SBPL injection chars (`"`, `\`, `<`, `&`, control chars) escaped or rejected.
3. **Symlink, TOCTOU, & Strict-Root Binary/Config Adversarial Corpus:**
   - Pre-planted symlink at `<prefix>/etc/skill-auth-proxy/hosts.json` or `<prefix>/bin/sap` is atomically replaced without clobbering the symlink target; pre-planted symlink ancestor directory or symlinked `<targetHome>/.skill-auth-proxy` fails closed.
   - `resolveSystemBinary(..., { strictRoot: true })` rejects symlinked untrusted search `dirs`, binaries in `0775` / non-root dirs, symlink owned by non-root, **and** root-owned symlink pointing to a root-owned file inside a group/user-writable parent directory.
   - `verifyHardenedConfigFile` rejects symlinks (`O_NOFOLLOW`), `0664` / `0666` / `0755` modes, non-`expectedRootUid` files, and group/world-writable config directories while accepting `0644` / `0640` / `0600`.
4. **Hardened Daemon Startup Order, Multi-User Guard, `__CF_USER_TEXT_ENCODING`, Skew, & `sudo sap doctor --hardened`:**
   - Invalid `hosts.json` in `runProxyDaemon` (`--hardened`) aborts *before* unlinking `socketPath` or modifying `proxy.lock`; `--target-uid` mismatch exits `0` immediately without touching runtime files.
   - `findUnexpectedEnvKeys`: accepts bounded `0x1F5:0x0:0x0` and `0x1F5:0:0` on `darwin`, rejects oversized/malformed `__CF_USER_TEXT_ENCODING`, rejects `__CF_USER_TEXT_ENCODING` on `linux`, and rejects `XPC_FLAGS` / `PATH` / `NODE_OPTIONS` (`exit 78`).
   - Hardened daemon sets `health.hardened === true`, disables idle process exit while still evicting cached secrets/cookies via `evictTimer`, recovers from a pre-existing dead `proxy.sock` on startup, and writes `0600` non-symlink `daemon.err.log` (`fstatSync` verified).
   - Hardened CLI (`hardened.json` present) ignores `SKILL_AUTH_PROXY_SOCK` and rejects `--socket` overrides (`exit 2`).
   - `ensureProxy()` from a newer `cliVersion` (`9.9.9`) against a running `health.hardened === true` daemon reuses it without sending `SIGTERM`; `sap stop` returns `hardened_daemon_managed`; `sap restart` invokes `launchctl kickstart -k` (or returns `hardened_daemon_managed` on `EPERM`).
   - `sap doctor --hardened`: passes both as console user and in simulated `sudo` (`expectedRootUid` != `hardenedMeta.targetUid`), and fails when `health.hardened === false`, when `hosts.json` is `0664`, or when provider/node binaries fail `strictRoot`.
5. **Real XNU Kernel Seatbelt Verification (macOS `darwin`):**
   - Execute real `/usr/bin/sandbox-exec -f <agent-sandbox.sb> -D WORKSPACE_DIR=<ws>` against a live UDS test server: verify `sap` UDS request succeeds (`lstat`/`realpath` metadata allowed + `proxy.sock` connect allowed) and writing inside `WORKSPACE_DIR` succeeds, while reading `login.token` (`EPERM`), `readdir` on runtime dir (`EPERM`), unlinking `proxy.sock` (`EPERM`), reading `hosts.json` (`EPERM`), reading `~/Library/Keychains` / `1Password` dirs (`EPERM`), writing outside `WORKSPACE_DIR` (`EPERM`), outbound TCP connect (`EPERM`), signaling daemon PID (`EPERM`), AppleEvent send, copying `/usr/bin/osascript` or `op` to `/private/tmp` (`file-read-data` `EPERM`), and executing `/usr/bin/osascript` / `op` / `launchctl` / `security` (`EPERM`) are all blocked by the kernel. Reading and executing the symlink-resolved `op` target is blocked too, and a copy of the real `op` binary relocated into `WORKSPACE_DIR` (run with an attacker-chosen `--config` and `TMPDIR`) MUST list 0 accounts.

### C.2 `test/v05-cookies.test.mjs`
1. **Schema Validation (`validateHostsConfig`):**
   - Accept valid `auth.type: "cookie"` (`json` & `form` formats, `extraParams`, `headers`, `successStatuses`, `requiredCookies`) and `policy.redirects` (`mode: "off"` and `mode: "same-origin"`, `maxHops: 1..5`), preserving 100% backward compatibility with `v0.1`–`v0.4` configs.
   - Reject unknown keys, cross-origin `login.url` (`!== binding.origin`), `http:` `login.url`, `login.method: "GET"`, empty `login.fields`, `"sap_allowed_origin"` or `"__proto__"` in `fields`/`extraParams`, `extraParams` colliding with `fields`, forbidden `login.headers` (`Cookie`, `Authorization`, `Content-Type`, `X-SAP-*`), invalid `successStatuses` (`401`, `500`), invalid `requiredCookies` names, and `maxHops` `0`, `6`, or negative.
2. **Host-Only Cookie Jar Unit & Adversarial Corpus (`cookies.mjs`):**
   - Strict `(bindingId, origin)` isolation across two bindings sharing one `origin`.
   - `res.headers.getSetCookie()` handles multiple `Set-Cookie` headers containing `Expires=Wed, 21 Oct 2099 07:28:00 GMT` commas cleanly; trims leading/trailing ASCII OWS on cookie `value`.
   - Reject missing `Secure`; reject duplicate `Domain`, duplicate `Path`, duplicate `Max-Age`, or duplicate `Expires` attributes in a single `Set-Cookie` (`Domain=evil.com; Domain=good.com` rejected!); reject `Domain=.example.com`, `Domain=example.com` (parent widening), and `Domain=sub.api.example.com`; enforce `__Host-` and `__Secure-` prefixes **ASCII case-insensitively** (`__hOsT-sid` with any `Domain` or non-`/` `Path` rejected); accept exact `Domain=<hostname>` (no leading dot) on non-`__Host-` as host-only.
   - RFC 6265 §5.1.4 `Path` matching: `Path=/api` matches `/api` and `/api/v1` but **never** `/api-admin` (and requests to `/public` when only `Path=/api` cookies exist omit `Cookie` cleanly without emitting `"undefined: undefined"`!); `..`, `//`, `\`, and control chars in `Path`, `name`, or `value` rejected; CRLF / `;` injection attempts rejected.
   - `Max-Age` overrides `Expires`; `Max-Age=0` / negative `Max-Age` / past `Expires` immediately deletes existing `(name, path)` cookie and retires its value (`>= 8B`) for scrubbing; `hasValidSession()` triggers automatic singleflight re-login when a shorter `Max-Age` (e.g. `1s` inside `600s` `secretTtlSeconds`) or `Max-Age=0` expires all/required cookies mid-TTL; all cookie lifetimes clamped to `binding.secretTtlSeconds`; `> 4096B` `Set-Cookie` rejected; `32`-cookie cap evicts oldest `createdSeq` cleanly; deterministic longest-path-first `Cookie` serialization.
3. **Declarative Login, Singleflight, Soft-Fail Guards, Scrubbing, `401` Re-Auth, `unlock`, & `doctor`:**
   - Vault-origin mismatch (`sap_allowed_origin` / `urls[]`) aborts with `403 origin_mismatch` (`0` login POSTs sent).
   - Short username (`"tobi"`, 4 bytes) + `>= 8`-byte password succeeds; all-short fields (`< 8` bytes) fail with `502 secret_too_short`.
   - Supports both `200` JSON login and `302` form login (`redirect: 'manual'`, harvesting `Set-Cookie` on `302` without following); fails closed on missing `Set-Cookie` (`502 cookie_login_no_cookies`), missing or empty-valued `requiredCookies` (`sid=""` $\rightarrow$ `502 cookie_login_missing_cookie`), soft-fail `200` setting only `< 8B` cookies (`locale=en` $\rightarrow$ `502 cookie_login_weak_cookie`), unexpected status (`502 cookie_login_rejected`), `> 64 KiB` login body (`502 cookie_login_response_too_large`), and timeout (`504`).
   - **10 concurrent cold requests** trigger exactly **1** `op item get` and **1** `POST login.url` (singleflight, zero `authLocks` deadlock).
   - **Zero-Leak & Multi-Encoding Scrubbing:** Caller `-H "Cookie: evil=1"` is stripped; upstream `Set-Cookie` and `Set-Cookie2` are stripped on all responses; active, rotated/deleted, **and rejected** (e.g. non-`Secure`) `Set-Cookie` values (`>= 8B`), `name=value` composites, and login-response JSON tokens (`token`, `csrfToken`, `sessionId`) are scrubbed across raw, `base64`, `base64url`, `encodeURIComponent`, `formUrlEncodeComponent`, and JSON-escaped forms in response bodies, `3xx` `Location` headers, and error messages; `audit.jsonl` contains zero cookie/token strings.
   - Upstream `401` evicts jar, re-logs in once per 60s window, and replays buffered `POST` body without re-prompting `confirm: "dialog"`; repeated `401` returns `401` without looping; `sap unlock` refreshes session; `sap doctor --vault` lints fields with **0** upstream login POSTs.
4. **Same-Origin Redirect Policy & Adversarial Corpus (`test/v05-cookies.test.mjs` & `SAP_BIN` E2E):**
   - Default (`redirects` omitted or `mode: "off"`): `302` is **not** followed (`bin/sap` writes `0` stdout bytes, exits `3` with scrubbed `upstream_redirect`).
   - Opt-in `same-origin`: follows `301`/`302`/`303`/`307`/`308` (including canonicalized `https://PORTAL.internal.example.com:443/api/v1/reports/1` and `#frag`-stripped `Location`) up to `maxHops`, updating cookie jar per hop (e.g., hop 1 sets rotated cookie required by hop 2).
   - Method/body/header transitions: `POST` $\rightarrow$ `GET` (body & `Content-Type` stripped) on `301`/`302`/`303`; `POST` + body preserved on `307`/`308`; `DELETE`/`PUT`/`PATCH` **not** replayed on `301`/`302` (returns `upstream_redirect`).
   - **Cross-origin & downgrade fail-closed:** `Location: https://evil.example.org/p`, `Location: //evil.example.org/p`, `Location: http://portal.internal.example.com/p` (HTTP downgrade), and `Location: https://portal.internal.example.com:8443/p` stop immediately (`0` credentials/cookies sent to redirect target, `0` stdout bytes, scrubbed `upstream_redirect` exit `3`).
   - **Grammar, Traversal, Policy, Query, GraphQL, & Confirmation Guards:** `Location: https:foo/bar` (relative scheme without `//`), duplicate `Location` headers (`, `), bare `#frag`, `/api/v1/../admin`, `/api/v1/%2e%2e/admin`, `/api/v1//admin`, `/api/v1/a;b`, and `https://portal.internal.example.com\@evil.com` fail closed (`502 invalid_redirect_location`); redirect to `policy.deny` or unlisted path/method fails with `403 redirect_policy_denied`; redirect adding `?access_token=x` or disallowed query key fails (`400`/`403`); redirect from/onto `policy.graphql.paths` is blocked; redirect escalating into unapproved `confirm: "dialog"` (`!mgr.isCacheApproved`) fails with `403 redirect_confirmation_required`; immediate hop-1 self-loop (`GET /a -> 302 /a` via pre-seeded `visitedSet` $\rightarrow$ `502 redirect_loop_detected`) and `> maxHops` (`502 too_many_redirects`) fail closed (`0` stdout bytes, `| jq -e` exits `4`).
