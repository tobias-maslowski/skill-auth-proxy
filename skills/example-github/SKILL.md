---
name: example-github
description: Query GitHub repositories and issues safely through skill-auth-proxy (`sap`) without exposing tokens to the agent shell.
---

# Example GitHub HTTP Skill

Use `sap` to call the GitHub REST API directly by its `https://api.github.com` URL. Always pipe JSON responses through `jq -e` so HTTP `>= 300` responses (which emit 0 bytes to `stdout` and structured JSON to `stderr`) fail fast.

## Prerequisites
1. Configure a `github-personal` binding in `~/.config/skill-auth-proxy/hosts.json` (`0600`) with `origin: "https://api.github.com"`.
2. On the corresponding 1Password item, add a custom text field `sap_allowed_origin` set to `https://api.github.com`.
3. Run `sap doctor` to verify permissions and configured bindings.
4. If multiple bindings share `https://api.github.com`, pass `-b <bindingId>` (e.g. `sap -b github-personal get ...`).

## Common Operations

### List authenticated user repositories
```bash
sap get 'https://api.github.com/user/repos?per_page=20&sort=updated' \
  -H 'Accept: application/vnd.github+json' \
  -H 'X-GitHub-Api-Version: 2022-11-28' \
  | jq -e '.[].full_name'
```

### Fetch repository metadata
```bash
sap get 'https://api.github.com/repos/OWNER/REPO' \
  -H 'Accept: application/vnd.github+json' \
  -H 'X-GitHub-Api-Version: 2022-11-28' \
  | jq -e '{full_name, default_branch, open_issues_count}'
```

### List open issues
```bash
sap get 'https://api.github.com/repos/OWNER/REPO/issues?state=open&per_page=20' \
  -H 'Accept: application/vnd.github+json' \
  -H 'X-GitHub-Api-Version: 2022-11-28' \
  | jq -e '.[] | {number, title}'
```
