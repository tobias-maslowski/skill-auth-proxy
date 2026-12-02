# ADR 0013: Multi-Step Cookie Login & TOTP Second Factor

- **Status:** Accepted (`v0.8.0`)
- **Date:** 2026-12-02
- **Builds On:** `ADR-0008` (Hardened Profile & Cookie Sessions), `ADR-0003` (Pluggable Secret Providers)

## Context and Problem Statement
A Jira Data Center instance protected by a third-party two-factor add-on (Secure Login) enforces the second factor on every session, including Personal Access Tokens: an authenticated request is answered with `302` to a PIN page. A declarative cookie login (`ADR-0008`) is a single `POST`, so it cannot submit a one-time PIN, and the PIN must be derived from a seed that `sap` never exposes to the agent.

Observed flow (Jira DC 11.3 + Secure Login):

1. `POST /jira/rest/tsv/1.0/authenticate` with JSON credentials starts a half-authenticated session (`JSESSIONID`).
2. `GET /jira/` is answered with `302` to the PIN page, which arms the second-factor filter. Posting the PIN without this step returns `500`.
3. `POST /jira/plugins/servlet/twofactor/public/pinvalidation` with form `2fpin=<6 digits>&atl_token=$atl_token&twofalogin=pinlogin` returns `302 /jira/`; the session is now fully authenticated.

## Decision
`sap` stays product-agnostic. The cookie login gains two generic capabilities; everything Jira-specific lives in the binding.

* **`auth.login.then` (optional, 1..2 steps).** Ordered follow-up requests on the same `(bindingId, origin)` cookie session. A step has `url` (same origin as the binding), `method` (`GET` or `POST`, default `POST`), `format`, `fields`, `totp`, `extraParams`, `headers`, `successStatuses`, and `successLocation`. `GET` steps carry no body, fields, or extraParams. Each step sends the jar's matching `Cookie` header and ingests its `Set-Cookie` headers through the same validation as the initial login. A step failure evicts the session and retires the scrubbed secrets.
* **`totp` (on the login or any step).** A map of payload key to vault field name. The field holds a base32 seed (spaces/dashes tolerated) or an `otpauth://` URI. `sap` computes RFC 6238 codes (HMAC-SHA1, 6 digits, 30 s) with `node:crypto` at request time, so the code is minted just before it is sent. Other algorithms or digit counts are out of scope.
* **Secret hygiene.** The seed is added to the partition's scrubbed secrets (all encodings), like any login field. An invalid seed fails with `totp_seed_invalid` before any login request is sent. Seeds and codes never appear in errors, audit logs, or responses. Errors for a step name only its index (`then[1]`). The bare base32 secret is scrubbed too, even when the vault stores an `otpauth://` URI. `otpauth` URIs that are not `totp`, or that set `algorithm` other than SHA1, `digits` other than 6, or `period` other than 30, are rejected as `totp_seed_invalid`. Tokens from every login response are registered for scrubbing as soon as the response arrives, so they stay covered if a later step fails. The 6-digit codes themselves are deliberately not scrubbed: they expire within ~30 s, and the scrubber's 8-byte minimum avoids redacting ordinary short values.
* **`successLocation` (step only).** An absolute same-origin path (no query or fragment). When set, the step's `Location` header must resolve to that origin and path; otherwise the step fails with `cookie_login_rejected`. It proves the second factor was accepted rather than bounced back to the challenge, because a status code and pre-existing cookies cannot. Not set means status-only checking.
* **Session visibility.** While a multi-step login is in flight the partition is marked pending: no other request or `/__ready` treats it as a valid session until every step and final check has passed.
* **Setup and doctor.** `sap setup` lists every vault field used by the login, its steps, and their `totp` fields. `sap doctor --vault` checks field presence and seed validity without sending a login.

Minimal binding shape:

```json
"auth": {
  "type": "cookie",
  "login": {
    "url": "https://host/jira/rest/tsv/1.0/authenticate?os_authType=none",
    "fields": { "username": "username", "password": "password" },
    "extraParams": { "rememberMe": false, "targetUrl": "", "captchaId": "" },
    "requiredCookies": ["JSESSIONID"],
    "then": [
      { "url": "https://host/jira/", "method": "GET", "successStatuses": [302] },
      { "url": "https://host/jira/plugins/servlet/twofactor/public/pinvalidation", "format": "form",
        "extraParams": { "atl_token": "$atl_token", "twofalogin": "pinlogin" },
        "totp": { "2fpin": "2fa-secret" }, "successStatuses": [302] }
    ]
  }
}
```

## Security Consequences
* The agent still never sees credentials, the seed, session cookies, or codes; `Cookie` stays a forbidden request header.
* Holding the TOTP seed together with the password in one vault item collapses the second factor into the same trust domain as the first. This is an accepted trade-off for non-interactive access; use a dedicated low-privilege account and a policy that confines the binding.
* A code is valid for about 30 s. Re-login after session expiry or a `401` mints a fresh code; the existing 60 s re-login rate limit also bounds PIN attempts after a proxied `401`. Callers queued behind a failed login re-check the failure backoff inside the session lock and do not resubmit a PIN. An explicit `sap unlock` deliberately bypasses the backoff, so repeated unlocks can resend credentials; the same code is resent if they fall in one 30 s window.
* Steps are same-origin only (`origin` of the binding), use `redirect: "manual"`, and are bounded to 2 steps.
