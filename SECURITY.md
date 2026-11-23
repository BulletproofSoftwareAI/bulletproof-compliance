# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch. Older
releases do not receive backported fixes.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately via
[GitHub Security Advisories](https://github.com/BulletproofSoftwareAI/bulletproof-compliance/security/advisories/new)
("Report a vulnerability" on the repository's Security tab).

Include where possible:

1. **Affected component** — file, module, or endpoint
2. **Vulnerability class** — e.g. injection, SSRF, auth bypass, information disclosure
3. **Impact** — what an attacker can achieve
4. **Reproduction steps** — a minimal proof of concept
5. **Affected version** — git SHA or release tag

## Response Expectations

| Phase | Target |
|-------|--------|
| Acknowledgement | 3 business days |
| Triage and severity assignment | 7 days |
| Fix for critical/high issues | 30 days from triage |
| Coordinated disclosure | after a fix is available |

We support coordinated vulnerability disclosure and will credit reporters in
release notes unless anonymity is requested. We will not pursue legal action
against researchers acting in good faith under this policy.

## Scope Notes

- Vulnerabilities in third-party dependencies with an existing public CVE are
  tracked through the normal dependency-update workflow.
- Findings that require physical access to the host are out of scope.

## Known limitations

Accepted for now, each with the file it lives in and why.

- **A ledger rolled back to an older copy of itself is not detected at start**
  (`src/bpc/core/ledger.py`, `src/bpc/server/store.py`). The store remembers which ledger
  a data directory established (its anchor key and creation time), so a missing, empty or
  different ledger is refused. An older copy of the same ledger has the same identity and
  is accepted, and so is a ledger replaced together with its `server.sqlite`. Accepted:
  only a record kept outside the data directory can show this; the witness checkpoints
  are that record.
- **Missing `blobs/` or `documents/` directories are created again**
  (`src/bpc/server/setup.py`). The ledger entries still name what was in them, so the loss
  shows when an entry's evidence is opened, not at start. Accepted: the ledger, not the
  directories, is the audit record, and refusing to start would not bring the files back.
- **A ledger file that is not an SQLite database gives a traceback in the ordinary
  commands** (`src/bpc/server/cli.py`). `serve` and `init --check` refuse it with a plain
  message. Accepted: nothing is written or replaced; only the wording is poor.
- **A missing ledger signing key is created again by the commands other than `serve`**
  (`src/bpc/core/signing.py`, `FileSigner.load_or_create`). The new key is then refused
  as not the ledger's current key, so no entry is signed with it. Accepted: not silent,
  and nothing is appended.
- **The store connection is not closed when the ledger is then refused, nor when the app
  shuts down** (`src/bpc/server/app.py`, `open_services`). It stays open, with its
  `server.sqlite-wal` and `server.sqlite-shm` files, until the process ends. Accepted:
  `bpcd` exits right after either event, and the next start settles the files.
- **In the identity mode, every page on the frame's origin can use the portal's session**
  (`src/bpc/server/frame.py`, `docs/deploy.md` "Inside another product's frame"). The portal shares
  its origin with the frame and the other products the frame shows. `Path=/compliance/`,
  `SameSite=Strict` and `HttpOnly` do not separate pages of one origin: a script injected into any
  of them, together with the frame's own sign-in, could load portal pages, read their CSRF tokens
  and submit their forms. Accepted for the framed deployment by its owner (one sign-in, one
  origin). The limit is the TOTP step-up: no `human_mfa` record (gate decisions, signatures, risk
  acceptances, policy approvals, sign-offs, assignments) is written without a code from the
  authenticator in the same request, and "Connect a project" is off in this mode.
- **In the identity mode, the step-up lockout does not end access, and anyone with the frame's
  session can push other browsers' portal sessions out** (`src/bpc/server/stepup.py`,
  `src/bpc/server/store.py` `trim_sessions`; review c14 round 2, LOW 1 and 3). At the failure limit
  the session row is deleted, but the next request with a valid header opens a new one; the
  per-user throttle still refuses every step-up until the failures age out, so no `human_mfa` record
  passes the limit. The account keeps at most 20 live sessions, so 20 requests without the cookie
  replace the oldest browsers' rows: their open forms then fail the CSRF check and they get a new
  row on the next page. Accepted: both fail closed, and that client already holds the frame's
  sign-in, so the cost is availability only.
- **With `--step-up-totp-secret-file`, one TOTP code can pass twice: once at the frame's sign-in
  and once at a portal step-up** (`src/bpc/server/stepup.py`). Each side refuses a code it has
  already accepted, but they do not share that record, so within the code's 30-second step it can
  be used once on each side. Accepted by the owner (one authenticator entry for both, 2026-11-23):
  the code is still the same person's, and still proves the authenticator.
- **The sign-in log names an attempted account only by a per-process reference**
  (`src/bpc/server/portal.py`, `log_ref`, `login`, `logout`). A refused or throttled attempt logs
  `ref <12 hex>`, the HMAC-SHA256 of the normalised identifier under a key that is random per
  process and held nowhere else; a sign-in logs the account's id and that reference, a sign-out
  the account's id. Nothing typed reaches the log, so a password typed into the email field
  does not. The limit: a reference correlates the attempts of one run only (a restart draws a
  new key), and it cannot be turned back into an email, so tracing an attack to a named account
  needs a later sign-in by that account in the same run; otherwise only the client address is
  known. Throttled requests log
  one line each, without a limit, so a client that keeps sending them can grow the log.
  The address is quoted (`%r`). bpcd's own lines and
  uvicorn's error log go to stderr, and uvicorn's access log goes to stdout, so capping and
  rotating them is left to whatever collects the process output (Docker's log driver,
  journald).
