# Running bpcd with Docker

bpcd is one process on SQLite. `deploy/` holds a single image and a compose file that puts it behind
[Caddy](https://caddyserver.com/), which gets and renews the TLS certificate. Which host runs it is
your decision; the files assume only Docker and a DNS name pointing at the host.

| File | What it is |
|---|---|
| `deploy/Dockerfile` | the image (the compose files pull the release image built from it, `ghcr.io/bulletproofsoftwareai/bulletproof-compliance`, pinned by digest): Python 3.12 slim (Debian bookworm), Pango for PDFs, bpcd and its pinned dependencies, run as uid 10001 with pip removed |
| `deploy/constraints.txt` | every Python dependency pinned to the version the image was tested with |
| `deploy/compose.yaml` | Caddy plus bpcd; bpcd shares Caddy's network namespace and listens on 127.0.0.1 only |
| `deploy/Caddyfile` | one site, `{$BPCD_DOMAIN}`, reverse-proxied to bpcd |
| `deploy/compose.local.yaml` | bpcd alone on one machine, published on `127.0.0.1:${BPCD_PORT:-8740}`, no TLS proxy (README, "Try it on one machine") |

Both base images are pinned by digest: `python:3.12-slim-bookworm` (Python 3.12.16, published 2026-11-05) and
`caddy:2-alpine` (Caddy 2.11.7, as published on 2026-10-21).

## First run

```bash
cd deploy
export BPCD_DOMAIN=compliance.acme.com          # the DNS name of this host
docker compose pull     # the published 0.4.0 image, pinned by digest in the compose file
docker compose run --rm bpcd init --origin compliance.acme.com/acme --org "Acme Ltd" \
    --public-url https://compliance.acme.com --admin-email you@acme.com
```

`init` asks for the admin password twice (what you type is hidden), then prints an `otpauth://` URI.
Add it to an authenticator app and type the six-digit code the app shows. It prints
`Initialised /data. Back up /data/keys: it holds the ledger and seal keys.` and exits.

```bash
docker compose run --rm bpcd project add payments --name "Payments API" --repo acme/payments
BPC_GITHUB_TOKEN=<read-only token from your secrets manager> docker compose up -d
```

Open `https://compliance.acme.com/` and sign in. As admin, **Connect a project** in the top bar
mints an ingest token and shows the commands and workflow YAML for that project.

## Unattended setup

A platform that starts bpcd without a terminal (and may stop it at any moment) runs the same
commands on every start. Each one is safe to repeat and safe to kill:

```bash
bpcd token generate --out /run/bpcd/ingest-token --if-missing              # bpci_ token, 0600
bpcd token generate --kind summary --out /run/bpcd/summary-token --if-missing   # optional, bpcr_
bpcd --data-dir /data init --origin compliance.acme.com/acme --org "Acme Ltd" \
     --public-url https://compliance.acme.com --admin-email you@acme.com \
     --admin-password-file /run/secrets/admin-password --totp-secret-file /run/secrets/admin-totp \
     --no-timestamping --summary-token-file /run/bpcd/summary-token
bpcd --data-dir /data project add default --name "Default project" --exist-ok
bpcd --data-dir /data token register default --label platform --token-file /run/bpcd/ingest-token
bpcd --data-dir /data init --check        # exit 0: the setup is finished
```

- **The files.** The password file holds the password on one UTF-8 line (one trailing newline is
  removed; at least 12 characters). The TOTP secret file holds the raw RFC 6238 secret on one line,
  16 to 64 bytes once decoded, as base32 (the default: what an `otpauth://` URI carries,
  case-insensitive, `=` padding optional) or, with `--totp-secret-encoding base64url`, as unpadded
  base64url (43 characters for 32 bytes). A token file holds one token as bpcd mints it: `bpci_`
  (ingest) or `bpcr_` (summary), then 43 base64url characters, optionally one trailing newline.
  Errors name the file and never print its content. bpcd prints no secret.
- **File permissions.** Every one of these files is opened once, never through a symbolic link (give
  the file itself, not a link to it), and must be a regular file of at most 4096 bytes whose mode gives
  others no access and the group no write: `mode & 0o027` must be 0. So 0600, 0400, 0640 and 0440 are
  accepted, and 0644 is refused. Ownership is not checked, because a platform's secrets usually belong
  to another uid and reach bpcd through a group (0440 in a 0750 directory). `bpcd token generate`
  writes 0600, and `--if-missing` applies the same rule to a file it would keep.
- **bpcd's own files.** The ledger key, the seal key and `bpcd.init.json` are created by bpcd itself,
  0600, in its data directory as its own uid, and are never shared through a group. They are read the
  same way (one descriptor, never a symbolic link) but owner only: `mode & 0o077` must be 0, so 0600
  and 0400 pass and 0640 or 0440 are refused. Init, `init --check` and `bpcd serve` apply this one
  rule with the same message, so `--check` passes exactly the keys the server will use.
- **Directories.** The data directory may be a symbolic link you set up (to a volume path, say, even
  one init has yet to create). bpcd resolves it once at start and uses the target. Nothing beneath it
  may be a link: the data directory itself, `keys/`, `blobs/` and `documents/`, and every directory
  bpcd creates inside them, must be a real directory owned by bpcd's user that the group and others
  cannot write (0700, 0750 and 0755 pass; 0770 and 0775 are refused). The data directory itself (the
  target, when it is a link) must give the group and others no access at all, `mode & 0o077` must
  be 0: it holds `server.sqlite` (password hashes, the raw TOTP secrets) and the keys, so 0700 passes
  and 0750, 0755 and 0711 are refused, with `chmod 700 <data directory>` in the message. Init makes
  it 0700, and so does the Docker image. A file, FIFO or socket where a directory belongs is refused
  like a link, and the names bpcd keeps files at (settings, keys, databases, blobs, document files)
  must hold regular files. Init, `init --check`, serve and every other command refuse, naming the
  entry. Fix it with `chmod 700` on the data directory, `chown` and `chmod go-w` beneath it, or by
  replacing the entry with the directory or file it should be.
- **File modes.** bpcd sets the mode of every file and directory it creates, whatever your umask:
  both databases and their `-wal`, `-shm` and `-journal` 0600, the keys and `bpcd.init.json` 0600,
  blobs and document files 0400, the directories 0700, `bpcd.json` and `seal.crt` (no secrets) 0644.
  An auditor bundle and `population --out` are written 0600 wherever you tell bpcd to put them. A
  database an earlier version created 0644 is accepted and left as it is (the 0700 data directory
  protects it); stop bpcd and `chmod 600 <data directory>/*.sqlite*` to tighten it. Every file
  operation bpcd performs on the data directory, what it follows and the mode it creates, is listed
  in [data-directory-file-operations.md](data-directory-file-operations.md).
- **The init record.** `bpcd.init.json` (0600, in the data directory) is written by the first step
  and kept: the settings, the admin email, the admin password's scrypt hash and a salted HMAC of the
  TOTP secret, never a secret itself, and from the ledger-key step on the ledger key's id. Reruns
  compare the settings and both credential files with it. Back it up with the rest of the volume.
  If it is missing or unreadable, or holds another setup's key id, while anything other than the
  lock file, an empty `keys/` and bpcd's own temporary files (regular files named
  `.<file>.<8 random characters>.partial`) is in the data directory, init refuses and changes
  nothing. To recover, restore `bpcd.init.json` from a backup of this data directory, or remove the
  data directory (or empty it) and run init again to start over.
- **A killed init.** Rerun the same command. It finishes the setup: keys and the seal made before the
  kill are kept, and files are only ever whole. A rerun with different settings, or a different
  password or TOTP file, is refused naming the setting.
- **A finished setup.** The same init command exits 0 and changes nothing. A different origin, org,
  public URL, admin email, password file or TOTP file (or `tsa_url` / `summary_token_file` when their
  flags are given) exits 1 naming the setting: init never changes a finished setup. The files are
  compared with the init record, not with the admin's current account, so a password changed later
  does not make the unchanged command fail (and the command never resets it).
- **`init --check`** writes nothing, not even SQLite's `-shm` and `-wal` files, and works on a
  read-only data directory. It passes exactly when `bpcd serve` can start: both run the same
  startup check, with the loaders serve uses, over `bpcd.json`, the summary token file, the
  controls file, the ledger key, the seal key and certificate, the ledger database (its origin and
  current key) and the store. `bpcd serve` refuses to start, exit 1 and the same list, on any of
  them. On top of that, --check exits 1 when there is no enabled admin, or when `bpcd.init.json` is
  missing, unreadable, a symbolic link, readable by anyone but its owner, malformed or bound to
  another ledger key, because the same init command could then not be repeated. Serve does not
  need either of these to start.
- **Timestamping.** `--no-timestamping` writes `tsa_url: ""`, so bpcd makes no request to a TSA. Set
  it when the container has no internet access; otherwise each checkpoint run logs a failed request.
- **The summary credential.** With `summary_token_file` set, `GET /v1/summary` with
  `Authorization: Bearer <the bpcr_ token>` returns every project's record count, open gates and
  controls by status. The token opens nothing else and writes nothing. bpcd reads the file when it
  starts, so restart bpcd after replacing it. The summary is computed at most once per
  `summary_cache_seconds` (in `bpcd.json`, default 30), one computation at a time in one worker
  thread. Nobody else waits for it. While it runs, a request gets the previous result with
  `"stale": true` if that is younger than 10 x `summary_cache_seconds` (at least 60 s), otherwise
  `503` with `Retry-After: 5`. A fresh result says `"stale": false`. A computation still running
  after 120 s is abandoned: its caller gets the 503 and the next request starts a new one. With
  `summary_cache_seconds: 0` nothing is cached and nothing old is served: every request computes,
  and a request that arrives while a computation runs gets `503` with `Retry-After: 5`. A dashboard
  should show the last value it has on a 503 and retry.
- **Health.** `GET /readyz` reads the ledger and checks the newest global checkpoint's signature:
  200 when both work, 503 otherwise. It also reports `"timestamping": "on"` or `"off"`.
  `GET /health` is the suite's shared `health/v1` answer (bulletproof-marketplace
  `contracts/health-v1.md`), public and uncached: `{"contract":"health/v1","name":"compliance-server",
  "version":...,"status":...,"checks":[...]}`. Its `ledger` check (required) is `down` when the ledger
  cannot be read or its origin is not the configured one, and the answer is then 503. Its
  `timestamping` check (optional) is `off` without a TSA, `degraded` after the last timestamp request
  failed, else `ok`; it never makes the answer 503 and the route never calls the TSA.

## What the compose file does

- **TLS and client addresses.** Caddy terminates TLS. bpcd runs with
  `serve --host 127.0.0.1 --trusted-proxy 127.0.0.1`: only Caddy can reach it, and it takes the client
  address from Caddy's `X-Forwarded-For`. Caddy discards any `X-Forwarded-For` a client sends and
  sets the real peer address. This matters because the sign-in throttle counts failures per client
  address: without the flag every request would come from Caddy's address, and five failed sign-ins
  by anyone would lock everyone out for 15 minutes. Without `--trusted-proxy`, bpcd ignores forwarded
  headers entirely, so don't add the flag unless a proxy you control is the only way in.
  Failures also count per email address, with a higher limit: 20 failed sign-ins for one email within
  15 minutes, from any addresses, lock that user out of sign-in until they age out. One client address
  is stopped after its own five failures, so locking a user out takes at least four addresses.
- **Hardening.** The bpcd container has a read-only root filesystem, a tmpfs `/tmp`, no Linux
  capabilities and `no-new-privileges`. The only writable path is the `bpcd_data` volume at `/data`.
- **Health.** The image's `HEALTHCHECK` requests `/healthz` every 30 seconds.
- **Background jobs.** bpcd itself signs checkpoints every 60 seconds, runs the GitHub sync every
  5 minutes and, if `retention_days` is set in `/data/bpcd.json`, runs retention daily.

## Behind a reverse proxy the host already runs

If the host already serves other sites through nginx (or another proxy) on ports 80 and 443, skip Caddy:

```bash
cd deploy
docker compose -f compose.host-proxy.yaml pull
docker compose -f compose.host-proxy.yaml run --rm bpcd init ...   # as in First run
docker compose -f compose.host-proxy.yaml up -d
```

- **Network.** bpcd uses the host's network and listens on `127.0.0.1:8740` only. Set `BPCD_PORT` to change the port; the compose file passes it to the image's healthcheck too, and `proxy_pass` in `deploy/nginx-site.conf` must name the same port.
- **nginx.** `deploy/nginx-site.conf` is the nginx site. Replace the host name, then run `certbot --nginx -d <name>`. The site **sets** `X-Forwarded-For` to the peer address instead of appending to it, because bpcd trusts that header for the sign-in throttle.
- **After a reload,** check that the site answers or that nginx's error log has no new `emerg` line. A failed reconfigure can still exit 0.

## Inside another product's frame

bpcd's portal can be shown inside another product's page, on that product's origin and behind its
sign-in (the BPS.ai dashboard shows it at `/compliance/`). Everything is a `bpcd serve` option; none
is stored in `bpcd.json`, and with none of them bpcd is unchanged (`src/bpc/server/frame.py`).

```bash
bpcd serve --host 127.0.0.1 --port 8740 --public-url http://localhost:8080 --base-path /compliance \
  --frame-ancestors self --identity-key-file /secrets/compliance/identity-key \
  --identity-user admin@localhost --step-up-totp-secret-file /secrets/step-up/totp-secret
```

- **`--public-url`** overrides `bpcd.json`'s `public_url` for this run: the `Origin` a portal form
  must come from. Use it when the address can change between runs; `bpcd init` keeps comparing
  its own `--public-url` with the stored one, so keep that one fixed.
- **`--base-path /compliance`.** The proxy strips the prefix (Caddy `handle_path /compliance/*`),
  so bpcd's routes are unchanged; bpcd writes the prefix into every link, form and redirect, and
  sets its cookies with `Path=/compliance/`.
- **`--frame-ancestors self`** sends `frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN`
  instead of `'none'` and `DENY`. Only pages on the same origin can frame the portal.
- **The identity mode** (`--identity-key-file` with `--identity-user`). The frame's sign-in
  replaces the portal's: every portal request must carry exactly one header

      X-Bp-Identity: v1.<exp>.<subject>.<mac>

  where `exp` is unix seconds, at most 60 s ahead and not past (5 s of clock skew allowed ahead),
  `subject` is the base64url (unpadded) of `--identity-user` in lower case (bpcd lower-cases
  the option, so the frame must sign the lower-case email), and `mac` the base64url of
  HMAC-SHA256 under the key over `bp-identity/v1\ncompliance\n<exp>\n<subject as text>`. The key
  file holds 32 random bytes as unpadded base64url, under the same file rules as the other
  secrets (no link, nothing for others, no group write). `--identity-user` must be an active
  admin account, or bpcd does not start. Without a valid header a request has no session,
  whatever cookie it sends, so a sign-out in the frame ends access here within 65 s (the 60 s
  lifetime plus the skew allowance). In this mode `GET /login` answers 401, `POST /login` and
  `POST /logout` 403, and the "Connect a project" pages 404. bpcd keeps at most 20 live sessions
  for the account; a header without a session cookie opens a new one. Parsing is strict: one
  spelling per assertion (no surrounding space, no leading zero in `exp`, canonical base64url).
  The header must come only from the frame's own sign-in: the proxy removes any `X-Bp-Identity`
  a client sent before it adds its own.
- **The step-up stays.** The header stands in for the session only. A gate decision, signature,
  risk acceptance or any other `human_mfa` record still needs a TOTP code in the same request.
  `--step-up-totp-secret-file` checks those codes against the frame's TOTP secret (RFC 4648
  base32, 16 to 64 bytes) instead of the account's own, so one authenticator entry serves both.
  The file is read at every step-up: while it is absent (the frame's setup is not finished) the
  step-up is refused with "Finish setup at the dashboard first" and counts no failure. After too
  many wrong codes the step-up is refused for the account until the failures age out (15 minutes);
  in this mode that, not the end of the session, is the lockout, since a valid header opens a new one.

## Back up

Everything is in the `bpcd_data` volume: `ledger.sqlite`, `server.sqlite`, `blobs/`, `documents/`,
`bpcd.json` and `keys/`. `keys/` holds the ledger signing key and the organisation seal. Lose them and
you cannot sign new checkpoints or seal documents under the same identity; leak them and someone else
can. Back the volume up with bpcd stopped, or copy the SQLite files with `sqlite3 .backup`.

After its first start, `server.sqlite` remembers which ledger the data directory has. If
`ledger.sqlite` is then missing, empty or a different ledger, `bpcd init --check`, `bpcd serve` and
every command that opens the ledger exit 1 and say so; none of them begins a new ledger. Put
`ledger.sqlite` back from the backup. To start over on purpose, with no history, remove the whole
data directory (everything in the volume) and run `init` again; removing `ledger.sqlite` alone does
not reset bpcd.

Auditors pin the ledger's anchor key. Until the first key rotation it is the key served at
`https://compliance.acme.com/.well-known/jwks.json` (the `x` value). Note it right after `init` and
publish it somewhere independent of the server, for example in the witness repository.

## Upgrade

```bash
git pull
docker compose pull     # the published 0.4.0 image, pinned by digest in the compose file
docker compose up -d
```

## Changing dependencies

The pinned dependency set is `deploy/constraints.txt`. Dependency scanners that look for a lockfile by name
(`trivy fs`, for example) do not read that file and see only the version ranges in `pyproject.toml`, so scan
the pins explicitly: copy `deploy/constraints.txt` into an empty directory as `requirements.txt` and run
`trivy fs` on that directory.

After editing `pyproject.toml`, regenerate the pins inside the same base image and rebuild:

```bash
PY=python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
docker run --rm -v "$PWD":/src:ro $PY sh -c 'mkdir /tmp/b && cp -r /src/pyproject.toml /src/README.md /src/LICENSE /src/NOTICE /src/src /tmp/b/ && cd /tmp/b && pip install -q --root-user-action=ignore ".[server]" >/dev/null && pip freeze --exclude bulletproof-compliance' > deploy/constraints.txt
```

## The image's own SBOM and vulnerabilities (2026-10-26)

The image's SBOM was generated with Syft 1.55.0 (CycloneDX 1.7, 3,670 components; it validates against
the vendored CycloneDX 1.7 schema) and scanned with Grype 0.121.0:

- **Python packages: no known vulnerabilities.** The scan found two in the dependencies first pinned,
  so they were upgraded: WeasyPrint 69.0 → 70.0 (GHSA-r543-q48m-4c9j, EPS images reaching Ghostscript;
  GHSA-jf6q-chmf-3h3v, SSRF) and cryptography 49.0.0 → 50.0.2 (GHSA-g6cj-pr64-35w5, PKCS#7
  decryption oracle). None was reachable: the image has no Ghostscript, the PDF renderer refuses every
  URL fetch (`bpc.docs.pdf`), and bpcd never decrypts PKCS#7. The base image's pip had five
  advisories; pip is now removed from the image.
- **Debian bookworm packages:** 301 matches, which Debian marks `wont-fix` or `not-fixed`. 4 are
  rated critical (glib, glibc, SQLite) and none has a fixed package to install.
- **CPython 3.12.15:** 7 Medium or Negligible CVEs that the scanner lists as fixed only in 3.13 or
  later (base64 decoding, imaplib, poplib, `tempfile.TemporaryDirectory` clean-up, `http.cookies`).
  bpcd uses none of imaplib, poplib or `http.cookies`.

**Update 2026-10-29.** The Debian bullet above no longer holds as written: Debian later fixed
CVE-2026-84782 in openssl/libssl3 (`3.0.22-1~deb12u2`). The Dockerfile now runs `apt-get upgrade` at
build time, so every OS fix Debian has published lands in the image. The current HIGH/CRITICAL list
(Trivy, 2026-11-28, the 0.1.0.dev14 image) is in [SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md):
111 OS findings (3 critical, 108 high) with no fixed package, and none in the Python dependencies (it was
70 on 2026-10-29). A newer release image (or your own build of `deploy/Dockerfile`) picks up new fixes.

The SBOM/VEX bundle document only accepts SBOMs uploaded by CI with a GitHub OIDC token, so the
product's own SBOM/VEX bundle and SSDF conformance report come from `.github/workflows/compliance.yml`:
on each push to `main` it sends its test run, SBOM and scan to the bpcd named by the repository
variables `BPC_SERVER` and `BPC_PROJECT`, and skips sending while `BPC_SERVER` is empty.
