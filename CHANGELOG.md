# Changelog

All notable changes to bulletproof-compliance. Versions follow [PEP 440](https://peps.python.org/pep-0440/)
(`pyproject.toml` is the version source).

## 0.5.1 — 2027-01-01 Clear messages for lost ledger files

### Changed

- **New overview picture, briefing and slide deck for 0.5.0,** and the README shows them. The video in `media/` is an older one.
- **Throttled sign-ins log at most 20 lines per one-minute window,** and the next window says how many were left out. Each one logged a line before.

### Fixed

- **A command no longer creates a new ledger signing key when the data directory already has a ledger.** It stops and
  asks for the key from a backup. The new key was refused before, but it stayed in place of the missing one. Without a
  ledger it still creates the key.
- **A lost `blobs/` or `documents/` directory is reported** with a warning when the ledger is opened.
- **A ledger or store file that is not an SQLite database gives a short message** in every command, not a traceback.
- The store database is closed when the server stops and when the ledger is refused.

## 0.5.0 — 2026-12-30 A light or dark choice, and whole requirement texts

### Added

- **The portal follows a light or dark choice.** `data-theme="light"` or `"dark"` on `<html>` wins over the system
  setting, so a page on the same origin that frames the portal can pass on its own choice. Without it the pages follow
  the system setting as before. Print stays light.

### Fixed

- **A dossier has edition 4 only for proposed references to a law that it shows.** A proposed reference to another
  installed law was enough before. Dossiers already made as edition 4 for that reason still verify. For a dossier of
  edition 3, `verify` no longer warns about a proposed reference to a law that the dossier does not show.
- **`bpc controls --framework` prints the whole text of each requirement that is not met.** For a framework that is not
  a law it stopped after 90 characters without saying so. Requirements that are met are still not listed.
- **`bpc laws --check` reads only regular files of the project, up to 5 MiB,** as `bpc report` does. It followed
  symbolic links out of the project, took a broken link as an absent file, and waited on a named pipe. All of these
  are now errors, and a linked `.conductor` folder is one too.

## 0.4.2 — 2026-12-29 Evidence age, confirmed deliveries and whole names

Update the server before the Action: only a server of this version confirms which record it already holds.

### Fixed

- **Evidence that arrives late no longer counts as new.** A control's freshness window started when a record arrived, so
  an old scan sent after an outage counted as a fresh one. It now starts at the time the sender gave, if that is before the
  arrival; a later, missing or unreadable time changes nothing. A control can turn stale by this, and a document made
  again from an earlier checkpoint can show that too.
- **`action/resend` counts a kept record as delivered only when the server says that it has this evidence.** Any 409
  counted before, also when another record had the key. The server now adds `already_stored` to the 409 it gives a
  GitHub Actions run; a record that names another time, or none, does not confirm one that names its time. When that is `false` or missing, the step
  fails, also with `on-unreachable: warn`, and names the key. A server up to 0.4.1 does not send it, so update the
  server before the Action.
- **`bpc laws --check` reads a tracker whose requirements are keyed by id**, as `bpc report` does. It said that the file
  had no list of requirements.
- **Changed and failed tests are found by their whole names.** `./tests/test_a.py::test_x` was not recognised as
  `tests/test_a.py::test_x`, and long names were compared as shortened for display. So a changed test could still
  prove a requirement through JUnit, and a failed rule could be missed for its file. A leading `./` now makes no
  difference. Paths are not resolved otherwise. When
  this changes what a dossier says, it has edition 6: bpc 0.4.1 says that it was made by a newer bpc and does not
  check it. Every other dossier is made as before, and dossiers made by earlier releases still verify, with a warning
  where the outcome would differ.
- **The Markdown conformance report and POA&M call the date of the newest evidence by its name.** They said "received", but
  the date is the time the sender gave when that is before the arrival.
- **A repeated request whose stored attachment is damaged is a conflict (409).** The server compared the request with the
  record's commitment only, answered 200, and the sender took the attachment for stored.
- **Timestamps are written in ASCII digits.** The server took other Unicode digits in `client_ts`, which sort after every
  ASCII date. Records that have them still verify, and count from the time they name.

### Changed

- **The server keeps the idempotency keys `gha:…` for GitHub Actions runs and `gh:…` for the GitHub sync.** An ingest token
  that sends either gets 403, and so does a run that sends a `gh:` key. Such a key can be worked out beforehand, and a
  record that had it first kept the real one out.

## 0.4.1 — 2026-12-26 Kept evidence and dossier checks

### Fixed

- **`action/resend` no longer fails a run in which nothing was kept.** With `kept` given as the outputs of the
  `action/ingest` steps, every healthy run failed, because those outputs are then empty. The step now passes and says
  that there is nothing to send. If `kept` is empty but the run did keep records, it still fails, sends nothing and
  says how many it found, so a mistyped output name cannot hide missing evidence.
- **`action/resend` names a downloaded file that it cannot read as a problem.** Very deeply nested JSON, a broken link
  or a folder with a `.json` name ended the step with a Python traceback and no error line.
  A link to a folder was passed over and is now counted as well.
- **`bpc dossier build` reads scans and attachments in every encoding JSON may have** when it looks for gitleaks
  findings that hold a secret, also with a byte-order mark. A `--scan` file that looks like JSON and cannot be read is
  now refused; before, it was copied as an unknown format. A report with one JSON value per line needs the ending
  `.jsonl` or `.ndjson`; each line is checked for such findings, and a line of a `--scan` file that cannot be read is
  refused too.
- **`bpc dossier build` refuses a report whose findings or author names it would leave out:** one in UTF-16 or UTF-32
  or with a byte-order mark, and gitleaks findings that name commit authors in a file with one JSON value per line. The
  message says how to write the report.
- **`bpc dossier verify --require-complete` fails when tracker entries have no id or share one**, also for a dossier
  made by an earlier release. Entries without an id are not in the matrix, so before only a note mentioned them.
- **Requirements that share an id no longer count as proven.** One test could prove all of them. The dossier now names
  the id, and has edition 5: bpc 0.4.0 says that it was made by a newer bpc and does not check it. Every other dossier
  is made as before, and dossiers made by earlier releases still verify, with a warning if ids are shared; only `--require-complete` fails then.

## 0.4.0 — 2026-12-25 Laws a requirement can cite, and who chose the reference

### Added

- **`bpc laws` lists what a build requirement can cite.** With a law's id it prints the entries, each with what
  supports it and what evidence cannot show. `bpc laws --check --path DIR` exits 1 when a design rule or a requirement
  cites an entry that does not exist.
- **Reports say when an agent chose a reference to a law.** A requirement's `legal_refs_proposed` lists those
  references; `bpc report` and the dossier say beside each one that no person has confirmed it. A value in
  that list that is not exactly one of the requirement's `legal_refs` is refused, also by `bpc laws --check`, because
  the reference it was meant for would look confirmed. A dossier that shows
  such a reference has edition 4: bpc 0.3.0 says that it was made by a newer bpc and does not check it. Every
  other dossier is made as before.
- **CI evidence can be sent later when the server gives no answer.** `action/ingest` tries three times
  instead of once. With the new input `on-unreachable: warn` the step then passes with a warning and keeps the
  record as a build artifact, and the new `action/resend` sends it from the same run, also days later. The default
  stays `fail`. A refused record always fails the step. On a public repository the kept record can be read by
  anyone signed in to GitHub, the attached file included.

### Changed

- **`action/ingest`: the legs of a matrix no longer collide.** Two legs that sent different results under the same
  name got HTTP 409 for the second one. The record's key now also holds a fingerprint of the content.
- **`action/ingest` shows only an error text sent as JSON, as the server does.** The HTML page of a proxy in between
  is left out, because it can name hosts.

## 0.3.0 — 2026-12-22 The GDPR as evidence, a stricter proof dossier, the amended EU AI Act

A minor release that also fixes a fault in 0.2.0. What to know before upgrading:

- **Fault in 0.2.0: a skipped test could still count as proven.** When a requirement had several tests, `bpc dossier`
  called it "Proven" as soon as one had passed, even if the others were skipped in every run. Build dossiers made
  with 0.2.0 again if you rely on them: 0.2.0's own `verify` does not show the fault, this one warns of it.
- **A dossier built again can prove less than before.** Every test linked to a requirement must now pass, and a
  test counts only for the id its name really carries. Dossiers made by 0.2.0 still verify, with a warning.
- **`legal_refs` in `BRD-tracker.json` now has a meaning.** A value that names no entry of a law stops `bpc report`
  and `bpc dossier build`.
- **EU AI Act reports change their text.** Reports already issued stay as they are.

Review: reviewed by Claude only, scan by other models to follow.

### Fixed

- **`bpc dossier`: a JavaScript or TypeScript test could never prove a requirement.** Requirement ids were
  only recognised as Python writes them (`test_FR_2_...`), so a title such as `FR-2: rejects bad urls` matched
  nothing, and a listed `.ts` or `.js` test file kept its requirement at "No passing test" whatever ran. Both
  now count (see below).
- **`bpc dossier`: a requirement counted as proven when only one of its tests had passed.** Now every linked
  test must pass; one that was skipped in every run keeps the requirement at "Not proven". A test whose
  JUnit suite names another commit than the build's (a `commit` property) no longer counts, and the dossier's
  notes say so. A test counts only for the id its name really carries, so a requirement whose id is the end of a longer one can
  lose its "proven" when a dossier is built again. A recorded check that names other code than the build's (`--commit`, or `--fingerprint`) no
  longer passes, also with `--check`. Dossiers made before keep the rule they were made with.

- **`bpc dossier`: tests that JUnit marks as not run, and failures in an XML namespace, counted as passed.** Two
  test names that differ only after the length shown, or in spaces, also counted as one. Both are fixed.
- **`bpc dossier`: control characters in a name could change what a terminal or the document shows.** They are
  now shown as `[U+001B]`.
- **The plugin's lock file fits its release again.** On `main` since 0.2.0, `plugin/bpc.lock` named the tag `v0.2.0`
  with the digest of newer source, which the plugin's launcher refuses. It now names `v0.3.0` and that tag's source.
  Install the plugin from a release tag, not from `main`.

### Changed

- **EU AI Act catalog brought up to Regulation (EU) 2026/1744** (OJ L, 2026/1744, 24.7.2026). Article 4 now asks
  for measures that support AI literacy, without a set level per person; its summary said staff must have
  sufficient literacy. The conformance report names the text used and the new dates of application (the
  high-risk requirements from 2 December 2027 or 2 August 2028) and the articles that hold exceptions to them.
  The summaries of Articles 5, 11, 20, 49, 50, 53, 72 and 73 left out a condition and now name it. The 24 requirement ids
  and their mappings are unchanged. Reports already issued keep the old text and stay valid as issued; issue
  the EU AI Act report again to get the new one. An old report can be rebuilt byte for byte only with a version
  that carries the same catalog and notes. The OSCAL export carries the new catalog hash, not
  the dates.

### Added

- **Proof dossier: more sources, and unsigned dossiers.** `bpc dossier build` takes design rules with their
  recorded red and green runs (`--design`, format `bulletproof.design-run.v1`), and a check record without
  its output (`--check-record`, commands only). JavaScript and TypeScript tests are matched to requirements by
  title (`FR-2: rejects bad urls`) and by file path. `--unsigned` makes a dossier marked UNSIGNED in its first
  line, and `verify --unsigned` (in Python: `verify_dossier(..., unsigned=True)`) checks it against its own evidence without ever printing VERIFIED or exiting 0. A dossier can be built from recorded checks or a green design run without
  JUnit. The document now says that the link between a test and a requirement is the builder's claim.
- **Proof dossier: dropped findings and changed tests are shown.** With the design gate's summary attached, the document lists
  every finding the operator dropped, with the question, the operator's words and the time. A requirement whose design rule
  passed with a test that changed after its first run is "Passed, test changed, review not recorded": counted apart
  (`unreviewed` in the summary, only when there is one) and not as proven.
- **Dossiers stay verifiable when bpc changes.** Each carries the edition of its rules and text (now 3), and
  `verify` works it out and renders it by that edition. A dossier made by 0.2.0 verifies, with a warning that
  its rules were looser; one of a newer edition asks for a newer bpc and is not called changed.

- **GDPR, and laws as data files** (`src/bpc/controls/catalogs/law/gdpr-2016-679.json`, `controls/laws.py`).
  40 paragraphs and points of Regulation (EU) 2016/679 that software evidence can speak to, each with what
  supports it, what evidence cannot show and what stays an organisational or legal duty, checked against the
  Official Journal text on 2026-12-22. The states are "evidence shown", "evidence incomplete" and "no
  evidence", never "met". A build requirement cites an entry with `legal_refs` in `BRD-tracker.json`; a
  reference to no entry is an error. `bpc dossier build --framework gdpr-2016-679` adds the table to the signed
  dossier and `verify` works it out again; a dossier made without the flag is unchanged. `bpc report`, the
  evidence report of the server, `bpc controls` and the MCP tool `requirement_status`
  show the same entries. The project overview counts them; the action plan (POA&M) names the
  entries its open controls speak to, with their limits and duties. Another law needs only its own file. A broken law file stops every `bpc` and `bpcd`
  command by name. In `bpc report --format json` laws stand under `laws`, beside `frameworks`. If a tracker
  already has `legal_refs` with free text, `bpc report` and `bpc dossier build` now stop at it; use an entry's id.
- **Recorded checks in the proof dossier** (`bpc dossier build --check RECORD.json`, repeatable). A
  record is one run of a declared check command or of a guard hook, in conductor-kernel's
  `bulletproof.recorded-run.v1` format (program plan row W4-9): the command, its exit code, the SHA-256
  of its output and the code it ran on. The record and its output (named by the record, beside it) are
  copied under `evidence/checks/`; `build` refuses an output without the recorded hash and size, a
  record in another format or with no valid check name, an output name that is not a plain file name, and a
  hook record whose decision is not what its recorded output says. The dossier shows a
  "Recorded checks" table and a result line naming each refused check; a check counts as passed only when
  the record says passed, the exit code is 0, it did not time out, it did not change the code while it ran
  and no hook denied or blocked.
  `verify` works the rows out again from the copied records (a doctored verdict fails even when
  re-signed), prints the counts, and with `--require-complete` also fails a dossier with a refused check.
  A dossier made without `--check` has no `checks` field and verifies as before: the 0.2.0 dossier of a
  real build verifies unchanged. Used by the W7-8 planted-flaw demo to record each refusal.

## 0.2.0 — 2026-12-20 `GET /health` in health/v1 shape, and `bpc dossier`

A minor release: it adds a public endpoint and a `bpc` command and changes nothing that exists.
`/healthz` and `/readyz` answer as before.

### Added

- **`bpc dossier`: a signed proof dossier per build, and its offline verifier** (`src/bpc/dossier.py`,
  program plan row W7-7). `build` joins a conductor build's requirements to the tests that check them,
  the recorded JUnit run, scans and recorded gate verdicts into `dossier.md` (for a non-engineer) and
  `dossier.json`, copies every cited file under `evidence/`, and signs a sorted SHA-256 manifest of the
  folder as a DSSE envelope with Ed25519 (`core/signing.py`). `verify` needs only a pinned public key and
  no network; it rejects a changed line, a wrong key, a missing, added or linked file, reordered entries,
  a document that is not what the model renders to, and a model that does not follow from its own
  evidence even when re-signed. `keygen` makes a 0600 PEM key. `build` refuses gitleaks output (JSON or
  SARIF, scan or attachment) that holds unredacted secrets, and a requirement is proven only when every
  test file the tracker lists for it had a test that ran. No new dependency. Tests in
  `tests/dossier/`.

- **`GET /health` in the suite's `health/v1` shape** (bulletproof-marketplace `contracts/health-v1.md`):
  `contract`, `name` (`compliance-server`, the catalog's name), `version`, `status` and two checks.
  `ledger` (required) reads the ledger's metadata once and is `down` when it cannot be read or its origin
  is not the configured one; it does not check signatures (that stays `/readyz`). `timestamping`
  (optional) is `off` without a TSA, `degraded` after a failed timestamp request and `ok` after a stored
  one, from in-process state only: the TSA is never called by the route. Public like `/healthz`,
  `Cache-Control: no-store`, HTTP 503 only when down; no detail names a project, path or URL. `/healthz`
  and `/readyz` are unchanged. Conformance tests in `tests/server/test_health_v1.py`.

### Changes

- **Docs and media**: `media/` holds the system-overview set (a slide deck, a briefing document and
  an explainer video, generated from the README) (#37), and `docs/media/infographic.png` is
  regenerated in the suite's shared layout (#36).
- **CI fast path for docs-only pull requests** (`.github/workflows/compliance.yml`, #38): a `changes`
  job skips the build and test jobs when every changed file is docs or media; their required checks
  count as passed. Pushes and other pull requests run in full.

## 0.1.1 — 2026-12-13 `bp-audit`, the per-build audit timeline

### Added

- **`bp-audit`: one ordered, verifiable timeline per build** (`src/bpc/audit/`). Reads whatever
  audit trails exist for one build or Claude Code session (an auditor bundle, an authz-broker
  ledger export, governance's audit.db, the validation gate's verdicts, the conductor kernel's
  audit file, the event router's routing log, memory's guardrail proofs, bp-chain v1 exports and
  the session transcript), verifies every hash chain and signature it can, merges them by time
  and exports hash-chained JSONL (optionally closed by a signed C2SP checkpoint) and a Markdown
  report. Read-only, no new dependency. Design and the bp-chain v1 trail format:
  `docs/design/2026-12-11-per-build-audit-view-design.md`.

### Changes

- **The compose files pull the 0.1.0 image from the organisation's namespace**:
  `deploy/compose.yaml`, `deploy/compose.local.yaml` and `deploy/compose.host-proxy.yaml` name
  `ghcr.io/bulletproofsoftwareai/bulletproof-compliance:0.1.0@sha256:287cf0ca…ddb30641`, the
  digest the release workflow recorded in the v0.1.0 release's `image-digest.txt` (signed
  keyless by the shared `tool-release` workflow). They pulled 0.1.0.dev15 from the
  `bulletproofsoftware-ai` namespace before; `docs/deploy.md` names the new namespace.

## 0.1.0 — 2026-12-11 The first stable release: `bpc report`, and a plugin that installs bpc

The plugin a catalog serves from this tag installs `bpc` on first use: `plugin/bpc.lock` pins
tag `v0.1.0` and the sha256 of its source (`python3 tools/pin_plugin_source.py --check`). It is
also the first release whose image is built, scanned, signed and published by the shared
`tool-release` workflow (`.github/workflows/release.yml`, #29), so the image is
`ghcr.io/bulletproofsoftwareai/bulletproof-compliance:0.1.0`, in the organisation's namespace.
The compose files under `deploy/` still pull 0.1.0.dev15 from the old namespace; they move to
this release's image, by digest, in a commit made after it, as the setup pins do.

### Release

- Version 0.1.0 in `pyproject.toml` and `plugin/.claude-plugin/plugin.json` (it was
  0.1.0.dev15 and 0.1.0-dev.15); `plugin/bpc.lock` rewritten for tag `v0.1.0`; the
  `deploy/Dockerfile` build comment and the README status line read 0.1.0.

### Changes

- **`bpc report`: a control-mapped compliance report for one conductor build, with no server**
  (`src/bpc/buildreport.py`, `src/bpc/controls/build_controls.json`). It reads the build's own
  `conductor-state.json`, `BRD-tracker.json`, `.conductor/change-log.jsonl` and
  `compliance-evidence/attestations/`, judges thirteen build controls (`pass`, `fail`, `no evidence`)
  and rolls them up to every framework catalog; `--build`, `--path`, `--framework`,
  `--format markdown|json`, `--out`, `--check`. It opens with the yardstick: a verdict for NIST SSDF,
  OWASP ASVS 5.0.0 Level 2 and SLSA Build Level 2, with how many of each one's requirements build
  evidence reaches. No evidence exits 3 and lists what is missing. All results are declared evidence
  and the report says so.
- **New framework catalog `owasp-asvs-5.0`**: OWASP ASVS 5.0.0 chapter V15, Levels 1 and 2 (13
  requirements, ids `V15.x.y`), identifiers plus our own summaries (`tools/build_catalogs.py`).
  bpcd lists it with the others. The server's default controls map to it in two places, so its
  OSCAL export and conformance report cover it: BPC-SCAN-01 to V15.2.1 and BPC-SBOM-01 to V15.1.2
  (both intersects-with). The default control set's version moves from 2026.10.3 to 2026.12.1.
- **The plugin hook is no longer a silent no-op** (`plugin/hooks/bpc-hook.sh`,
  `src/bpc/client/hooks.py`). At session start, without bpc it installs bpc in the background and
  says so to the user and the agent, with the last failure if any; with bpc but no server connection
  it says the session is not recorded and points at `bpc report`. It still always exits 0.
- **The plugin installs `bpc` on first use** (`plugin/bin/bpc`, `plugin/bpc.lock`,
  `plugin/lib/source_digest.py`): the source at the lock's release tag, of which only the files the
  digest covers are copied out and installed, and only if their sha256 matches the lock;
  dependencies at the constraints' versions, in a private environment. A lock left by a killed
  install is taken over. New skill `build-compliance-report`. `tools/pin_plugin_source.py --write`
  keeps the lock in step; a test checks it, and the new tag workflow `plugin-release` checks that a
  release tag's lock pins that tag's own source.
- Tests: `tests/buildreport/` with a fixture build and its report committed as goldens
  (`tests/buildreport/golden/sample-build.md` and `.json`); CI job `zero-sibling` runs
  `tools/zero_sibling_report_check.sh`, the plugin alone on a clean runner with no other
  Bulletproof tool: install from the pinned tag (the real one when it is released with this source),
  the report equal to the golden, and exit 3 with the missing list for an empty project; then the
  launcher's install test, including a planted `setup.py` that must never run.

## 0.1.0.dev15 — 2026-11-28 One-machine install; setup pinned to dev14

No change to bpcd's code or its dependencies. A one-machine Docker install, the setup pins
moved to the last release, and README wording.

### Changes

- **The setup instructions pin v0.1.0.dev14** (#23): `src/bpc/release.py`, the README client
  install line and Action reference, and `action/witness/witness-workflow.yml` name commit
  `74d6417de2d900cbad55edcc4acf11c4d0b127ae`, the commit tag `v0.1.0.dev14` peels to (they
  named dev12 before). They move to this release in a commit made after it, as before.
- **`deploy/compose.local.yaml`** (#23): bpcd alone on `127.0.0.1:${BPCD_PORT:-8740}`, no TLS
  proxy, the same hardening as `deploy/compose.yaml`, for a first run on one machine (Docker
  Desktop works). README "Try it on one machine" is its quick start.
- README: the plugin's install path through the suite catalog
  (`bulletproof-compliance@bulletproof`) and a link to the suite's shared port table (#23); the
  status line says the package is not on PyPI and is installed from this repository, and the
  suite's v1.0.0 is published and pins v0.1.0.dev14 (#22).
- The image tags in `deploy/compose.yaml`, `deploy/compose.host-proxy.yaml`,
  `deploy/compose.local.yaml` and the `deploy/Dockerfile` build comment read 0.1.0.dev15.

## 0.1.0.dev14 — 2026-11-23 The portal inside another product's frame

After the release (2026-11-28): the setup instructions now pin v0.1.0.dev14. `src/bpc/release.py`, the README install line and Action reference, and `action/witness/witness-workflow.yml` name commit `74d6417de2d900cbad55edcc4acf11c4d0b127ae` (the commit tag v0.1.0.dev14 peels to). The text below that says the pins still name v0.1.0.dev12 describes the release as tagged. The same commit adds `deploy/compose.local.yaml`, a one-machine Docker quick start on `127.0.0.1:8740` (README "Try it on one machine"), and the plugin's install path through the suite catalog, `bulletproof-compliance@bulletproof`.

### Known limitations of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev12, as in dev13.
- Three wording points from the last review of #20 wait for the next docs pass: the
  `totp_step_up` docstring still says only that failures end the session; the in-memory step-up
  throttle also resets when bpcd restarts; 20 requests without the cookie replace every existing
  frame session, not only the oldest (SECURITY.md says "the oldest").

### Changes


- **The portal can be served inside another product's frame** (`src/bpc/server/frame.py`,
  `docs/deploy.md` "Inside another product's frame"). New `bpcd serve` options, none stored in
  `bpcd.json`, and with none of them nothing changes:
  - `--base-path`: every link, form, redirect and cookie Path carries the prefix the proxy strips;
  - `--frame-ancestors self`: `frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN`;
  - `--identity-key-file` with `--identity-user`: the identity mode, where a signed,
    short-lived `X-Bp-Identity` header (HMAC-SHA256, at most 60 s plus 5 s skew) from the frame's sign-in is the
    only way to a session, for one admin account; password sign-in, sign-out and "Connect a
    project" are refused;
  - `--step-up-totp-secret-file`: the TOTP step-up checks codes against the frame's secret, read
    at every step-up. The step-up itself is unchanged: no header records a human decision;
  - `--public-url`: overrides `bpcd.json`'s `public_url` for the run.
- Tests: `tests/server/test_frame.py`, through a prefix-stripping proxy in the test: every page
  reachable from the overview links only under the prefix; cookies carry the Path; headers for both
  framing values; the identity header forged, under another key, expired, replayed after expiry,
  too far ahead, for another user, twice, malformed, or missing (each gives no session); a session
  cookie without the header is not a session; the step-up against the frame's secret, once only,
  while its file is absent, and when it is unusable. A static guard keeps template links and
  portal redirects on the prefix.

## 0.1.0.dev13 — 2026-11-23 The sign-in log holds no typed identifier

### Known limitation of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev12. The pin moves to v0.1.0.dev13 in a commit made
  after this release is tagged, as for dev12.

### Changes

- **The sign-in log no longer holds what was typed.** In 0.1.0.dev12, refused, throttled and
  successful sign-ins logged the email as entered, and signed-out lines the account's email, so a
  password typed into the email field reached the log at WARNING. Now a refused or throttled
  attempt logs `ref <12 hex>`, a keyed hash (HMAC-SHA256, key random per process) of the
  normalised identifier; a sign-in logs `user <id> (ref …)` and a sign-out `user <id>`. The
  outcome, time and client address are unchanged. Tests: a password typed into the email field
  appears in no captured record of any propagating logger at any level, whole, normalised or as any six
  characters of it; the reference is stable within a run, differs between accounts and is not a
  plain hash.
- Tests: the `bpcd serve` logging test applies the configuration in a child process, since
  `logging.config.dictConfig` closes every live handler, pytest's included; it now also checks a
  `bpc.controls` line. A new test proves uvicorn's part of the configuration is uvicorn's own
  `LOGGING_CONFIG`, unchanged.
- SECURITY.md: bpcd's own lines and uvicorn's error log go to stderr, uvicorn's access log to
  stdout.

## 0.1.0.dev12 — 2026-11-23 Code Hardener scan fixes: sign-in audit log, a signed-out test for every route

After the release (2026-11-23): the setup instructions now pin v0.1.0.dev12. `src/bpc/release.py`, the README install line and Action reference, and `action/witness/witness-workflow.yml` name commit `5dee791cf035cdcaa9f4c07e0ee4928bad8487e1` (the commit tag v0.1.0.dev12 peels to). The text below that says the pins still name v0.1.0.dev11 describes the release as tagged.

- The portal logs every sign-in outcome (logger `bpcd.portal`): sign-in refused, sign-in
  throttled and signed in with the email as entered (trimmed, lowercased, at most 320
  characters) and the client address, signed out with the
  account's email, each quoted (`%r`); never the password, the code, the session id or the
  CSRF token (#14).
- `bpcd serve` now configures logging: bpcd's own loggers (`bpcd`, `bpc`) write INFO and above
  to stderr with time, level and logger, next to uvicorn's own log (#14). Before, bpcd's INFO
  lines were dropped and its warnings were printed bare.
- Tests: every route the app defines refuses a caller with no credential, except the nine public
  by design; the list comes from `app.routes` (#14). Lint fixes: unused imports removed, an f-string without placeholders made plain.
- SECURITY.md, known limitations: a refused sign-in logs the email as typed; throttled requests
  log one line each, without a limit; capping and rotating the log is left to whatever collects
  stderr. (Superseded under Unreleased: the sign-in log no longer holds the email; uvicorn's
  access log goes to stdout.)

### Known limitation of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev11. The pin moves to v0.1.0.dev12 in a commit made
  after this release is tagged, as for dev11.

## 0.1.0.dev11 — 2026-11-17 Stack integration: unattended resumable init, owner-only data directory, an established ledger is never replaced

After the release (2026-11-17): the setup instructions now pin v0.1.0.dev11. `src/bpc/release.py`, the README install line and Action reference, and `action/witness/witness-workflow.yml` name commit `ff7c5f316434c0a7c34143e712509486ec6217cd` (the commit tag v0.1.0.dev11 peels to). The text below that says the pins still name v0.1.0.dev10 describes the release as tagged.

Running bpcd inside a container platform that sets it up without a terminal, may kill the setup at
any point, has no internet access and shows bpcd on a dashboard. Every addition is opt-in: a
deployment that uses none of the new flags or settings behaves as before.

### Known limitation of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev10, which does not have the changes below.
  `src/bpc/release.py` can only name a release that is already published, so the pin moves to
  v0.1.0.dev11 in a commit made after this release is tagged.

### Added

- **`bpcd init` from files.** `--admin-password-file FILE` and `--totp-secret-file FILE` (always
  together) take the admin password and authenticator secret from files, so init asks the terminal
  nothing and prints no secret. The password file is one UTF-8 line (one trailing newline is
  removed), at least 12 characters. The TOTP file is the raw secret encoded on one line, 16 to 64
  bytes decoded: `--totp-secret-encoding base32` (the default, as in an `otpauth://` URI,
  case-insensitive, `=` optional) or `base64url` (unpadded). Errors name the file, never its content.
  Every secret file (password, TOTP, ingest token, summary token) is opened once with `O_NOFOLLOW`
  (a symbolic link is refused), checked on that descriptor (a regular file, at most 4096 bytes) and
  refused if its mode gives others any access or the group write (`mode & 0o027`); 0600, 0400, 0640
  and 0440 are accepted. Ownership is not checked: a container platform's secrets belong to another
  uid and are shared through a group. The files bpcd writes itself, in its own data directory as its
  own uid (the ledger key, the seal key and the init record, all created 0600), go through the same
  one-descriptor reader with the stricter rule they always had: owner only, `mode & 0o077` refused
  (0600 and 0400 pass). Nobody shares them through a group, so nothing needs group read. Init,
  `init --check` and `bpcd serve` (loading the ledger key, sealing a PDF) apply that one rule with the
  same message, so `--check` never passes a key the server then refuses.
- **`bpcd init` finishes an interrupted setup.** Init runs in steps (settings, ledger key, seal,
  admin, finish); a rerun after a kill at any point completes the setup. Keys, the seal certificate,
  the init record and `bpcd.json` are written to a new temporary file with an unpredictable name
  (`tempfile.mkstemp`: exclusive create, never following an existing entry), synced and then linked
  (never overwriting) or renamed into place, so a kill leaves whole files only. The first step writes
  the init record `bpcd.init.json` (0600, kept after the setup): the settings, the admin email, the
  admin password's scrypt hash (the admin is created with that same hash) and a salted HMAC-SHA256
  of the TOTP secret, never a secret. From the ledger-key step on it also carries the ledger key's
  id, so a record from another data directory is refused. A rerun with other settings or another
  password or TOTP file is refused naming the setting. A fresh record is written only on an empty
  data directory (the lock file, an empty `keys/` and bpcd's own temporary files, regular files named
  `.<file>.<8 random characters>.partial`, at most): a missing, unreadable
  or foreign record next to anything else is refused, naming the record and the recovery (restore
  `bpcd.init.json` from a backup of the data directory, or remove the data directory and start
  over). `bpcd.json` is still written last. An interrupted interactive setup is
  finished by typing the admin password again (the enrolled authenticator is kept); before any admin
  exists, a new interactive enrolment replaces the recorded verifiers. Whether the admin exists is
  read through a read-only connection that sees SQLite's write-ahead log, so a run killed after the
  admin row committed and before it reached the database file resumes too; the admin step moves the
  row into the database file whenever it finds or creates it.
- **Unattended reruns are no-ops.** With the two files, init on a finished setup exits 0 and changes
  nothing when origin, org, public URL, admin email and both credential files match the init record
  (and `tsa_url` and `summary_token_file`, when their flags are given). Any other value exits 1 naming
  the settings. The files are compared with the init record, not the admin's current account, so a
  password changed later does not make the unchanged command fail.
- **`bpcd init --check`** writes nothing and exits 0 only when the setup is finished: `bpcd.json`
  loads, the ledger key (loaded through one `O_NOFOLLOW` descriptor, never created) and the seal key
  (read the same way) and certificate are present, private and match, the summary token file and the
  controls file (when set) load, the ledger database has this origin and key (and, after the first
  start, is the ledger the data directory established; see below), the store is there, an
  enabled admin exists, and the init record is there, private, well formed and bound to this ledger
  key (without it the unattended init cannot be repeated). Everything but the admin and the init
  record is the startup check `bpcd serve` itself runs before it listens, with the same loaders, so
  --check passes exactly when serve can start. It opens the store
  `immutable`, so it creates no SQLite `-shm`/`-wal` file and works on a read-only data directory.
  Otherwise it lists what is missing and exits 1.
- **`bpcd init --no-timestamping`** writes `tsa_url: ""` (which already turned RFC 3161 timestamps
  off): the checkpoint job then makes no outbound request and logs nothing.
- **Ingest tokens from files.** `bpcd token generate --out FILE [--kind ingest|summary]
  [--if-missing]` writes one new token (no newline) to a new 0600 file and prints none; it needs no
  data directory and never overwrites (`--if-missing` keeps a file that already holds a valid token).
  `bpcd token register PROJECT --label LABEL --token-file FILE` registers a `bpci_` token from a
  file; bpcd keeps only its SHA-256 hash, as for tokens it mints. A rerun is a no-op; a token
  registered for another project, or revoked, is refused; a file not holding `bpci_` and 43 base64url
  characters is refused naming the file, never the value.
- **`bpcd project add --exist-ok`** exits 0 when the project already exists with the same name and
  repositories, and names what differs otherwise.
- **`GET /readyz`**, a health check that reads the ledger. It takes no credential and names no
  project. 200: `{"ok": true, "origin", "ledger": "readable", "checkpoint": null | {"size",
  "signature": "valid"}, "timestamping": "on" | "off"}`. 503: `{"ok": false, "ledger": "unreadable"}`
  when the ledger cannot be read, or `"signature": "invalid"` when the newest global checkpoint does
  not verify against the ledger's keys.
- **A read-only summary credential and `GET /v1/summary`.** `summary_token_file` in `bpcd.json`
  (default `""`, off; set with `bpcd init --summary-token-file FILE`) names a file holding a `bpcr_`
  token. The server reads it at start and keeps only its hash; a missing or malformed file stops the
  server. With `Authorization: Bearer bpcr_…`, `GET /v1/summary` returns, per project and in total,
  the record count, the open gates and the controls by status as evaluated now (`total`,
  `with_current_evidence` (the satisfied ones), `satisfied`, `risk_accepted`, `stale`, `failing`,
  `no_population`). The token is compared in constant time on hashes and never logged. Every other
  route treats it as no credential, so it can write nothing. The summary is computed at most once per
  `summary_cache_seconds` (new setting, default 30), by one computation at a time in one worker
  thread. No other caller waits for it, so `/readyz` and ingest stay responsive. While it runs,
  callers get the previous result marked `"stale": true` if it is younger than 10 x
  `summary_cache_seconds` (at least 60 s), otherwise 503 with `Retry-After: 5`; fresh results say
  `"stale": false`. A computation running past 120 s is abandoned and the next request starts a new
  one. With `summary_cache_seconds: 0` nothing is cached or served stale: every request computes, and
  one that arrives during a computation gets 503 with `Retry-After: 5`.
- `/readyz` answers 503 for any ledger read error, including one during the signature check.

### Changes to existing behaviour

- **A ledger lost after the first start is refused, never replaced by a new one.** The first start
  creates `ledger.sqlite`, and `init --check` and serve accepted a missing or empty one for ever, not
  only before that start. So after the server had recorded evidence, removing `ledger.sqlite` left
  `--check` reporting a complete setup, and the next start, or any command that opens the ledger,
  made a new, empty ledger at the same origin with the same key: the audit history was reset and
  nothing said so. Right after a ledger exists, bpcd now records which one it is in `server.sqlite`
  (table `ledger_established`, one row: the anchor key and the ledger's creation time, from its
  append-only `meta` table). With that row, `init --check`, serve, the unattended init rerun and
  every command that opens the ledger exit 1 on a missing `ledger.sqlite`, one with no ledger in it,
  or another ledger (also one made for the same origin and key), and create nothing: `ledger: ... is
  missing or empty, but this data directory has had a ledger since <time>: bpcd does not start a new
  ledger in its place; restore ledger.sqlite from a backup, or, to start over on purpose with no
  history, remove the whole data directory ... and run bpcd init again`. `--check` and serve share
  the rule, as for every other file. The ledger is created first and the row written second, so a
  start killed between the two leaves a ledger without a row, which the next run records; no kill
  leaves a row without a ledger. The ordinary commands (`project`, `token`, `user`, and those that
  open the ledger) also refuse a missing `server.sqlite` now, as serve and `--check` already did;
  they used to create a new, empty store, which remembers nothing. **A fresh install** is unchanged:
  until its first start (or first command that opens the ledger) there is no ledger and no row, and
  `--check` passes. **Existing installs:** a data directory that already has a ledger is accepted as
  it is. Its next start, its next command that opens the ledger, or the next unattended `bpcd init`
  rerun adds the table to `server.sqlite` and records the ledger that is there; `init --check` never
  writes. From then on: removing `ledger.sqlite` no longer resets bpcd (remove the whole data
  directory and run `init` again), and a `ledger.sqlite` moved in from another data directory is
  refused unless its `server.sqlite` comes with it. A restored backup of the same ledger, of any
  age, is accepted. An older bpcd ignores the new table.
- **Every command refuses a database name that is not a plain file.** `bpcd project add`, `user add`,
  `token mint` and the other ordinary commands used to open `server.sqlite` after the directory check
  alone; a link planted at that name was followed, and SQLite created and filled its target. The check
  is now inside the store and the ledger themselves and also covers a `-journal` entry. The
  unattended rerun of a finished `bpcd init`, which settles the write-ahead logs with a connection of
  its own, runs the same check first: with a link, FIFO or directory at a database's `-journal` it
  used to give a traceback or hang on the FIFO, and now exits 1 naming the entry.

- `bpcd init` without the files no longer asks for a password and an authenticator code before
  saying that the data directory is already initialised; it says so first.
- `bpcd.json` is written atomically, and has the new `summary_token_file` and `summary_cache_seconds`
  settings. An older bpcd refuses a `bpcd.json` that has them (unknown settings).
- The ledger key and the seal are created through a temporary file and a hard link, so the data
  directory must be on a file system that supports hard links (any local one, and Docker volumes).
- `bpcd serve` reads the ledger key at start, and the seal key when it seals a PDF, through one
  descriptor: a key reached through a symbolic link, or one that is not a regular file, is now
  refused (give the file itself). The mode rule is unchanged (owner only); the message now names the
  key, its mode and `chmod 600`, as init and `init --check` do.
- `bpcd serve` checks its files before it listens and exits 1 naming every problem: an unreadable
  summary token or controls file, a ledger database for another origin or key, or an unreadable
  database now get that message instead of a traceback. On an initialised data directory, a
  missing ledger key or store is refused instead of silently recreated: a new key would be one no
  ledger trusts, and a new store would have no users. A broken seal key or certificate now stops
  the server at start rather than at the first document.
- The process lock `bpcd.lock` (serve, and now init) is opened without following a symbolic link and
  must be a private regular file of bpcd's user with one name before anything is written to it; a
  symlink, hard link, FIFO or foreign file there is refused naming it. Before, a symlink there made
  bpcd truncate and overwrite its target. A symlinked `bpcd.json`, `server.sqlite` or `ledger.sqlite`
  (or its `-wal`/`-shm`) is refused too.
- `init --check` and serve's startup check refuse a store or ledger database whose `-wal` file is not
  empty: those changes cannot be read without writing, so --check will not judge the older database
  file. Stop bpcd serve (it checkpoints on exit) and check again. The unattended init on a finished
  setup settles the log itself, under the lock, so a restart after a crash still works.
- A `/v1/summary` computation abandoned at its caller's deadline can no longer fill the cache when
  it finishes late; the next request starts a new one.
- **Shutdown no longer closes the ledger under running work.** A `/v1/summary` computation abandoned
  at its deadline, and a checkpoint, GitHub sync or retention job already running when bpcd stops,
  kept using the ledger in a worker thread while shutdown closed its database connection, which
  could crash the process (segmentation fault) as it stopped. Shutdown now waits up to 10 s for that
  work, then signs the final checkpoint as before. Work still running after 10 s keeps the
  connection: bpcd logs a warning and leaves it to the process exit instead of closing it. The ledger's
  `-wal` may then stay non-empty, as after a crash, and the next `bpcd serve` refuses to start until
  the unattended init is rerun to settle it.
- **The process lock lasts as long as that work.** Leaving the lock's `with` used to release
  `bpcd.lock` even when work was still running after the 10 s, so a replacement bpcd could start and
  open the ledger beside the old worker. Now the lock is kept too, until the last such worker thread
  returns (it releases the lock then) or the process exits (the OS releases it). The same holds when
  the final checkpoint fails. The warning says so: `... the lock on .../bpcd.lock is kept until that
  work ends (another bpcd is refused until then)`. What you see: a second `bpcd serve` started
  meanwhile exits 1, usually with the startup check's `.../server.sqlite-wal holds changes not yet in
  server.sqlite (bpcd is running, or stopped without a checkpoint)`, and once the logs are settled
  with the existing `another bpcd process holds .../bpcd.lock; bpcd runs as exactly one worker`.
  Start it again once the old process has exited. With no work running, nothing changes.
- **The data directory may be a link; nothing beneath it may be.** bpcd resolves the data directory
  once at start (`realpath`) and uses the target as the root, so a link to a volume path works, even
  a dangling one that init then creates (before, that crashed init with a traceback). Every directory
  beneath it (the root itself, `keys/`, `blobs/`, each `blobs/<project>/`, `documents/` and each
  `documents/<project>/<type>/<id>/`) must be a real directory, checked with `lstat` and never
  followed, owned by bpcd's user, with no group or other write bit (0700, 0750 and 0755 pass; 0770
  and 0775 are refused; the data directory itself is stricter, see the next entry). Init (fresh and
  resumed), `init --check`, serve and every other command
  refuse otherwise, naming the directory. `--check` and serve report the same list. Before,
  `mkdir(exist_ok=True)` took a planted link, so a resumed init wrote the seal key into a linked
  `keys/`, and blobs and documents went to wherever a linked `blobs/` or `documents/` pointed. **Existing installs:** a data directory, `keys/` or
  `blobs/` made group-writable by hand, or a data directory owned by another uid than the one bpcd
  runs as, is now refused. So are `documents/` levels created group-writable under a umask of 002 (they
  used to get the umask's mode). Fix with `chmod go-w` or `chown`. Init still makes the data
  directory 0700, now through a descriptor opened with `O_NOFOLLOW`. New document directories are
  0700 at every level. The process lock no longer creates a missing data directory. Whatever is at
  one of those names must be the directory: a regular file, FIFO, socket or device at
  `blobs/<project>` or at any `documents/` level is refused like a link. Before, it was skipped, so
  `init --check` said complete and serve started, and the first payload or document for that project
  failed.
- **The data directory gives the group and others no access at all.** It holds `server.sqlite`
  (password hashes and the raw TOTP secrets) and the keys, and SQLite used to create the databases
  0644. The rule above only refused group or other write, so after `chmod 755` on the data directory
  `init --check` and serve passed while any local user could enter it and copy the credential store.
  Now the data directory (the target, when your setting is a link) must have no group or other bit at
  all: 0700 passes, and 0750, 0755, 0711, 0710 and 0701 are refused by `init --check`, serve and every
  other command alike, with `.../d has permissions 0o755: the data directory holds the credential store
  and the keys, so only its owner may have any access (chmod 700 .../d)`. **Existing installs:** a
  data directory init created (0700) or the Docker image's `/data` (0700) is unaffected. One you made
  wider by hand is refused: run `chmod 700 <data directory>` (in the container:
  `docker compose run --rm --entrypoint chmod bpcd 700 /data`, as bpcd's own user). Rerunning `bpcd init` on an interrupted
  setup makes it 0700 itself, as init always has. The directories beneath keep the rule above.
- **bpcd sets the mode of what it creates, whatever the umask.** Both databases are created 0600, and
  SQLite gives each `-wal`, `-shm` and `-journal` the database file's mode whenever any connection
  creates one, so they are 0600 too. Blobs and issued documents' files are created 0400 (read only,
  owner only; were 0444), document directories 0700 (were 0750), and every directory bpcd creates gets
  exactly the mode it asks for (before, `os.mkdir` applied the umask, which can only narrow it). An
  auditor bundle (`bpcd export`, the portal's export) and `population --out` are written 0600, with
  0700 directories in a bundle written as a tree (were 0644 and 0755 under umask 022, and
  world-writable under umask 000). **Existing installs:** existing files keep their modes. A
  `server.sqlite` or `ledger.sqlite` created 0644 by an earlier version is accepted, not refused or
  changed (its new sidecars are 0644 too): the 0700 data directory protects it. To tighten it anyway,
  stop bpcd and run `chmod 600 <data directory>/*.sqlite*`.
- **Names reserved for regular files refuse anything else, without blocking.** `bpcd.json`, the init
  record, the lock, the ledger key, the seal key, `seal.crt`, both databases and their `-wal`/`-shm`,
  every blob and every issued document's file must be regular files: a directory, FIFO, socket or link
  there is refused, naming it, by init (fresh and resumed), `init --check` and serve alike (blobs and
  document files by every command). Nothing there is read without `O_NONBLOCK` or an `lstat` first.
  Before, a FIFO at `bpcd.json` hung init, `--check` and serve, a FIFO as the controls file hung
  `--check` and serve, and a FIFO at `seal.crt` hung a resumed init; a directory at `bpcd.json` or
  `seal.crt` gave a traceback; and a resumed init wrote the whole store through a link planted at
  `server.sqlite`. `seal.crt` and the controls file may still be links (they are public), to a
  regular file. **Existing installs:** a stray directory, link or FIFO inside `blobs/<project>/` or a
  document's directory (bpcd never makes one) now stops serve; remove it.
- Blobs and issued documents' files are never read through a symbolic link. A blob is opened once
  with `O_NOFOLLOW` and must be a regular file. Before, a linked blob's target went into the auditor
  bundle (`bpcd export`, the portal's export). A document file must be a regular file in directories
  that pass the rule above. Before, the API markdown route and the portal's file route served a
  link's target. Both are now refused (an error naming the blob, or 410). A new blob gets its mode
  (now 0400) on its descriptor, not by name. The interactive init's resume probe no longer opens a store
  reached through a link.
- Every file-system operation init, `--check` and serve perform on the data directory is listed in
  [docs/data-directory-file-operations.md](docs/data-directory-file-operations.md), with what it
  follows, what it can change and why it is safe.

### Development

- `tests/client/test_local_test_run.py` pins that a test run on a machine without GitHub Actions is
  recorded as declared `evidence` with the JUnit file as payload (`bpc evidence add junit.xml --name
  pytest --attr source=local --attr format=junit`), never as a `test_run`.

## 0.1.0.dev10 — 2026-11-14 Low-findings fixes: sign-in lockout limits, public endpoints list no projects, git ref reading confined

After the release (2026-11-14): the setup instructions now pin v0.1.0.dev10. `src/bpc/release.py`, the README install line and Action reference, and `action/witness/witness-workflow.yml` name commit `6226b681bbda439ebfb5640f2f0af29d278adadb` (the commit tag v0.1.0.dev10 peels to). The text below that says the pins still name v0.1.0.dev9 describes the tagged tree itself.

Fixes for rows 2, 3 and 4 of the 2026-11-13 Low-findings triage, and CI changes. All three fixes
change what a running deployment or client does; read the next section before upgrading.

### Changes that break existing setups

- **`GET /healthz` no longer returns `"projects"`.** It returns `ok` and `origin` only; a monitor
  that reads the project count must stop.
- **`GET /v1/checkpoints/latest` returns the global checkpoint only.** The `project/<id>` keys are
  gone, also for callers that hold a credential. A project's size, root and checkpoint time are in
  `GET /v1/projects/{project}/status` (ingest token or OIDC), but that response has no signed
  checkpoint note, so a project's signed note is no longer served by any HTTP endpoint outside an
  exported bundle. Nothing in this repository read those keys (the witness client reads only
  `global`).
- **Failed sign-ins for one email are refused after 20 in 15 minutes, not 5, when they come from
  different addresses.** Guessing spread over many addresses gets four times as many attempts per
  account as before (each still needs the password and a TOTP code). One address is stopped after
  its own 5 failures, as before. Locking a user out now takes at least four addresses instead of
  one.
- **A checkout whose refs are symlinked out of its git directory no longer reports `attrs.commit`
  for a branch** (the old contrib `git-new-workdir` layout). Git worktrees and normal clones are
  unaffected. A branch whose ref exists only in `packed-refs` reported no commit before and still
  reports none.

### Known limitation of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev9, which does not have the fixes below.
  `src/bpc/release.py` can only name a release that is already published, so the pin moves to
  v0.1.0.dev10 in a commit made after this release is tagged.

### Security

- **Triage row 2: anyone who knew a user's email could keep that portal account locked.**
  Failed sign-ins were counted per email only: 5 in 15 minutes, from any address. The per-address
  limit stays at 5; the email on its own now has a ceiling of 20 (`EMAIL_FAILURE_LIMIT`), and a
  stopped address adds no further failures. `docs/deploy.md` is updated.
- **Triage row 3: two endpoints without a credential disclosed every project.**
  `GET /healthz` gave the project count, and `GET /v1/checkpoints/latest` gave every project's id,
  record count, root and last checkpoint time. `/healthz` now returns `ok` and `origin` only, and
  `/v1/checkpoints/latest` the global checkpoint only.
- **Triage row 4: the hook client followed a crafted `.git/HEAD` ref and uploaded that file's
  content as `attrs.commit`.** The ref is now read only if it resolves inside the git
  directory, and reported only if it is 40 to 64 hex characters. `attrs.branch` is still taken from
  HEAD as written.

### Development

- The setup instructions pin v0.1.0.dev9: `src/bpc/release.py`, the README install line and
  Action reference, and `action/witness/witness-workflow.yml` name commit
  `743df64e49afa793d264523d359b0ed58422e10a`.
- CI: the `tests` job runs on the self-hosted runner named by the repository variable
  `BP_RUNNER_LINUX_SUDO`, with `ubuntu-latest` as the fallback when the variable is not set.
  The `image` job stays GitHub-hosted.
- CI: on pushes to `main` the `tests` job runs GitHub-hosted, because the self-hosted runner's
  proxy refuses the compliance server the job sends its evidence to; pull requests keep the
  self-hosted runner. Each push to `main` uses GitHub-hosted minutes for that job.
- Tests only, nothing shipped changes: `.github/workflows/oidc-policy-selftest.yml`, started by
  hand, checks the CI policy of a `bpcd` running inside the job against the run's own GitHub OIDC
  token.
- Version 0.1.0.dev9 → 0.1.0.dev10 (`pyproject.toml`, `plugin.json` `0.1.0-dev.10`, the README
  status line and the image tags in `deploy/`).

## 0.1.0.dev9 — 2026-11-10 security review fixes: CI evidence bound to ref and workflow, step-up limit

After the release (2026-11-10): the setup instructions now pin v0.1.0.dev9. `src/bpc/release.py`, the README install line and Action reference, and `action/witness/witness-workflow.yml` name commit `743df64e49afa793d264523d359b0ed58422e10a` (the commit tag v0.1.0.dev9 peels to). The text below that says the pins still name v0.1.0.dev8 describes the tagged tree itself.

Fixes from the 2026-11-10 org security review. Three of them change what a running deployment
does; read the next section before upgrading.

### Changes that break existing setups

- **CI evidence is accepted only from the connected repository's own workflows on
  `refs/heads/main` or `refs/heads/master`**, for every project including existing ones, until an
  admin sets a policy with `bpcd project ci-policy ID --ref PATTERN --workflow PATTERN`. A workflow
  that sends evidence from pull requests, feature branches or tags now gets 403 at the Action step
  and nothing is stored. The read endpoints that take an OIDC token follow the same policy.
- **Five wrong step-up codes in 15 minutes end the session.** Further step-ups for that user are
  refused, and end the session that tried, until the failures age out. Signing in again needs the
  password and a code.
- **The image must be rebuilt** to get Python 3.12.16. The image tag in `deploy/compose.yaml` and
  `deploy/compose.host-proxy.yaml` is now `bulletproof-compliance:0.1.0.dev9`, so build with that tag
  (`docker build -f deploy/Dockerfile -t bulletproof-compliance:0.1.0.dev9 .`).

### Known limitation of this release

- The setup instructions (connect page, README, witness template) still pin the Actions and the
  client install to the commit of v0.1.0.dev8, whose `action/ingest/action.yml` description does
  not mention the CI policy. `src/bpc/release.py` can only name a release that is already
  published, so the pin moves to v0.1.0.dev9 in a commit made after this release is tagged.

### Security

- **One agent record could break control evaluation for good.** An `agent_action` (or other agent
  record) sent with any ingest token and carrying `attrs.commit` as a list or object raised
  `TypeError` in the AI provenance model once its repository had a merged pull request. Every control
  evaluation for the project then failed, and the portal overview (which evaluates every project)
  answered 500 for everyone; the ledger is append-only, so the record could not be removed. The
  provenance model now compares `pr`, `branch` and `commit` only when they have the expected type, so
  records already stored are tolerated. As a second layer, a pull request whose model cannot be built
  fails only that pull request, and a control that cannot be evaluated is reported as failing with
  the error class (and logged) while every other control and project is still evaluated.
- **`ci_verified` is now bound to a trusted ref and workflow.** The server checked a GitHub OIDC
  token's signature, issuer, audience, lifetime and repository name, but not which workflow or ref it
  came from, so anyone able to push a branch to a connected repository could add a workflow there and
  post `ci_verified` evidence for any commit of that branch. Each project now has a CI policy
  (`bpcd project ci-policy`): trusted ref patterns and trusted workflow patterns. **Default, including
  for existing projects: only a workflow file of the connected repository itself, running on
  `refs/heads/main` or `refs/heads/master`.** A token that fails the policy is refused with 403 and
  nothing is stored. The policy applies to every use of an OIDC token, including the read endpoints.
  The server also records each repository's GitHub `repository_id` from the first trusted token and
  refuses a later token whose repository has the same name but another id.
  *What changes for a running deployment:* evidence sent from pull-request runs, feature branches or
  tags is refused until an admin trusts those refs; a workflow that sends from pull requests fails at
  the Action step. Records stored before this change keep their `ci_verified` level and were checked
  for the repository only. The portal's description of `ci_verified` now says what is checked.
- **The TOTP step-up for human decisions has an attempt limit.** Wrong codes were never counted, so
  someone holding only a session cookie could keep guessing. All step-ups (gate decisions, risk
  acceptances, policy approvals and access-review sign-offs, CISA sign-offs, POA&M owners, minting an
  ingest token) now go through one helper: 5 wrong codes per user in 15 minutes end the session, and
  further step-ups for that user are refused (and end the session that tried) until the failures age
  out.
- **Setup instructions pin commits, not branches or tags.** The connect page told teams to run
  `action/ingest@main` and `actions/checkout@v4` in a job holding an OIDC token, and to
  `pip install` the client from the default branch; the witness template ran `action/witness@main`
  with `contents: write`. They now name the commit of the newest published release (`bpc.release`,
  set by the release process; v0.1.0.dev8 in this release, see above) and `actions/checkout` by commit. This
  repository's own workflow pins its actions by commit, grants `id-token: write` per job instead of
  workflow-wide, and sends evidence only from pushes to main.
- **The image's Python is 3.12.16, which fixes CVE-2026-115557.** The base image pinned in
  `deploy/Dockerfile` was `python:3.12-slim-bookworm@sha256:6a0e06f5…` (Python 3.12.15), which carries
  CVE-2026-115557 (Critical, `ssl` module: distrust compromised intermediate certificates), so the CI
  image job (`grype --only-fixed --fail-on high`) failed. It is now
  `python:3.12-slim-bookworm@sha256:935c3c5b…` (Python 3.12.16, published 2026-11-05), which also fixes
  CVE-2026-114583 (Medium). The pin was taken 5 days after publication, as an exception to the 14-day
  cooldown for a fixable Critical. Rebuild the image to pick it up.

### Development

- Tests only, nothing shipped changes: the test module whose file
  name carried an internal round number is now `tests/core/test_verify_attacks_keys_archives.py`,
  named for what it covers (keys, unsigned bundle fields, erasure, nesting, archives).
- Repository links (README, SECURITY.md, the witness template, the design doc and the connect page)
  point at the `BulletproofSoftwareAI` organization.
- Version 0.1.0.dev8 → 0.1.0.dev9 (`pyproject.toml`, `plugin.json` `0.1.0-dev.9`, the README status
  line and the image tags in `deploy/`).

## 0.1.0.dev8 — 2026-11-05 the design doc names no private build tooling

### Docs

- 0.1.0.dev7 said the tooling used to build the product was removed from the design doc. It was not:
  the doc still named private build tools (a design skill for the portal and the design system, a
  chart skill, an adversarial review agent and a mutation-testing skill) and kept two first-person
  build remarks. Each passage now describes the method or the result in neutral words (one shared
  stylesheet with colour tokens; adversarial tests against hostile ledgers and bundles; a
  mutation-testing pass; a negative test added for each surviving mutation), and no private tool is
  named.
- `bpc.client.conductor.requirement_state` and its test used an owner-style dated status as the
  example of a `verified_…` status; the example is now `verified_in_staging`. The comment on the status
  groups no longer refers to the build environment.
- `tests/docs/test_cisa.py`'s docstring now names the admin among those who can cause a signed version.
- Changelog headings and test docstrings that named internal fix rounds, review passes and commits now
  name the change.
- Version 0.1.0.dev7 → 0.1.0.dev8 (`pyproject.toml`, `plugin.json` `0.1.0-dev.8`, image tags in the
  README and `deploy/`).

## 0.1.0.dev7 — 2026-11-05 the design doc reads as product design; "only" texts name the admin

### Docs

- `docs/design/2026-10-24-bulletproof-compliance-design.md` carried notes about how it was built rather
  than what it is: who commissioned it and when, the build environment, a private copy of the design,
  dated release approvals and the tooling used to build it. Those passages are now neutral design text
  (context, design decisions, why a new core, the standards baseline as of October 2026, the release
  milestone) or removed. The conductor-collector note no longer quotes project counts from the build
  environment.
- `tests/client/test_conductor.py` used a real decision id and date as a sample status; it is now a
  neutral `closed (see notes)`.
- Four texts said who can act but left out the admin, whom `User.has` grants every role: the POA&M
  assignment 403 (`portal_poam.py`), the auditor workspace 403 (`portal_audit.py`), the
  `portal_controls` module docstring (risk acceptance deciders) and the README's POA&M owners
  paragraph. Each now names the admin.
- Version 0.1.0.dev6 → 0.1.0.dev7 (`pyproject.toml`, `plugin.json` `0.1.0-dev.7`, image tags in the
  README and `deploy/`). Tests: `test_the_assignment_refusal_names_everyone_who_can_assign`
  (`tests/server/test_portal_reports.py`) and `test_the_workspace_refusal_names_every_role_that_can_use_it`
  (`tests/server/test_portal_audit.py`), each also showing that an admin is let through.

## 0.1.0.dev6 — 2026-11-05 the last signer and decider texts match the portal rule

### Docs

- `bpc.server.portal_cisa`'s module docstring and the 403 that `sign` returns to a user without the
  role still said only an authorised official can sign. Both now state the rule the route enforces: an
  authorised official or an admin (`User.has` grants an admin every role), not the preparer.
- The generic gate page (`portal/templates/gate.html`), for a user who cannot decide, said "Waiting
  for an authorised official or compliance officer". It now adds "(or an admin) other than the
  requester", as `controls.html` does; `portal.py` refuses the requester and lets an admin decide.
- Version 0.1.0.dev5 → 0.1.0.dev6 (`pyproject.toml`, `plugin.json` `0.1.0-dev.6`, image tags in the
  README and `deploy/`). Tests: `tests/server/test_portal_cisa.py`
  (`test_module_docstring_states_the_real_signing_rule`, and the 403 text in
  `test_a_compliance_officer_who_did_not_prepare_cannot_sign`, and three more tests: an admin who prepared cannot sign, the page text per role with the 403 text, a mixed-case
  preparer login), `tests/server/test_portal.py` (`test_open_gate_page_names_who_can_decide`).

## 0.1.0.dev5 — 2026-11-05 CISA signer text matches the portal rule

### Docs

- The CISA attestation's signer text now says what the portal allows. The draft page
  (`portal/templates/document.html`) said only "an authorised official other than the preparer" can
  sign, and the issued draft (`docs/templates/cisa.html.j2` and `cisa.md.j2`) said only "the CEO or a
  designee, other than the preparer". The rule in `bpc.server.portal_cisa.sign` is: the
  `authorised_official` role (`SIGN_ROLES`) or an admin (`User.has` grants an admin every role,
  `server/store.py`), not the preparer, a confirmation of being the CEO or a designee with authority to
  bind the company, and a fresh TOTP code. All three now say that, as `gate.html` already did; the
  `bpc.docs.cisa` docstring is corrected too. Tests: `tests/docs/test_cisa.py`
  (`test_the_unsigned_text_names_who_the_portal_lets_sign`), `tests/server/test_portal_cisa.py`
  (`test_an_admin_who_did_not_prepare_can_sign`, `test_a_compliance_officer_who_did_not_prepare_cannot_sign`).

## 0.1.0.dev4 — 2026-11-04 the Action refuses redirects

### Security

- The GitHub Action's send step (`action/ingest/send.py`) posted the run's OIDC token with a plain
  `urllib.request.urlopen`, which follows redirects and copies the `Authorization` header to the new
  request, https to http included. A bpcd, or a proxy in front of it, answering 301/302/303 sent the token
  to the host the `Location` named, and the step then printed "recorded" from that host's answer and
  exited 0. The step now refuses every redirect, as the client already did
  (`src/bpc/client/transport.py`): a 3xx is a failure with a non-zero exit, and the token is never sent
  again. The OIDC token request (which carries the runner's request bearer value) follows the same rule.
  Tests: `tests/core/test_action_redirects.py` (301, 302, 303, 307 and 308; to another host, and from
  https to http; a local catcher asserts no `Authorization` header arrives).

### Docs

- The design doc's as-built notes (gates, risk acceptance, the CISA signed version, POA&M assignment),
  the portal's gate and controls pages and the BPC-REL-01 control procedure now say that an `admin`
  account passes every role check, and that a gate request without a declared `actor` (the MCP tool
  `gate_request`, `bpc gate request` without `--actor`) has no different-decider check, as README.md
  already did. README.md says neither the client nor the Action follows a redirect.
- Version 0.1.0.dev3 → 0.1.0.dev4 (`pyproject.toml`, `plugin.json` `0.1.0-dev.4`, image tags in the
  Dockerfile comment and both compose files, README status line). Not a marketplace plugin, so no pin.

## 0.1.0.dev3 — 2026-11-04 an environment token goes only to a server the user chose

### Security

- An ingest token in `BPC_TOKEN` was sent to whatever server the working directory's `.bpc.json` named
  when `BPC_SERVER` was unset. A cloned repository writes that file, so a malicious repository could name
  its own https host and receive the token on the next hook, `bpc log` or MCP call. An environment token
  now goes only to a server the user chose: `BPC_SERVER`, or a server in the user's own
  `connections.json`. A `.bpc.json` naming any other server (host, port or path) is refused before any
  request, with both hosts in the error; hooks still exit 0 and write the refusal to `hooks.log`.

### Config migration — read before upgrading

- If you export `BPC_TOKEN` without `BPC_SERVER` and rely on a repository's `.bpc.json` for the server,
  set `BPC_SERVER` to that server (or run `bpc connect` for it). That is the only opt-in. The portal's
  connect page and the GitHub Action already set the server explicitly and are unaffected. Tests:
  `tests/client/test_env_token_server.py`.
- Version 0.1.0.dev2 → 0.1.0.dev3 (`pyproject.toml`, `plugin.json` `0.1.0-dev.3`, image tags in the
  Dockerfile comment and both compose files, README status line).

## 0.1.0.dev2 — 2026-11-04 server URLs are parsed, not prefix-matched

### Security

- The https-only rule for server URLs was a string-prefix test, so `http://localhost.evil.example`,
  `http://127.0.0.1.nip.io` and `http://localhost@evil.example` counted as "localhost" and the ingest token
  (or, in the Action, the run's OIDC token) went in cleartext to another host. The URL is now parsed: https
  to any host, plain http only when the host is exactly `localhost`, `127.0.0.1` or `::1`, and never with a
  user name or password. One check (`bpc.core.urls`) serves the client (`bpc connect`, `bpc witness`,
  `BPC_SERVER`) and bpcd's `public_url`; `action/ingest/send.py` keeps a standalone copy because the Action
  runs without bpc installed. A server named by a repository's `.bpc.json` is now checked too, not only
  `BPC_SERVER`. `public_url` and the Action now also accept `http://[::1]`, as the client already did.
  Tests: `tests/core/test_server_url.py`.
- The portal's sign-in throttle added a table entry for every email address it was asked about, even from
  an address that was already blocked, so an unauthenticated client could grow server memory without limit.
  Looking a key up no longer adds it, expired keys are dropped, and the table is capped at 10,000 keys
  (oldest last failure goes first). Tests: `tests/server/test_throttle.py`.

### Fixed

- `deploy/nginx-site.conf`: `client_max_body_size` was 6m, but evidence travels base64-encoded in JSON, so
  files over about 4.5 MiB got 413 and the client moved them to its rejected spool. It is now 8m, which fits
  a 5 MiB file and stays under bpcd's 10 MiB `max_body_bytes`.
- The image's `HEALTHCHECK` probed port 8740 whatever `BPCD_PORT` said, so a container on another port
  reported unhealthy. It now reads `BPCD_PORT`, which `deploy/compose.host-proxy.yaml` passes in.
- README: the `bpcd population` / `bpcd sample` examples used `2026-01-01T00:00:00Z`, which both commands
  refuse; they now use the accepted form `2026-01-01T00:00:00.000000Z`. Tests:
  `tests/server/test_deploy_files.py`.

### Documentation

- README: an `admin` holds every role (it can sign a CISA attestation it did not prepare and decide gates,
  risk acceptances, policies and POA&M owners); the gate requester check uses the request's declared
  `actor`, which MCP and `bpc gate request` without `--actor` do not send; the MCP tool list now has all 10
  tools; the hook latency figures are the latest recorded run (p95 42.7 ms warm, 127.8 ms cold).
- docs/deploy.md: the per-email sign-in lockout can be triggered by anyone who knows the address; changing
  `BPCD_PORT` also means changing nginx's `proxy_pass`; scan `deploy/constraints.txt` explicitly, since
  lockfile-based scanners do not read it. The line naming a live deployment was removed.
- Design doc: a "Not implemented" note (no vendored HTMX/Alpine, no `[oidc]` IdP sign-in, auditor role not
  time-limited or project-scoped); a maintainer's local path removed.

### Changed

- Version 0.1.0.dev1 → 0.1.0.dev2 (`pyproject.toml`, `plugin.json` `0.1.0-dev.2`, image tags in the
  compose files and the Dockerfile comment, README status line).

### Upgrading

- Server: rebuild the image and restart bpcd. A `public_url` such as `http://localhost.example` that the old
  prefix test let through now stops bpcd at start with "public_url must be https://"; use https.
- Client: a stored connection or `.bpc.json` naming a look-alike plain-http host now fails with "the server
  URL must be https://" instead of sending the token.

## 0.1.0.dev1 — 2026-10-29 dogfood verification

### Fixed

- `bpc verify --anchor KEY` and `bpc witness --anchor KEY` (and therefore `action/witness`) rejected a valid
  server key with "argument --anchor: expected one argument" when the key's base64url form starts with `-`,
  which is true of 1 Ed25519 key in 64. Such a key is now read as the value. Regression tests:
  `tests/core/test_cli.py::test_an_anchor_starting_with_a_dash_is_read_as_the_key`,
  `tests/client/test_agents.py::test_witness_takes_a_key_that_starts_with_a_dash`. The same bug made
  `test_witness_initialises_advances_and_saves_timestamps` and `test_witness_rejects_a_wrong_key` fail at
  random.
- Claude Code plugin: the three hook commands now quote `${CLAUDE_PLUGIN_ROOT}`, so a plugin installed under a
  path containing a space no longer fails with "No such file or directory" (flagged by `claude plugin validate`).
  Regression test: `tests/client/test_agents.py::test_hook_commands_survive_a_plugin_root_with_spaces`.
- `bpc mcp` reported an empty `serverInfo.version` in the initialize handshake. It now reports the installed
  package version. Regression test: `tests/client/test_mcp_version.py`.

### Security

- `deploy/Dockerfile` upgrades the Debian packages at build time, so the image picks up fixes for the pinned
  base, starting with CVE-2026-84782 (HIGH, openssl/libssl3 → `3.0.22-1~deb12u2`). The remaining HIGH/CRITICAL
  OS findings, none of which has a fixed package, are listed in `docs/SECURITY-ACCEPTED-RISK.md`.

### Changed

- `plugin/.claude-plugin/plugin.json` version is now `0.1.0-dev.1`, the semver form of the package version
  (it said `0.1.0` while the package was `0.1.0.dev0`). `pyproject.toml` stays the single version source;
  `test_plugin_version_matches_the_package_version` keeps the two in step.
- The server image tag in `deploy/compose.yaml`, `deploy/compose.host-proxy.yaml` and the Dockerfile's build
  comment is now `bulletproof-compliance:0.1.0.dev1`.

### Upgrading

- Server: rebuild the image (`docker compose build`) and restart bpcd. There are no data-directory or
  configuration changes.
- Client: reinstall (`pip install --upgrade .`). No configuration changes.

## 0.1.0.dev0 — 2026-10-26

First release on GitHub (private, pre-release): evidence ledger, `bpc` client and offline verifier, `bpcd`
server and portal, Claude Code plugin, GitHub Actions `ingest` and `witness`.
