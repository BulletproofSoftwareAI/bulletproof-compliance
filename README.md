# bulletproof-compliance

A central compliance system for a team developing many projects, including
with AI coding agents. Projects send evidence to one server. The server keeps it
in a tamper-evident ledger and generates standards-based compliance documents:
NIST SSDF, SOC 2 change management, AI provenance, SBOM/VEX, and OSCAL.

![bulletproof-compliance: evidence goes from agents, CI and GitHub into one ledger, and documents come out of it](docs/media/infographic.png)

> **Media:** a [briefing](media/system-overview.md) and a [slide deck](media/bulletproof-compliance-deck.pdf). Like the picture above they describe 0.4.2.

Status: 0.4.2; not on PyPI; install it from this repository (below). The design is in
[`docs/design/2026-10-24-bulletproof-compliance-design.md`](docs/design/2026-10-24-bulletproof-compliance-design.md).

## What works today: the evidence ledger (`bpc.core`)

- Per-project hash chains, with RFC 6962 Merkle checkpoints in C2SP signed-note format.
- Salted payload commitments, so erasing personal data leaves the chain verifiable.
- DSSE-signed ingest receipts, key rotation signed by both keys, and key revocation.
- Offline verification of an auditor bundle:

```bash
pip install .
bpc verify bundle/ --anchor <ledger-public-key> --witness latest.note --receipts receipts.jsonl
```

`bpc verify` exits 0 when the bundle verifies. It exits 1 when it finds problems, naming each one with its project and record. It exits 2 on a usage error.

Bundles exported by bpcd also carry the TSA token for each stamped global checkpoint. With the `[tsa]` extra installed (`pip install '.[tsa]'`, which adds pyHanko), `bpc verify` checks that each token covers a global checkpoint the ledger signed and is intact; add `--tsa-root tsa-root.pem` to also check that the TSA's certificate chains to a root you trust. Without the extra the tokens are reported as not checked, never as checked.

Verification is strict by default. A record after the latest signed checkpoint is not covered by any signature, so it fails verification. Exported bundles are checkpointed first, so a genuine bundle passes. To check a live ledger without anchoring it first, use `--allow-unanchored`; the unanchored records then only produce warnings, and they never count as evidence.

## What works today: the server (`bpcd`), first slice

One process on SQLite. It holds the ledger, reads GitHub itself, takes evidence from agents and CI, records human decisions, and issues documents.

```bash
pip install '.[server]'          # WeasyPrint also needs Pango: brew install pango / apt install libpango-1.0-0
bpcd --data-dir /srv/bpcd init --origin compliance.acme.com/acme --org "Acme Ltd" \
     --public-url https://compliance.acme.com --admin-email you@acme.com
bpcd --data-dir /srv/bpcd project add payments --name "Payments API" --repo acme/payments
bpcd --data-dir /srv/bpcd token mint payments --label "agent hooks"
BPC_GITHUB_TOKEN=<read-only token> bpcd --data-dir /srv/bpcd serve --port 8740
```

`init` asks for the admin password and shows an `otpauth://` URI to add to an authenticator app. Then it checks one code from the app before it saves anything. Put `serve` behind a TLS proxy, and pass `--trusted-proxy <proxy address>` so the sign-in throttle sees real client addresses. [`docs/deploy.md`](docs/deploy.md) runs it as one Docker image behind Caddy.

### Try it on one machine (Docker, no domain)

`deploy/compose.local.yaml` runs bpcd alone, published on `127.0.0.1:8740`, with no TLS proxy. It needs only Docker (Docker Desktop on macOS or Windows works):

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-compliance.git
cd bulletproof-compliance/deploy
docker compose -f compose.local.yaml pull   # the published 0.4.2 image, pinned by digest
docker compose -f compose.local.yaml run --rm bpcd init --origin localhost/acme --org "Acme Ltd" \
     --public-url http://localhost:8740 --admin-email you@acme.com --no-timestamping
docker compose -f compose.local.yaml run --rm bpcd project add payments --name "Payments API" --repo acme/payments
docker compose -f compose.local.yaml up -d
curl -s http://127.0.0.1:8740/readyz        # {"ok":true,"origin":"localhost/acme","ledger":"readable",...}
```

`init` asks for the password and the authenticator code as above. Then sign in at `http://localhost:8740/`, and mint a token for the client with `docker compose -f compose.local.yaml exec bpcd bpcd token mint payments --label laptop`. Port 8740 is bpcd's entry in the suite's [port table](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md); if it is taken, set `BPCD_PORT` (for example `export BPCD_PORT=18740`) before these commands and give `init` the same port in `--public-url`. Stop it with `docker compose -f compose.local.yaml down` (add `-v` to delete the ledger too). For a server your team reaches over the network, use `deploy/compose.yaml` (Caddy and TLS) as [`docs/deploy.md`](docs/deploy.md) describes.

Without a terminal (a container platform), `init` takes the password and the authenticator secret from files with `--admin-password-file` and `--totp-secret-file`, a rerun finishes a setup that was killed part-way, a rerun on a finished setup exits 0 without changes, and `bpcd init --check` exits 0 only for a finished setup. `bpcd token generate` and `bpcd token register` hand ingest tokens over as files. [`docs/deploy.md`](docs/deploy.md#unattended-setup) has the file formats and the full sequence. `GET /healthz` answers while the process runs; `GET /readyz` also reads the ledger and checks the newest checkpoint's signature; `GET /health` gives the suite's shared `health/v1` answer (a `ledger` check, required, and a `timestamping` check, optional; see [`docs/deploy.md`](docs/deploy.md)).

Who may write what is fixed by the credential, never by the request:

| Credential | May write | Assurance recorded |
|---|---|---|
| Project ingest token (`bpci_…`) | agent sessions, actions, model use, logs, evidence, gate requests, incident reports | `declared` |
| GitHub Actions OIDC token (`id-token: write`) | test runs, scans, SBOMs, builds; the CI context is copied from the signed token | `ci_verified` |
| bpcd's own GitHub sync | changes, reviews, approvals (marked independent or not), merges | `platform_verified` |
| Portal session plus a fresh TOTP code | gate decisions, risk acceptances, policy approvals, sign-offs | `human_mfa` |

A request that sets `assurance` or `actor_kind` is refused with 403.

One credential writes nothing: the optional summary token (`bpcr_…`, off unless `summary_token_file` in `bpcd.json` names a file holding one) reads `GET /v1/summary`, every project's record count, open gates and controls by status, for a dashboard. On every other route it counts as no credential.

A test run on a machine without GitHub Actions is sent as declared evidence carrying the JUnit file, never as a `test_run`: `bpc evidence add junit.xml --name pytest --attr source=local --attr format=junit`.

The first document is the **per-pull-request AI provenance record**. It covers what agents and models contributed, the human review and CI evidence, and four checks: independent approval, approval of the final head, CI on the final head, and approval before merge. It is issued as:

- Markdown and OSCAL 1.2.3 `assessment-results`, both byte-reproducible from the checkpoint they cite;
- a PDF sealed with the organisation's X.509 seal (PAdES), which validates in pyHanko;
- a DSSE-signed manifest of every output hash.

Issuing it appends a `document.issued` record and places every cited record under legal hold.

Every global checkpoint also gets an RFC 3161 timestamp from an independent TSA (`tsa_url` in `bpcd.json`, Sectigo by default; `""` or `bpcd init --no-timestamping` turns it off, and `/readyz` then reports `"timestamping": "off"`). A TSA outage leaves the checkpoint unstamped, and the next checkpoint run retries.

## What works today: documents

Every document is issued the same way: Markdown (and JSON where a standard format exists) reproducible byte for byte from the checkpoint it cites, a PDF sealed with the organisation's seal, a DSSE-signed manifest, a `document.issued` ledger record, and legal holds on every record it cites. `bpc verify` checks issued documents offline in an exported bundle (`bpcd export bundle.tar --with-documents`).

| Document | Standard output | Issue it with |
|---|---|---|
| AI provenance record for one pull request | OSCAL 1.2.3 assessment-results | `bpcd issue PROJECT REPO PR`, or the project page |
| Conformance report for one framework (any in the table below) | OSCAL 1.2.3 assessment-results | `bpcd report conformance PROJECT nist-ssdf-1.1` |
| SOC 2 CC8.1 change-management pack for an ended period | OSCAL 1.2.3 assessment-results | `bpcd report change-pack PROJECT --from --to` |
| SBOM/VEX bundle for one commit, from CI-verified SBOM uploads only | the uploaded CycloneDX/SPDX files unchanged, plus OpenVEX 0.2.0 | `bpcd report sbom PROJECT REPO SHA` |
| Plan of action and milestones from failing and stale controls | OSCAL 1.2.3 plan-of-action-and-milestones | `bpcd report poam PROJECT` |
| Compliance overview of one project | | `bpcd report overview PROJECT` |
| AI bill of materials | CycloneDX 1.7 | `bpcd report ai-bom PROJECT [--from --to]` |
| AI agent identity and permission inventory | the inventory as JSON (this tool's own format) | `bpcd report agents PROJECT` |
| CISA Secure Software Development Attestation, draft and signed | | portal only (below) |

Each can also be issued from the project page by a compliance officer.

**CISA attestation.** A compliance officer prepares the draft from the project page; every box is empty and the annex shows each item's SSDF evidence and gaps. Only an authorised official who did not prepare it can sign it (an `admin` account holds every role, so an admin who did not prepare it can sign too), ticking each item, giving name and title, and entering a fresh authenticator code. The signed version is a new document version whose PDF seal names the signer.

**POA&M owners.** On the newest POA&M, an authorised official or compliance officer (or an admin, who holds every role) sets each open item's owner and due date with a fresh authenticator code; the next version shows them.

## What works today: the portal

Sign in with password and authenticator code at the server's URL. From the overview:

1. **Team overview:** each project's control posture, the failing and stale controls, the gates waiting on you, and whether the newest checkpoint's signature verifies and has a TSA timestamp.
2. **Connect a project** (admins): create the project, mint its ingest token (shown once, after a fresh authenticator code), copy the `bpc connect` commands and the workflow YAML, then watch for its first event.
3. **Drill-down:** a project's Controls page links each piece of evidence to its ledger record, which shows the record, its assurance, its payload state and holds, and its inclusion proof in the newest checkpoint, verified on the server.
4. **Documents:** issue, download each output, and sign or assign where the document asks for it.
5. **Gates:** decide with a reason and a fresh authenticator code; the person who asked cannot decide. Every decision that needs a fresh code (gates, risk acceptances, policy approvals, sign-offs, POA&M owners, minting a token) shares one limit: after 5 wrong codes for a user within 15 minutes the session is signed out and further codes are refused until the failures age out. "The person who asked" is the request's declared `actor`: the MCP tool `gate_request`, and `bpc gate request` without `--actor`, send none, so for those requests this check does not apply. As everywhere in the portal, an `admin` passes every role check (authorised official, compliance officer) on gates, risk acceptance, policies and POA&M owners.
6. **AI activity:** agent sessions, models and tools, and AI-assisted changes against independent human review, using the same functions as the AI-BOM and the AI controls.
7. **Auditor workspace** (auditors, compliance officers, authorised officials): download a control's population for a period, draw a recorded reproducible sample, and download this project's offline bundle (verify it with `bpc verify bundle.tar --anchor KEY --allow-partial`).

## What works today: controls and frameworks

bpcd judges each project against a set of internal controls (`src/bpc/controls/controls.json`, or your own via `controls_file` in `bpcd.json`). Each control has an owner, a frequency, a procedure and a rule:

- **Per-change rules** reuse the AI provenance checks for every pull request merged in a window: independent approval, approval of the final head, approval before merge, CI on the final commit. AI-assisted changes can be singled out.
- **Evidence rules** need a record of given types *at given assurance levels* within a freshness window. A scan an agent declares never satisfies a control that needs CI-verified scans, and an annual policy approval goes stale after a year. In releases after 0.4.1 the window counts from the time the sender gave (`client_ts`) when that is before the record arrived, otherwise from its arrival (0.4.1 always counts from arrival): a record sent late is as old as it says, and none can make itself newer.

Results are `satisfied`, `failing` (listing the failing pull requests), `stale`, `no_population` or `risk_accepted`, and each cites the ledger records it rests on. Controls map to framework requirements (NIST IR 8477 relationships), which roll up to `met`, `gap`, `attention`, `accepted`, `no_activity` or `not_covered`:

| Framework | Requirements | Catalog |
|---|---|---|
| NIST SP 800-218 SSDF v1.1 | 42 tasks | NIST OSCAL, vendored unchanged and hash-pinned |
| NIST AI RMF 1.0 | 72 subcategories | NIST OSCAL, vendored unchanged and hash-pinned |
| NIST SP 800-218A SSDF profile for generative AI | 48 tasks (SSDF's 42 plus 6 on training data) | extracted verbatim from the NIST PDF, hash-pinned |
| NIST AI 600-1 Generative AI Profile | 212 suggested actions | extracted verbatim from the NIST PDF, hash-pinned |
| SOC 2 TSC common criteria CC6, CC7, CC8 | 14 | identifiers plus our own summaries |
| ISO/IEC 27001:2022 A.8.25 to A.8.34 | 10 | identifiers plus our own summaries |
| SLSA v1.2 Build and Source tracks | 7 | our own summaries |
| ISO/IEC 42001:2023 Annex A | 38 | identifiers plus our own summaries |
| EU AI Act, Regulation (EU) 2024/1689 as amended by (EU) 2026/1744 | 24 articles | article numbers plus our own summaries |
| NYDFS 23 NYCRR Part 500 (2023 amendment) | 16 sections | section numbers plus our own summaries |
| IT general controls for SOX 404 | 14 | our own model (SOX and PCAOB do not number ITGCs) |
| NAIC Insurance Data Security Model Law #668 | 11 | section numbers plus our own summaries |
| OWASP ASVS 5.0.0 Level 2, chapter V15 Secure Coding and Architecture | 13 (Levels 1 and 2) | identifiers plus our own summaries (ASVS is CC BY-SA 4.0) |
| GDPR, Regulation (EU) 2016/679 (a law, see below) | 40 paragraphs and points | article numbers plus our own summaries |

```bash
bpc controls --framework nist-ssdf-1.1     # exit 1 while any control is failing
bpcd controls export oscal/                 # OSCAL catalog of the controls + one mapping-collection per framework
```

Requirements no control speaks to stay `not_covered` rather than being claimed: most EU AI Act obligations bind providers and deployers of high-risk AI systems or general-purpose models, which a team using coding agents usually is not, so only Article 4 (AI literacy) is mapped. The summaries for ISO, EU, NYDFS and NAIC are not legal advice; the published texts are authoritative.

**Laws: evidence, not a legal opinion.** A law is one file in `src/bpc/controls/catalogs/law/`; today that is `gdpr-2016-679`. For each entry (an article and paragraph) the file says what evidence supports it, what evidence cannot show and what stays an organisational or legal duty, and every report prints the last two beside the entry's state. There are three states, and none of them says that the law is met:

- **evidence shown**: every build requirement that cites the entry passed its tests in a run that counts for the release: the run names the release commit, or whoever made the dossier states it or gave the fingerprint of the code. A run that names the commit does not show changes that were not committed when it ran;
- **evidence incomplete**: something speaks to the entry, but a citing requirement is not proven, no release commit was named, a control failed, or only a control speaks to it;
- **no evidence**: nothing speaks to it.

A build requirement cites an entry in `BRD-tracker.json`: `"legal_refs": ["gdpr-2016-679:Art.17.1"]`. A reference to an entry that does not exist stops the command and names the nearest valid ones. Scans, reviews and gates count only towards the GDPR's security entries (Article 32); they prove nothing about, say, erasure. `bpc laws gdpr-2016-679` prints the entries, and `bpc laws --check` tells early whether every reference of a build's design rules and requirements exists; releases after 0.4.1 also read a tracker that keys its requirements by id. Whether an entry fits is for a reader: references an agent chose are also listed in the requirement's `legal_refs_proposed`, and reports say beside them "proposed by an agent, not confirmed by a person" until a person takes them out of that list. A value there that is not exactly one of that requirement's `legal_refs` stops the command too. Nothing proves who took one out. Only `bpc dossier build --framework gdpr-2016-679` can say "evidence shown", because only the dossier holds the recorded test runs. `bpc report` and the server's documents stop at "evidence incomplete".

To add a law, add its file; no code changes. The file is an OSCAL catalog named `<id>.json` with the version of the text, a link to the official text, the date the entries were checked against it (`text-checked`) and, per entry, the parts `statement`, `evidence`, `limits` and `duty` and any `control` props. `gdpr-2016-679.json` is the example. A file with another shape stops every `bpc` and `bpcd` command with its name. Run `python3 tools/pin_plugin_source.py --write` afterwards, as for any change under `src/`, and `BPC_UPDATE_GOLDEN=1` for the sample report.

Agents get the same through the MCP tools `controls_status` and `requirement_status`.

**Policies, reviews and risk acceptance (portal).** Compliance officers and authorised officials approve policy versions and sign off access reviews on the Policies page, each with a fresh authenticator code. These are organisation-wide, so they are recorded in the reserved ledger project `bpc.org` and count for every project; a control cites them as `org#N`. On a project's Controls page anyone signed in except an auditor can ask to accept the risk of a failing or stale control, giving a reason, an owner and an end date at most 366 days away. An authorised official or compliance officer *other than the asker* decides, with a fresh code. While the acceptance lasts the control reads `risk_accepted`; when it lapses the control fails again.

**Evidence that expires.** `bpc evidence add cert.pdf --expires 2027-03-31` (or `expires` on the MCP tool `evidence_add`) records the last day the evidence counts, such as a certificate's expiry. After that day it no longer satisfies any control; a malformed date counts as expired.

**Populations and samples for period testing.** An auditor testing a control over a period gets the full population and a sample anyone can repeat:

```bash
bpcd population api BPC-CHG-01 --from 2026-01-01T00:00:00.000000Z --to 2026-07-01T00:00:00.000000Z --out pop.json
bpcd sample api BPC-CHG-01 --from 2026-01-01T00:00:00.000000Z --to 2026-07-01T00:00:00.000000Z --size 25 [--seed HEX]
```

The sample is the `size` items with the smallest sha256(seed ‖ item key). The seed, the population's sha256 and the selection are written to the ledger as a `sample.drawn` record before they are shown, so every draw is on the record and a sample cannot be quietly redrawn until it looks good. Reconciling the population against GitHub's own list of merged pull requests is not built yet.

**Legal holds and retention.** Every issued document holds the payloads it cites, one hold per document version, so a payload stays held while any document or litigation hold still needs it (`bpcd hold list|place|release`). With `retention_days` set in `bpcd.json`, payloads older than that are erased daily, except held ones; the chained records and hashes stay, so the ledger still verifies (`bpcd retention run --dry-run` shows what would go).

## What works today: a compliance report for one build, with no server

A build run by the Bulletproof conductor leaves its evidence in the project directory: `conductor-state.json` (verification gates, the security scan loop, the code review, agent identities, failed tasks), `BRD-tracker.json` (every requirement and its status) and `.conductor/change-log.jsonl` (each file change with its agent and phase). `bpc report` turns that into a control-mapped report on the same machine. It needs no bpcd, no network and no other Bulletproof tool:

```bash
bpc report                                   # the build in this directory, as Markdown on stdout
bpc report --build <id> --path ../payments --out compliance-report.md
bpc report --framework nist-ssdf-1.1 --format json --check   # --check: exit 1 while a control is failing
```

The build id is the one the conductor puts on its own audit events: `governance.audit_session_id`, or else the first 16 hex characters of sha256(project name + start time). The report judges the build against thirteen build controls (`src/bpc/controls/build_controls.json`: requirements tracked to a final state, security review, design review, tests, code review with findings fixed, the security scan, penetration test, third-party components, agent identities, attributed file changes, no failed tasks, the release gate, signed SLSA provenance), each `pass`, `fail` or `no evidence`, and rolls them up to the framework catalogs above as `met`, `gap`, `no evidence` or `not covered`.

The report opens with the **yardstick** a build is graded against, each with one verdict (FAIL if any mapped control fails, NO EVIDENCE if none fails but one has no evidence, PASS only if all pass) and how many of its requirements build evidence reaches:

- **NIST SSDF** (SP 800-218 v1.1), the development process;
- **OWASP ASVS 5.0.0 Level 2**, application security. Build evidence reaches only chapter V15 (components and how the software is built); the other chapters verify the running application and need an ASVS verification of it, which the report says;
- **SLSA Build Level 2**, signed and traceable builds: signed SLSA provenance read from `compliance-evidence/attestations/` (DSSE envelopes, one per line, or Sigstore bundles). The signature and the builder are not verified here, and the report says so.

A skipped scan or a pending gate is never counted as a pass, and a "What is missing" section names each file or field the build would have to record. With no evidence at all it exits 3 and lists the files it looked for. It also exits 3 when a `legal_refs` value in the tracker names no entry of a law, and names the value and the nearest entries. Every result is **declared** evidence, written by the build agent, and the report says so on its first line; for CI-verified and human-approved evidence connect a server and issue `bpcd report conformance`. A sample made from the fixture build is [`tests/buildreport/golden/sample-build.md`](tests/buildreport/golden/sample-build.md).

**From the plugin, nothing to install by hand.** The plugin ships `bin/bpc`, which Claude Code puts on the PATH of the Bash tool, and the skill `build-compliance-report`. On first use the launcher installs this package into a private environment under `~/.local/share/bulletproof-compliance/` and later runs start it directly. What it installs is pinned by `plugin/bpc.lock`: it fetches the lock's release tag with git, copies out the files the source digest covers (`plugin/lib/source_digest.py`: `pyproject.toml`, `deploy/constraints.txt`, `README.md`, `LICENSE`, `NOTICE` and every file under `src/`), and pip installs that copy only if its sha256 equals the lock's, so nothing else in the tag (a `setup.py`, say) reaches pip; dependencies are installed at the versions in `deploy/constraints.txt`. In a clone of this repository it installs the clone's source the same way. It needs Python 3.12 or newer (`BPC_PYTHON` picks one) and, on first use, git and network access; it exits 4 with the reason when it cannot install.

**The plugin is never silent about recording nothing.** Its hook still never blocks the agent and always exits 0, but at session start it tells the user (`systemMessage`) and the agent (`additionalContext`) what is not happening: when bpc is not installed yet it starts the launcher in the background to install it (log: `~/.local/share/bulletproof-compliance/background-install.log`) and names the last failure if there was one; when bpc is installed but the project is not connected to a server it says that the session is not recorded, that `bpc report` needs no server, and how to connect. Tool calls stay silent. A pull request that changes any file the digest covers updates the lock with `python3 tools/pin_plugin_source.py --write` (a test fails until it does). A release bumps the version, runs that command, and tags; on the tag, `.github/workflows/plugin-release.yml` checks that the tag's lock pins the tag and its own source, and installs bpc from the tag on a clean runner.

## What works today: connecting projects

The `bpc` client needs only `cryptography`. It never blocks on the server. Records go to a local spool first (`~/.local/state/bpc/spool/`), and the server's signed receipt for each one is kept, so `bpc audit-receipts` can later prove the server kept everything it acknowledged.

```bash
# pinned to the commit of release v0.1.0.dev14; the [mcp] extra adds the MCP server
pip install 'bulletproof-compliance @ git+https://github.com/BulletproofSoftwareAI/bulletproof-compliance@74d6417de2d900cbad55edcc4acf11c4d0b127ae'
bpc connect https://compliance.acme.com --project payments --repo .   # asks for the ingest token
bpc log "rotated the staging DB password" --attr ticket=OPS-12
bpc evidence add pentest-2026.pdf --name "annual pentest"
bpc gate request "Release v2.0" --pr 41      # prints the gate id; a human decides in the portal
bpc collect conductor                        # conductor phase and every BRD requirement, as declared evidence
bpc status
```

That commit is older than 0.3.0: it has no `bpc report`, `bpc dossier` or `bp-audit`. To use those, install release 0.4.2, also by commit:

```bash
pip install 'bulletproof-compliance[mcp] @ git+https://github.com/BulletproofSoftwareAI/bulletproof-compliance@4ef38fb3a87edbcc92e971b02648f94e069ef4da'   # v0.4.2
```

`connect` pins the server's ledger key and stores the token in `~/.config/bpc/connections.json` (0600). `--repo` writes a `.bpc.json` holding the server and project, with no secrets, so hooks and the MCP server find the right connection from the working directory. The server URL must be `https://`; plain http is accepted only when the host is exactly `localhost`, `127.0.0.1` or `[::1]`, and a URL carrying a user name or password is refused. The same rule applies to `BPC_SERVER`, a `.bpc.json` server, bpcd's `public_url` and the Action's `server` input. Neither the client nor the Action follows a redirect: a 3xx answer is a failure (the Action's step exits non-zero), and the token is never sent to the URL it names.

`BPC_SERVER`, `BPC_PROJECT` and `BPC_TOKEN` override both files, with one rule: a `BPC_TOKEN` from the environment is sent only to a server you chose, that is `BPC_SERVER` or a server in your own `connections.json`. A cloned repository writes its own `.bpc.json`, so when `BPC_SERVER` is unset and `.bpc.json` names a server that is not in `connections.json` (another host, port or path), bpc refuses before any request, and the error names both hosts. To send an environment token to the server a repository names, set `BPC_SERVER` to it; that is the only opt-in. A token stored by `bpc connect` is kept per server and only ever goes to that server.

**Conductor projects.** `bpc collect conductor` reads `conductor-state.json` and `BRD-tracker.json` in the project directory (or `--path`) and records the current phase, the tier and every requirement with its raw status, also counted as done, implemented, in progress, open, closed without being done, or other. A status it does not recognise is `other`, never done. The record is `declared` evidence: a summary for readers of the ledger, not proof that the requirements are met.

**Claude Code plugin** (`plugin/`). It records session start and stop with the model, and each tool call with the tool name and repo-relative file paths. Shell commands are recorded only as a salted hash, never as text. Records are `declared` and go to the spool; a detached `bpc flush` sends them at session start and stop. The hook always exits 0. Last measured in the end-to-end run (2026-10-26) on an idle Apple M4 Max: p95 42.7 ms warm, 127.8 ms cold (target: under 50 ms warm, under 150 ms cold); a loaded machine is slower. On machines that force `PYTHONPYCACHEPREFIX` to a directory the user can't write, Python recompiles every import on every run and the hook takes about 100 ms.

Install it from the Bulletproof plugin catalog. That installs this plugin alone; no other Bulletproof product is needed. Its hook and MCP server run `bpc`, so install the client with the `[mcp]` extra first and `bpc connect` the project:

```bash
pip install 'bulletproof-compliance[mcp] @ git+https://github.com/BulletproofSoftwareAI/bulletproof-compliance@74d6417de2d900cbad55edcc4acf11c4d0b127ae'
```

```
/plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
/plugin install bulletproof-compliance@bulletproof
```

**MCP server** (`bpc mcp`, stdio). Tools: `audit_log`, `evidence_add` (files inside the project only), `incident_report`, `gate_request`, `gate_status`, `compliance_status`, `controls_status`, `requirement_status`, `docs_list`, `doc_get`. There is no tool to decide a gate, and the server refuses a decision sent with an ingest token anyway.

**GitHub Action** (`action/ingest`). Sends test results, scans, SBOMs and builds using the run's GitHub OIDC token. The records are stored as `ci_verified`, with the repository, workflow, ref and commit taken from the signed token. The job needs `permissions: id-token: write`. A valid token is not enough: anyone who can push a branch can add a workflow to it, so the server also checks the token against the project's CI policy and answers 403 when it fails. By default it trusts only a workflow file of the connected repository itself running on `refs/heads/main` or `refs/heads/master`, so send evidence from pushes to that branch, not from pull requests. `bpcd project ci-policy PROJECT` shows the policy; `--ref PATTERN` and `--workflow PATTERN` (repeatable, `*` wildcard, matched against the token's `ref`, `workflow_ref` and `job_workflow_ref`) replace it, for example `--ref 'refs/tags/v*'` or one named workflow file. Trusting a pull-request ref (`refs/pull/*/merge`) lets every PR author mint `ci_verified` evidence, so leave it out unless that is what you want. The server also records each repository's GitHub id from the first trusted token and refuses a later repository that only reuses the name (`--forget-repository-ids` after a deliberate rename or transfer). In your workflows, pin the Action by commit, as the connect page shows: `uses: BulletproofSoftwareAI/bulletproof-compliance/action/ingest@74d6417de2d900cbad55edcc4acf11c4d0b127ae  # v0.1.0.dev14`.

*When the server gives no answer.* The Action tries three times. Then `on-unreachable` decides: `fail` (the default) fails the step; `warn` lets it pass with a warning that the record is missing and keeps the record as a build artifact of the run, with the UTC time, the kind of error and the runner's region. The artifact holds the attached file too, so on a public repository anyone signed in to GitHub can read it. A record the server refuses, a server certificate that does not check out and a setting that is refused always fail the step; a mistyped host name looks like an outage and is treated as one. `on-unreachable` and `action/resend` came with release 0.4.0: the commit pinned above does not have them. To use them, pin the Action to the commit of `v0.4.2`, `4ef38fb3a87edbcc92e971b02648f94e069ef4da`, and update the server first. The Action uses `actions/upload-artifact`; if your organization allows only listed actions, list it. GitHub prints a step's inputs in the log, so give `server` as a secret if its address must not show there.

`action/resend` sends kept records. Put it in a job of the same workflow that needs the sending jobs, as `resend-evidence` in this repository's `.github/workflows/compliance.yml` does. With `kept: all` it sends every record kept in the run, from earlier attempts too. If it finds no kept record it says so and passes, also when the artifact has expired or was deleted. What a 409 answer means depends on the release. Up to `v0.4.1` a kept record counts as delivered on every 409, also when another record has its key: compare with an export of the ledger. `v0.4.2`, pinned above, counts it only when the server stores it or says that it already has this evidence, made at the same time, from this run. A first try that did arrive although its answer was lost gives no time, so it is not confirmed either: compare the two. Otherwise, also when the server is 0.4.1 or older and does not say, the step fails, also with `on-unreachable: warn`, and names the key to look for. If the server is still down, it names the number of missing records and prints the command that runs the job again. GitHub allows that for 30 days after the run started, or for as long as the repository keeps artifacts, if that is shorter:

```bash
gh run rerun -R OWNER/REPO --job "$(gh run view RUN_ID -R OWNER/REPO --json jobs --jq '.jobs[] | select(.name == "resend-evidence") | .databaseId')"
```

Three things to know. If the job has a `name:`, use that name in the command. If the workflow cancels running jobs with `concurrency`, give each push its own group, or the repeated job can cancel a newer run. Any job of a run can upload an artifact, so use `kept: all` only when you trust every job of the workflow; otherwise pass the `kept` outputs of the sending steps.

Those outputs are empty when every record reached the server. `action/resend` then says that there is nothing to send and passes (releases up to 0.4.0 fail here). If it does find kept records of this run while `kept` is empty, it sends none, says how many it found and fails, also with `on-unreachable: warn`: a mistyped output name is empty too, and must not hide missing evidence. A job you do not trust can make this step fail by uploading an artifact, but cannot get a record sent that `kept` does not list.

A record kept by an earlier attempt still counts after *Re-run all jobs*, also when it was sent since, because its artifact stays with the run. Editing `kept` does not help: a repeated run uses the workflow of its own commit. To get that run to pass:

1. Download the artifact `bpc-unsent-…` from the run's page and look in an export of the ledger for the record with the same `idempotency_key`.
2. If it is there, delete the artifact on the run's page (this needs write access to the repository and cannot be undone) and repeat the resend job with the command above. The job lists the run's artifacts anew each time.
   This works with `kept: all`. If `kept` gives the digests from the sending steps, the resend job fails again, because
   a repeated job gets the same digests and the record they name is gone. Then repeat the job
   that sent the evidence instead: use its name in the command above. It makes and sends the evidence anew, and GitHub
   runs the resend job after it with the new outputs.
3. If it is not there, keep the downloaded file: deleting the artifact would remove what may be the only copy of that evidence, and this run cannot send it any more.

To avoid this, repeat only the resend job until it has sent the records, not all jobs.

Do not send a kept record from another workflow run. The server takes the commit from the sending run's token, and `action/resend` refuses a record of another run.

**Witness** (`action/witness`, template `witness-workflow.yml`). Run it on a schedule from a separate repository with branch protection. Each run checks that the newest global checkpoint is signed by the pinned key and is consistent with the last one witnessed, then commits it with its TSA token. A rollback, a fork or rewritten history fails the run. Auditors read checkpoints from the witness repository, not from the server. The same check runs locally:

```bash
bpc witness https://compliance.acme.com --origin compliance.acme.com/acme --anchor <server-key> --state witness/
```

## What works today: the build audit view (`bp-audit`)

`bp-audit show <build-or-session-id>` merges every audit trail it is given (or finds, with
`--discover`) into one timeline of prompts, tool calls, decisions and refusals, and labels each
entry `verified`, `chained`, `unverified` or `failed` after checking that trail's hash chain and
signatures. It never writes to a trail, and refuses to write an export into a directory that
holds one. `--jsonl` writes a hash-chained export (with `--sign-key`, closed by a signed
checkpoint) that `bp-audit verify` checks offline; `--markdown` writes the report; `--redact`
keeps hashes instead of text. `--compliance-witness`, `--broker-head`, `--memory-head` and
`--chain-head` also catch entries cut from the end of those trails. Without `--key`, `bp-audit
verify` reports an export as `CONSISTENT`, not `VERIFIED`, since an unsigned export can be
re-sealed by anyone. `show` exits 0 when every trail given was read and verified, 1 when a trail
fails verification or cannot be read, 2 on a usage error and 3 when nothing matches.

```bash
bp-audit show <session-id> --discover --compliance bundle/ --compliance-anchor <key> --jsonl build.jsonl
bp-audit verify build.jsonl --key <signer-public-key>
```

The design, including the bp-chain v1 format for trails that keep no tamper evidence of their
own, is `docs/design/2026-12-11-per-build-audit-view-design.md`.

## What works today: the proof dossier for one build (`bpc dossier`)

`bpc dossier build` writes one signed folder per build that joins every requirement in the
build's `BRD-tracker.json` to the tests that check it, the recorded test run (JUnit XML) they
passed or failed in, the scans and the gate verdicts the build recorded: requirement, test, run,
scan, sign-off. `dossier.md` is written for a reader who is not an engineer; `dossier.json` holds
the same matrix as data; every cited file is copied under `evidence/`. The folder is signed the
way the ledger signs (a DSSE envelope, Ed25519, over a sorted manifest of every file's SHA-256).

`bpc dossier verify` runs offline with only a public key you pin. It fails on a changed line in
any file, a different key, a missing or added file, a link, reordered manifest entries, a
`dossier.md` that is not what `dossier.json` renders to, and a `dossier.json` whose rows do not
follow from the evidence in the folder (it works the matrix out again from the tracker and the
recorded runs), so a re-signed but doctored dossier fails too. `--require-complete` also fails
unless every requirement is proven, every tracker entry has an id of its own, every design rule has a passing run that counts and no recorded check was refused. Exit 0 verified, 1 failed, 2 usage error, 3 an
unsigned dossier that is consistent (never 0). A signature shows
who made the dossier and that nothing changed since; it cannot show that the recorded run
happened as recorded.

`--check RECORD.json` cites a recorded run of a check or a guard hook (conductor-kernel's
`scripts/record-run.py`, format `bulletproof.recorded-run.v1`) with its output, so a refusal is part of
the signed evidence. `--check-record` cites a command's record alone (a hook's record needs its output): its output, which can hold anything the
command printed, stays with the project and the dossier gives its SHA-256.

`--design RECORD.json` cites design rules and their tests' recorded red and green runs (format
`bulletproof.design-run.v1`). A rule names its requirement and its test, so a green rule links requirement,
test and run without JUnit. A rule whose test passed but changed after its red run, in any of the runs given, does not
prove its requirement: no record says reliably that somebody looked at the change. Such a requirement is shown as "Passed, test
changed, review not recorded" and counted apart. A rule proves nothing while its command changed after the red run, while it
has only a red run, when its test failed in the red run on the same code as the green one, or when its process ended with an error that no
failed rule explains. The document gives the reason.

`--attach design-summary.json` cites what conductor-kernel's design gate judged (format `bulletproof.design-summary.v1`). The
document then lists, above the matrix, every finding the operator dropped: what they were asked, their words and the time. A
file named `design-summary.json`, or one whose content says it is such a summary, is refused when its dropped findings cannot be read.

Evidence of other code does not count. With `--commit`, a recorded check or green rule must name that commit;
with `--fingerprint` it must have that fingerprint instead, which survives a commit of the build's own
bookkeeping. Work the fingerprint out from the released code, as conductor-dev's `build-dossier.py` does with
conductor-kernel's function; one copied from a record proves nothing. `verify` cannot check it: it is the word of whoever made the dossier. Records that count must all be of one code: with changes that were not
committed, two runs can name one commit and differ, and then only `--fingerprint` can tell which one counts. A test whose JUnit names
another commit (`<property name="commit" value="..."/>` on the test or a suite around it) does not count and
is shown apart; for a test that names none, the notes say that its commit is the word of whoever made the dossier. A test that
passed in one run and was skipped in another counts as passed, but two tests of one name in one run count as the worse; a design rule's test and a JUnit test are never
taken for the same one, except that a changed test of a rule proves no requirement through JUnit either. It is
known there by the end of its title, and by its file or class where JUnit names one; where JUnit names none, the title alone decides. A script
counts as a file there only when its path has no space and it ends like a test (`.test.ts`, `.spec.js`) or lies in a folder for tests. A rule has to
give the title to its end: one that names only the beginning is not found in JUnit. Up to release 0.4.1, a changed
test with a title of more than 300 characters may not be found either.

Each dossier carries the edition of the rules and the text it was made with, and `verify` checks it by that
edition, so a dossier stays verifiable when a later bpc changes a rule or a sentence. For an older edition it
adds a warning that says what was looser; for a newer one it asks for a newer bpc.

Give each requirement its own id. When several share one, no test can show which of them it checks: the dossier
names the id and none of these requirements counts as proven. Such a dossier has edition 5, which bpc 0.4.0 does not
check. One made by an earlier bpc still verifies, with a warning, but fails with `--require-complete`.

Releases after 0.4.1 compare tests and files by their whole names; a dossier shortens long names only where it shows
them. A leading `./` makes no difference, in a design rule's file or test (`./tests/test_a.py::test_x`), in the
tracker's `test_files` or in JUnit. Paths are not resolved otherwise (`//`, `/./`, `..`, a
backslash), so write them plainly. When this changes what a dossier says, it has
edition 6, which bpc 0.4.1 does not check. One made by an earlier bpc still verifies, with a warning: a changed or
failed test could go unnoticed there.

`--unsigned` instead of `--key` makes a dossier nobody signed, marked UNSIGNED in its first line.
`bpc dossier verify DOSSIER --unsigned` then checks only that the document follows from the evidence in the
folder; it never prints VERIFIED, exits 3 instead of 0, and `--anchor` refuses such a folder.

```bash
bpc dossier keygen dossier-key.pem                     # prints the public key to give readers
bpc dossier build --path <project> --key dossier-key.pem --out dossier/ \
    --run junit.xml --check .conductor/runs/test.json \
    --scan gitleaks.json --scan semgrep.json --attach docs/threat-model.md
    # add --framework gdpr-2016-679 for a table of GDPR entries and what this build's evidence says about each
    # gitleaks.json from: gitleaks git --redact --report-format json --report-path gitleaks.json
bpc dossier verify dossier/ --anchor <public-key>
```

With `--framework`, the law's file is copied into the signed folder and `verify` works each entry's state out
again from that copy; it warns when the law it ships differs. A test run counts for the release commit when
its JUnit file names it (`<property name="commit" value="...">` on the file or a suite). For a run that names
no commit the dossier relies on the `--commit` given to `build`, says so in the row and counts those entries
apart; without `--commit`, no entry gets past "evidence incomplete". Every test linked to a citing requirement
must pass in a run that counts; the weakest of them decides what the row says. A JUnit run that names another commit never
counts. A design record that names another commit or none and counts by `--fingerprint` is counted apart too: the
fingerprint is also the word of whoever made the dossier, and `verify` cannot check that it belongs to the commit.

What to expect: the real build of section 6.2 of the design (36 requirements, 33 proven by the rules of edition 3) cites no law,
so its GDPR line reads "40 entries: 0 evidence shown, 2 evidence incomplete, 38 no evidence". The two are the
security entries its reviews and scans speak to. That is the honest answer for a build that never asked what
the GDPR needs. To change it, add requirements that cite the entries, each with a test.

`--require-complete` does not look at the law table.

Run gitleaks with `--redact`: the build refuses gitleaks output (JSON or SARIF, as a scan or an
attachment) that holds the secrets it found, and notes in the dossier when findings name commit
authors. It looks for secrets in UTF-8, UTF-16 and UTF-32, with or without a byte-order mark, but counts findings
and author names only in UTF-8 without a mark: it refuses a report in another encoding where it would miss them. It also refuses a `--scan` file
that looks like JSON (by its `.json` or `.sarif` ending or its first characters) and cannot be read as JSON; a report
with one JSON value per line needs the ending `.jsonl` or `.ndjson`, and each of its lines is checked for secrets.
Findings in such a file are not counted. In an attachment, such lines are checked only with one of these endings, and a
line that cannot be read is passed over, so check attachments yourself before you share the folder. A logged-in semgrep run writes each matched source line into its output; check that
before you share the folder.

A requirement links to every test whose name carries its id in underscore form (`FR-2` in
`test_FR_2_rejects_bad_urls`, not in `test_FR_2_1_...`) or as a JavaScript test title writes it
(`FR-2: rejects bad urls`), and to every test in the Python, JavaScript or TypeScript files the tracker
lists for it (JavaScript files are matched when the runner writes the file's path as the JUnit `classname`,
as vitest does). It is proven only when every linked test passed (a skipped one did not), and each
listed file had a test that ran; a listed file the runs do not show is named in the dossier.
Scan output from gitleaks, semgrep, trivy and SARIF tools is counted; other files are kept and
hashed but not counted.

## Place in the Bulletproof suite

[bulletproofsoftware](https://github.com/BulletproofSoftwareAI/bulletproofsoftware) installs
the whole Bulletproof toolset as one Docker Compose stack, and bpcd is one of its services.
That suite's release one,
[v1.0.0](https://github.com/BulletproofSoftwareAI/bulletproofsoftware/releases/tag/v1.0.0), was
published on 2026-11-28 (tag `v1.0.0`, commit `b3fc93e`). What that release records:

- `components.lock` pins this repo at tag `v0.1.0.dev14`, commit
  `74d6417de2d900cbad55edcc4acf11c4d0b127ae`, for its `python-services` and `workspace`
  images. `build/components/compliance.sh` installs the server into the
  `python-services` image; nothing is built for `workspace` yet: no file under the suite's
  `images/workspace/` names this repo.
- In the suite's `compose.yaml` bpcd is the `compliance` service, in its own container
  (`bulletproofsoftware-compliance` by default), with its ledger, keys and documents on the
  `compliance-data` volume. The service's start script, `compliance-init`, runs `bpcd init`
  with `--no-timestamping`, and its run script unsets `BPC_GITHUB_TOKEN` before bpcd starts.
- The stack's front door passes on only `GET` and `HEAD` of `/api/compliance/readyz` and
  `/api/compliance/v1/summary`, and only for a session signed in to the stack's home page;
  bpcd still checks its own read-only summary token there.
- The portal itself is shown inside the home app's frame under `/compliance/` (the suite's
  `docs/dashboard.md`, "Full views inside the frame"), with `bpcd serve --base-path` and
  `--frame-ancestors self`. Its identity mode stands in for the portal's own sign-in: the front
  door adds the home app's signed `X-Bp-Identity` assertion for a session signed in to the
  stack's home page, and step-up codes are checked against the home app's TOTP secret
  (`--step-up-totp-secret-file`). The portal's ingest API and health paths stay off that
  route.
- The setup instructions in this README pin the client install and the Action to the commit
  of `v0.1.0.dev14`, the same commit that release pins (`CHANGELOG.md`, 0.1.0.dev14).

Later suite releases: v1.0.1 to v1.0.6 pin `v0.1.0.dev15`. Suite v1.0.7 pins `v0.3.0`.
In all of these, `bpc` itself is not part of the `workspace` image. The suite's `main` adds it for
the next suite release.
