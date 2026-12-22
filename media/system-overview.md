# bulletproof-compliance: System Overview Briefing

## Executive Summary

`bulletproof-compliance` (version 0.1.1) is a central compliance system designed for development teams building software across multiple projects, including projects utilizing AI coding agents. The system enables client projects to stream evidence into a centralized server (`bpcd`), which stores records in a tamper-evident ledger (`bpc.core`). Using this verifiable ledger, the system automatically generates standards-based compliance documentation, including NIST SSDF, SOC 2 change management packs, AI provenance records, SBOM/VEX bundles, and OSCAL 1.2.3 artifacts.

The current implementation provides a tamper-evident evidence ledger utilizing per-project hash chains with RFC 6962 Merkle checkpoints, a single-process server operating on SQLite, an interactive management portal, standalone offline build reporting (`bpc report`), multi-trail audit visualization (`bp-audit`), and integration components for Claude Code and GitHub Actions. System configuration is enforced through strict, non-bypassable credential rules that map write permissions directly to cryptographic credential types rather than caller assertions.

---

## Detailed Analysis of Key Themes

### System Architecture and Core Components

`bulletproof-compliance` consists of several discrete software components that operate together or standalone:

```
+-----------------------------------------------------------------------------------+
|                                 bulletproof Suite                                 |
|                                                                                   |
|  +--------------------------+    +---------------------------------------------+  |
|  | GitHub Actions / Agents  |    |               bpcd Server                   |  |
|  |  - action/ingest         |    |  - SQLite Ledger (bpc.core)                 |  |
|  |  - Claude Code Plugin    |===>|  - Portal & Dashboard                       |  |
|  |  - bpc CLI / MCP Server  |    |  - Document Generator (OSCAL, PDF, JSON)    |  |
|  +--------------------------+    +---------------------------------------------+  |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  |                            Standalone Tools                                 |  |
|  |  - bpc report (No-server build reporting via conductor files)                 |  |
|  |  - bp-audit (Multi-trail audit stream analyzer)                               |  |
|  |  - action/witness (Independent checkpoint monitoring)                      |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

1. **Evidence Ledger (`bpc.core`)**: Maintains per-project hash chains combined with RFC 6962 Merkle checkpoints rendered in C2SP signed-note format. Payloads use salted commitments, allowing personal data to be erased while keeping the hash chain fully verifiable. Ledger integrity is guaranteed through DSSE-signed ingest receipts, dual-signed key rotation, key revocation, and optional RFC 3161 timestamps.
2. ** Server (`bpcd`)**: A single-process server backed by SQLite holding the ledger. It interfaces directly with GitHub, ingests evidence from AI agents and CI pipelines, records human decisions, and renders reproducible compliance reports.
3. **Client & MCP Interface (`bpc`)**: A command-line client and Model Context Protocol (MCP) server that spools records locally (`~/.local/state/bpc/spool/`) and receives DSSE-signed receipts from `bpcd`.
4. **Standalone Build Reporting (`bpc report`)**: Evaluates conductor state files (`conductor-state.json`, `BRD-tracker.json`, `.conductor/change-log.jsonl`) locally without requiring network access or a running `bpcd` instance.
5. **Per-Build Audit View (`bp-audit`)**: Merges multiple audit logs into a unified timeline, performing cryptographic verification across linked trails.

---

### Assurance Model and System Capabilities

#### Fixed Credential Write Assurance
Write capabilities are strictly determined by the submitted credential type and cannot be overridden by request payload attributes:

| Credential Type | May Write | Recorded Assurance |
| ------ | ------ | ------ |
| Project ingest token (`bpci_…`) | agent sessions, actions, model use, logs, evidence, gate requests, incident reports | `declared` |
| GitHub Actions OIDC token (`id-token: write`) | test runs, scans, SBOMs, builds; CI context copied from signed token | `ci_verified` |
| `bpcd`'s own GitHub sync | changes, reviews, approvals (marked independent or not), merges | `platform_verified` |
| Portal session plus fresh TOTP code | gate decisions, risk acceptances, policy approvals, sign-offs | `human_mfa` |

Any request attempting to explicitly set `assurance` or `actor_kind` is refused with HTTP 403. An optional summary token (`bpcr_…`) configured via `summary_token_file` in `bpcd.json` grants read-only access to `GET /v1/summary`, project record counts, and control statuses for dashboards; on all other routes, it counts as no credential.

#### Document Generation Standard Outputs
Every document issued by `bpcd` is byte-reproducible from its cited checkpoint, sealed with an X.509 PAdES PDF seal (validating in pyHanko), accompanied by a DSSE-signed manifest of output hashes, and appends a `document.issued` record while placing cited records under legal hold.

| Document Description | Standard Output Format | Generation Command |
| ------ | ------ | ------ |
| AI provenance record for one pull request | OSCAL 1.2.3 assessment-results | `bpcd issue PROJECT REPO PR` |
| Conformance report for one framework | OSCAL 1.2.3 assessment-results | `bpcd report conformance PROJECT nist-ssdf-1.1` |
| SOC 2 CC8.1 change-management pack | OSCAL 1.2.3 assessment-results | `bpcd report change-pack PROJECT --from --to` |
| SBOM/VEX bundle for one commit | Uploaded CycloneDX/SPDX unchanged + OpenVEX 0.2.0 | `bpcd report sbom PROJECT REPO SHA` |
| Plan of Action and Milestones (POA&M) | OSCAL 1.2.3 plan-of-action-and-milestones | `bpcd report poam PROJECT` |
| Compliance overview of one project | Overview summary format | `bpcd report overview PROJECT` |
| AI bill of materials | CycloneDX 1.7 | `bpcd report ai-bom PROJECT [--from --to]` |
| AI agent identity & permission inventory | Tool's internal JSON inventory format | `bpcd report agents PROJECT` |
| CISA Secure Software Development Attestation | Draft and signed attestation formats | Portal only |

#### Framework and Control Mappings
`bpcd` evaluates projects using internal rules (`src/bpc/controls/controls.json` or custom rules defined in `controls_file`) mapped to framework requirements via NIST IR 8477 relationships. Evaluated statuses include `satisfied`, `failing`, `stale`, `no_population`, or `risk_accepted`.

| Framework | Mapped Requirements | Catalog Source / Methodology |
| ------ | ------ | ------ |
| NIST SP 800-218 SSDF v1.1 | 42 tasks | NIST OSCAL (vendored unchanged, hash-pinned) |
| NIST AI RMF 1.0 | 72 subcategories | NIST OSCAL (vendored unchanged, hash-pinned) |
| NIST SP 800-218A SSDF profile for gen AI | 48 tasks | Extracted verbatim from NIST PDF, hash-pinned |
| NIST AI 600-1 Generative AI Profile | 212 suggested actions | Extracted verbatim from NIST PDF, hash-pinned |
| SOC 2 TSC common criteria CC6, CC7, CC8 | 14 | Identifiers plus internal summaries |
| ISO/IEC 27001:2022 A.8.25 to A.8.34 | 10 | Identifiers plus internal summaries |
| SLSA v1.2 Build and Source tracks | 7 | Internal summaries |
| ISO/IEC 42001:2023 Annex A | 38 | Identifiers plus internal summaries |
| EU AI Act, Regulation (EU) 2024/1689 as amended by (EU) 2026/1744 | 24 articles | Article numbers plus internal summaries (Article 4 mapped) |
| NYDFS 23 NYCRR Part 500 (2023 amendment) | 16 sections | Section numbers plus internal summaries |
| IT general controls for SOX 404 | 14 | Internal model (SOX/PCAOB unnumbered ITGCs) |
| NAIC Insurance Data Security Model Law #668 | 11 | Section numbers plus internal summaries |
| OWASP ASVS 5.0.0 Level 2 (Chapter V15) | 13 (Levels 1 and 2) | Identifiers plus internal summaries (CC BY-SA 4.0) |

---

## Installation, Deployment, and Workflows

### Server Initialization and Deployment

`bpcd` requires Python 3.12 or newer. Installing the server slice with PDF support requires system-level dependencies:
```bash
pip install '.[server]'          # WeasyPrint requires Pango: brew install pango / apt install libpango-1.0-0
```

#### Initialization Sequence
1. Execute `bpcd --data-dir /srv/bpcd init --origin compliance.acme.com/acme --org "Acme Ltd" --public-url https://compliance.acme.com --admin-email you@acme.com`.
2. The command prompts for an admin password and outputs an `otpauth://` URI.
3. The prompt validates one TOTP code from an authenticator app prior to writing state.
4. Add projects and ingest tokens:
   ```bash
   bpcd --data-dir /srv/bpcd project add payments --name "Payments API" --repo acme/payments
   bpcd --data-dir /srv/bpcd token mint payments --label "agent hooks"
   ```
5. Start the server behind a TLS proxy on default port `8740`:
   ```bash
   BPC_GITHUB_TOKEN=<read-only token> bpcd --data-dir /srv/bpcd serve --port 8740
   ```

#### Local Docker Quickstart (No Domain / No TLS Proxy)
Local execution utilizes `deploy/compose.local.yaml` bound to `127.0.0.1:8740`:
```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-compliance.git
cd bulletproof-compliance/deploy
docker compose -f compose.local.yaml pull
docker compose -f compose.local.yaml run --rm bpcd init --origin localhost/acme --org "Acme Ltd" \
     --public-url http://localhost:8740 --admin-email you@acme.com --no-timestamping
docker compose -f compose.local.yaml run --rm bpcd project add payments --name "Payments API" --repo acme/payments
docker compose -f compose.local.yaml up -d
curl -s http://127.0.0.1:8740/readyz
```
Minting additional tokens on local Docker:
```bash
docker compose -f compose.local.yaml exec bpcd bpcd token mint payments --label laptop
```

#### Client Connection Workflow
Clients install the package pinned to release tag `v0.1.0.dev14` (commit `74d6417de2d900cbad55edcc4acf11c4d0b127ae`):
```bash
pip install 'bulletproof-compliance @ git+https://github.com/BulletproofSoftwareAI/bulletproof-compliance@74d6417de2d900cbad55edcc4acf11c4d0b127ae'
bpc connect https://compliance.acme.com --project payments --repo .
```
`bpc connect` pins the ledger key and stores configuration in `~/.config/bpc/connections.json` (permissions `0600`). It generates a un-secret `.bpc.json` inside the repository directory.

---

### Verification and Audit Tools

#### Offline Ledger Bundle Verification
Auditor bundles exported via `bpcd export bundle.tar --with-documents` are verified using:
```bash
pip install .
bpc verify bundle/ --anchor <ledger-public-key> --witness latest.note --receipts receipts.jsonl
```
To verify timestamping tokens issued by an independent Time Stamping Authority (TSA), install `pip install '.[tsa]'` (which includes `pyHanko`) and provide `--tsa-root tsa-root.pem`.

#### Standalone Build Reports (`bpc report`)
For builds conducted via the Bulletproof conductor, standalone compliance grading executes locally without a server:
```bash
bpc report
bpc report --build <id> --path ../payments --out compliance-report.md
bpc report --framework nist-ssdf-1.1 --format json --check
```
Build evidence is evaluated against thirteen build controls (`src/bpc/controls/build_controls.json`) and graded across NIST SSDF, OWASP ASVS 5.0.0 Level 2 (Chapter V15), and SLSA Build Level 2.

#### Multi-Trail Audit Inspection (`bp-audit`)
`bp-audit` consolidates separate audit streams (prompts, tool calls, decisions, refusals) into a single chronological view:
```bash
bp-audit show <session-id> --discover --compliance bundle/ --compliance-anchor <key> --jsonl build.jsonl
bp-audit verify build.jsonl --key <signer-public-key>
```

---

## Configuration, Ingest Rules, and Security Boundaries

### Security Boundaries and Network Policies
* **Transport Security**: Server endpoints require `https://`. Plain `http://` is strictly rejected unless the target hostname is `localhost`, `127.0.0.1`, or `[::1]`. Credentials in URLs are explicitly blocked. Redirects (HTTP 3xx) are treated as hard failures, preventing token leakage.
* **Environment Overrides**: `BPC_SERVER`, `BPC_PROJECT`, and `BPC_TOKEN` override stored configuration files. However, an environment `BPC_TOKEN` is only transmitted to servers explicitly declared in `BPC_SERVER` or stored in `connections.json`. If a cloned repo specifies an unknown server in `.bpc.json`, execution stops before sending network requests.
* **GitHub Actions CI Policy**: `action/ingest` verifies signed OIDC tokens (`id-token: write`). By default, `bpcd` trusts only workflows matching `refs/heads/main` or `refs/heads/master`. Customizing branch/workflow trust rules requires explicitly modifying the CI policy:
  ```bash
  bpcd project ci-policy PROJECT --ref 'refs/tags/v*' --workflow '.github/workflows/ci.yml'
  ```
  Trusting pull request refs (`refs/pull/*/merge`) allows any PR author to generate `ci_verified` evidence and is discouraged unless explicitly intended.
* **Repository ID Tracking**: `bpcd` records the GitHub repository ID upon receiving the first trusted token, rejecting any renamed or recreated repository attempting to reuse the repository name until cleared via `--forget-repository-ids`.

### Security Throttling and Administrative Rules
* **Multi-Factor Throttling**: Interactive operations requiring fresh TOTP entries (gate decisions, risk acceptances, policy approvals, sign-offs, POA&M owner edits, token minting) enforce a lockout threshold: 5 incorrect attempts within 15 minutes terminates the user session and blocks further inputs until failures age out.
* **Separation of Duties**:
  * **Gate Decisions**: Requests created without an explicit actor (e.g., via MCP tool `gate_request`) do not enforce actor segregation. For identified requests, the original requester is barred from deciding their own gate.
  * **Risk Acceptances**: A risk acceptance (valid for a maximum of 366 days) must be approved by an authorized official or compliance officer other than the original requester.
  * **CISA Attestations**: Drafted by a compliance officer with empty check-boxes; signing must be performed by an authorized official who did not prepare the draft. Administrative accounts (`admin`) inherit all roles but remain bound by self-approval prohibitions.

---

## System Limits and Constraints

* **PyPI Availability**: `bulletproof-compliance` is currently at status `0.1.1` and is **not** published on PyPI. It must be installed directly from the git repository source.
* **Unanchored Ledger Records**: Verification is strict by default. Records created after the latest signed global checkpoint fail verification under standard execution. Passing `--allow-unanchored` degrades unanchored record failures to warnings, but unanchored records **never** count as valid compliance evidence.
* **TSA Verification Requirements**: RFC 3161 timestamp validation requires the optional `[tsa]` dependency group (`pyHanko`). Without this extra package, checkpoint timestamps are reported as not checked, never as checked.
* **Reconciliation Limitations**: Automated population reconciliation against GitHub's native merged pull request lists is not currently implemented.
* **Standalone Build Limitations**: Standalone build reports (`bpc report`) produce `declared` evidence only. Verification of OWASP ASVS is limited to Chapter V15 (build and components), as full application testing requires external verification. SLSA Build Level 2 provenance signatures and builder identity are parsed but not cryptographically validated inside `bpc report`.
* **Python Environment Sensitivity**: On systems where `PYTHONPYCACHEPREFIX` is configured to a non-writable path, Python is forced to recompile imports on every execution, increasing Claude Code plugin hook execution latency to approximately 100 ms (compared to idle Apple M4 Max benchmarks of 42.7 ms warm / 127.8 ms cold).
* **Bulletproof Suite Integration**: Within the `bulletproofsoftware` Docker Compose stack (release `v1.0.0`, commit `b3fc93e`), `bpcd` runs as the `bulletproofsoftware-compliance` container. The stack proxy limits unauthenticated external exposure strictly to `GET` and `HEAD` requests for `/api/compliance/readyz` and `/api/compliance/v1/summary`.

---

## Important Quotes and Direct Excerpts with Context

### 1. Proof of Ingestion Receipt and Ledger Design
> *"Per-project hash chains, with RFC 6962 Merkle checkpoints in C2SP signed-note format. Salted payload commitments, so erasing personal data leaves the chain verifiable."*
* **Context**: Found under the section `What works today: the evidence ledger (bpc.core)`. This design ensures compliance with privacy mandates (like GDPR) by permitting data erasure without corrupting the cryptographic integrity of historical hash chains.

### 2. Standalone Build Reporting Lineage
> *"Every result is declared evidence, written by the build agent, and the report says so on its first line; for CI-verified and human-approved evidence connect a server and issue bpcd report conformance."*
* **Context**: Found under `What works today: a compliance report for one build, with no server`. It highlights the security distinction between local offline build evaluation and centralized server-verified attestation.

### 3. Non-Bypassable Credential Security
> *"Who may write what is fixed by the credential, never by the request..."*
* **Context**: Found under `What works today: the server (bpcd), first slice`. This fundamental design rule prevents privilege escalation attacks by ignoring requested assurance levels or claimed actor roles in API payloads.

### 4. Continuous Audit Witnessing Strategy
> *"A rollback, a fork or rewritten history fails the run. Auditors read checkpoints from the witness repository, not from the server."*
* **Context**: Found under `What works today: connecting projects` (Witness sub-section). This architectural pattern separates ledger storage from verification proof, ensuring an untrusted or compromised server cannot alter historical audit records undetected.

---

## Actionable Insights

### Operational Command Quick Reference

```bash
# 1. Verification of offline compliance export bundles
bpc verify bundle/ --anchor <ledger-public-key> --witness latest.note --receipts receipts.jsonl

# 2. Local verification of build artifacts without server connection
bpc report --framework nist-ssdf-1.1 --format json --check

# 3. Drawing reproducible audit samples from population data
bpcd population api BPC-CHG-01 --from 2026-01-01T00:00:00.000000Z --to 2026-07-01T00:00:00.000000Z --out pop.json
bpcd sample api BPC-CHG-01 --from 2026-01-01T00:00:00.000000Z --to 2026-07-01T00:00:00.000000Z --size 25

# 4. Ingesting local unit testing results into the ledger
bpc evidence add junit.xml --name pytest --attr source=local --attr format=junit

# 5. Executing multi-trail timeline inspection and verification
bp-audit show <session-id> --discover --compliance bundle/ --compliance-anchor <key> --jsonl build.jsonl
bp-audit verify build.jsonl --key <signer-public-key>
```

### System Exit Codes Reference

| Command / Tool | Exit Code | Meaning / Condition |
| ------ | ------ | ------ |
| `bpc verify` | `0` | Bundle verified successfully. |
| `bpc verify` | `1` | Problems found (names project and record). |
| `bpc verify` | `2` | Usage error. |
| `bpc report --check` | `1` | One or more evaluated controls are failing. |
| `bpc report` | `3` | No evidence files found at specified path. |
| Plugin Launcher | `4` | Installation failure (lacks network, git, or Python 3.12+). |
| `bp-audit show` | `0` | All trails read and cryptographically verified. |
| `bp-audit show` | `1` | Verification failed or trail unreadable. |
| `bp-audit show` | `2` | Command usage error. |
| `bp-audit show` | `3` | No log entries matched search criteria. |

### System Endpoint and Health Diagnostics

* `GET /healthz`: Responds while the `bpcd` process is running.
* `GET /readyz`: Validates process health, reads the ledger, and verifies the signature of the newest global checkpoint. Returns JSON payload (e.g., `{"ok":true,"origin":"localhost/acme","ledger":"readable","timestamping":"off"}`).
* `GET /health`: Returns the Bulletproof suite's shared `health/v1` status response.