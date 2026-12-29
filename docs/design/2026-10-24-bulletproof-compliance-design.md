# Plan: `bulletproof-compliance`, a central compliance system for SDLC and agent-assisted development

## Context

`bulletproof-compliance` replaces three predecessor repositories (`bulletproof-compliance-service`, `-jobs` and `-portal`) with one system. Its goals:

- **One central compliance system** for a single company or development team working across many projects. It does not drop into individual projects.
- It generates **industry-standard compliance documents** for SDLC and agent-assisted coding projects.
- **As lightweight and efficient as possible**, with **auditable, immutable artifacts**.
- A portal that is **impressive and easy to use**.

**Design decisions:**

| Area | Decision |
|---|---|
| Build approach | **New core plus harvested hardened modules.** No stitching of the legacy repos |
| Repo | New `bulletproof-compliance`; archive the three old repos only after verification |
| Client surfaces | MCP server, `bpc` CLI, Claude Code plugin hooks, GitHub Action. All push to the central server |
| Runtime | Lite single process on SQLite by default |
| Documents | All four groups: SDLC core, agentic coding, organization-level ISMS, and the existing regulatory reports rebuilt on the new model |
| Formats | Markdown master, **signed PDF**, NIST **OSCAL** JSON, plus native SBOM/attestation formats |
| Auth | Built-in team accounts with TOTP MFA and roles; OIDC optional |
| Portal | Server-rendered Jinja with HTMX and Alpine.js vendored. No Node, no build step |
| Public DSR portal | Deferred |

### Why a new core rather than merging the predecessors

**The integrity core has to be rewritten either way.**

- **Audit chain and storage:**
  - `bulletproof-compliance-service/audit_chain.py:144` verifies each row against its own stored `prev_hash`, so deleting rows goes undetected.
  - `db.py:31` has no triggers to stop rows being changed or deleted.
  - `bulletproof-compliance-jobs/app/merkle.py:79-80` duplicates the odd leaf with no domain separation (the CVE-2012-2459 class of bug).
- **Data handling:**
  - `retention.py:182` deletes audit rows.
  - `app.py:396-405` returns `valid: true` for signatures it never checked.
- **Signing:**
  - The two signing stacks can't verify each other's signatures.
  - The portal declares pyHanko but never imports it. Its "signed PDF" is custom metadata, not a signature a PDF reader recognises.

**The legacy tests and code don't carry over well.**

- 13 of the 33 portal test files run against a fake client (`tests/_fakes.py`).
- About 15.5k lines of portal routers and templates, plus a 2.1k-line API client, are tied to an old insurance-focused REST contract that contains stubs.

### Standards baseline, as of October 2026 (it shapes the formats)

- **OSCAL 1.2.x** is current and adds a Control Mapping model. The mapping model can't be validated by oscal-cli yet, so mappings are validated against the JSON schemas directly.
- **CycloneDX 1.7** (21 Oct 2025, ECMA-424 2nd edition) is current.
- **SLSA v1.1/1.2** is current; 1.2 adds a Source track.
- **NIST SSDF 800-218 v1.1** is final, and the v1.2 draft adds PO.6 and PS.4.
- **The CISA Secure Software Development Attestation is voluntary now.** OMB M-26-05 (23 Jan 2026) rescinded the government-wide mandate, though agencies may still request the form. It is signed by the CEO or a designee.

Sources: [Covington](https://www.insidegovernmentcontracts.com/2026/02/omb-rescinds-the-common-form-secure-software-attestation-requirement/), [Crowell](https://www.crowell.com/en/insights/client-alerts/software-de-simplified-trump-administration-rescinds-standardized-secure-software-development-attestation-requirements), [OSCAL releases](https://github.com/usnistgov/OSCAL/releases), [OSCAL mapping 1.2.0](https://pages.nist.gov/OSCAL-Reference/models/v1.2.0/mapping/json-reference/), [oscal-cli #316](https://github.com/usnistgov/oscal-cli/issues/316), [CycloneDX news](https://cyclonedx.org/news/), [SLSA v1.1](https://slsa.dev/blog/2025/04/slsa-v1.1), [NIST SSDF 1.2](https://www.nist.gov/news-events/news/2025/12/secure-software-development-framework-ssdf-version-12-available-public).

## Architecture

```
  projects (many)                                 central server  bpcd  (one per team, single uvicorn worker)
  ───────────────                                 ───────────────────────────────────────────────────────────
  Claude Code ─plugin hooks─┐                     ingest API — credential class limits record types + assurance
  any agent ───MCP──────────┼─HTTPS + spool──▶    ledger (per-project chains, SQLite WAL) ─ signed receipts back
  developer ───bpc CLI──────┤                     blobs (salted, per-record) · checkpoints (RFC 6962, signed, TSA)
  CI ──────────GitHub Action┘ (GitHub OIDC)       GitHub sync (bpcd pulls PRs/reviews/attestations itself)
                                                  controls (internal controls → framework mappings)
  witness ◀── separate repo, scheduled Action ──  document engine → MD / PAdES PDF/A-3 / OSCAL / CycloneDX / in-toto
              (verifies consistency, then commits)  portal (HTMX) · jobs · auditor export bundles
```

### 1. Ledger (`bpc.core`, depends only on the standard library and `cryptography`)

- **Record:**
  - Fields: `{v, project, seq, client_ts, received_ts, type, actor_ref, actor_kind, assurance, classification, payload_commit, payload_ref, idempotency_key, prev_hash, hash}`.
  - Hashing: `hash = sha256("bpc.record.v1\x00" ‖ canonical(record∖hash))`, which includes `prev_hash`. Per-project chains.
  - Canonical form: JSON with sorted keys, compact separators, UTF-8, **floats forbidden** (integers and strings only). It is not called RFC 8785. A test runs the RFC 8785 vectors over the subset we allow.
- **Privacy that survives erasure:**
  - `payload_commit = sha256(salt ‖ payload)`, with a random 32-byte salt **per record** stored with the blob.
  - Erasure deletes the blob and its salt, which makes the commitment unlinkable. It then appends an `erasure` record.
  - `actor_ref` is an opaque id resolved through an erasable `actors` table.
  - Command hashes are salted the same way. There is no cross-record deduplication.
- **Storage:**
  - SQLite `ledger` with `UNIQUE(project, seq)` and `UNIQUE(project, idempotency_key)`.
  - Writes go through one `BEGIN IMMEDIATE` per append.
  - A repeat with the same key and body returns the original record. The same key with a different body returns 409, and so does a repeat whose stored payload was erased or no longer matches.
  - For a caller with a GitHub OIDC token, the 409 also holds `already_stored`: `true` only when the stored record is `ci_verified` and has the same type, classification, attributes and payload (read from the store), the `client_ts` the request gives, if it gives one, from the same repository, run and commit. Nothing else of the stored record is shown, and an ingest token gets no such field.
  - Keys that start with `gha:` (action/ingest) or `gh:` (the GitHub sync) can be worked out beforehand, so an ingest token that sends one gets 403, and so does an OIDC caller that sends a `gh:` key.
  - `BEFORE UPDATE/DELETE` triggers raise ABORT. They guard against bugs only; the witness is the real defence.
- **Time:**
  - The server sets `received_ts`, and documents assign records to periods by `received_ts` inside witnessed checkpoints.
  - Records that arrive after a document was issued produce a *supplement*. The issued document is never rewritten.
- **Checkpoints:**
  - Each project gets an RFC 6962 tree: leaf `0x00`, node `0x01`, odd node promoted.
  - A **global checkpoint** in C2SP signed-note form covers every project head.
  - Every checkpoint gets an **RFC 3161 timestamp from an independent TSA**. This is on by default, the TSA URL is configurable, and a checkpoint that hasn't been timestamped is flagged.
  - Inclusion and consistency proofs are served at `/v1/proofs/*`.
- **Witness:**
  - `bpc witness` runs as a scheduled GitHub Action in a **separate repo with branch protection**, which GitHub holds and timestamps independently.
  - It fetches the latest checkpoint, **checks the consistency proof against the last checkpoint it accepted**, and only then commits.
  - Auditors fetch from the witness directly, never through bpcd.
  - Docs state the remaining exposure: records newer than the latest witnessed checkpoint.
- **Signed receipts:** every ingest returns a receipt `{project, seq, hash, checkpoint_hint}` signed by the server. Clients keep receipts, so `bpc audit-receipts` can prove the server dropped or changed a record.
- **Keys:**
  - Ed25519, with `kid` set to the RFC 7638 JWK thumbprint.
  - Signing goes through a pluggable `Signer`: a 0600 file (dev), PKCS#11 / YubiKey, or the macOS Keychain.
  - Every key has a validity window.
  - Rotation is a transition record **signed by both the old and new key** and witnessed.
  - A documented compromise procedure lets you revoke a key and re-anchor trust from the witness.
  - JWKS is published, and also mirrored in the witness repo.
- **Verification:** `bpc verify bundle.tar` runs offline and checks:
  - contiguous seq numbers and prev-links
  - every checkpoint recomputed from its records, plus its signature
  - the TSA tokens
  - consistency with the witness
  - every blob commitment
  - every document manifest

### 2. Ingest trust: who may assert what (fixes agent-forged evidence)

| Credential | Record types it may write | `assurance` |
|---|---|---|
| Project ingest token (hooks, MCP, CLI) | `agent_session`, `agent_action`, `model_use`, `log`, `evidence` (declared), `gate_request`, `incident_report` | `declared` |
| GitHub Actions OIDC token (signature, issuer, audience, lifetime; repository connected to the project; ref and workflow trusted by the project's CI policy, by default a workflow file of the repository on main or master; sha taken from the token) | `test_run`, `scan`, `sbom`, `build` | `ci_verified` |
| bpcd's own GitHub sync (GitHub App, read-only) | `change`, `review`, `approval`, `merge`, and verifying `attest-build-provenance` output | `platform_verified` |
| Portal session with MFA step-up | `gate_decision`, `risk_acceptance`, `policy_approval`, `attestation_signoff` | `human_mfa` |

- **Control rules declare the minimum assurance they accept.** For example, CC8.1 "approved before merge" needs `platform_verified` review plus approval with **approver ≠ author**.
- A `Co-Authored-By:` trailer counts only as **declared** AI authorship. It is backed by hook and session records where those exist.

### 3. Clients (one `bpc` package)

- **`bpc connect <server> --project <id>`:** stores the URL and ingest token (0600).
- **Offline spool:** `~/.local/state/bpc/spool/*.jsonl` plus the receipts store.
- **CLI commands:** `log`, `evidence add`, `gate request|status`, `collect git` (declared, used as a hint only), `verify`, `export --auditor`, `docs list|get`, `audit-receipts`.
- **MCP server (`bpc mcp`, stdio):**
  - Built on the pattern in `bulletproof-process-knowledge-mcp/server.py`.
  - Tools: `audit_log`, `evidence_add`, `gate_request`, `gate_status`, `incident_report`, `compliance_status`, `requirement_status`, `docs_list`, `doc_get`.
  - No decision tool. Even if one were added, the server would reject a decision made with an ingest token, and a test checks that.
- **Claude Code plugin:**
  - Layout follows the governance and context-guard plugins.
  - `SessionStart` sends the model and project. `PostToolUse` sends the tool, paths and a salted command hash. `Stop` sends a summary.
  - Standard library only; writes to the spool. Latency is measured cold and warm, with p95 targets of under 50 ms warm and under 150 ms cold.
- **GitHub Action:**
  - Exchanges the GitHub OIDC token, then uploads JUnit, SARIF, the SBOM and the attestation reference.
  - Optionally fails the build on an open required gate or on a verify failure.
  - Ships with the witness workflow as a second template.

### 4. Controls (`bpc.controls`)

- **Internal control layer:** each control (for example "PRs need one independent approval") has an owner, a frequency, a procedure, a freshness window, a minimum assurance, and evidence rules. It maps to framework requirements through **OSCAL 1.2 mapping-collections**.
- **Framework catalogs** in OSCAL catalog/profile JSON:
  - NIST SSDF 800-218 v1.1 (v1.2 draft as an opt-in profile) and 800-218A
  - SOC 2 TSC CC8.1 plus related CC6 and CC7
  - ISO/IEC 27001:2022 A.8.25–8.34
  - NIST AI RMF 1.0 plus AI 600-1
  - ISO/IEC 42001 Annex A
  - SLSA v1.1/1.2 (Build and Source tracks)
  - EU AI Act, SOX ITGC, NY DFS 500, NAIC
- **Licensing:**
  - NIST and CISA text is public domain and can be included verbatim.
  - ISO, AICPA and NAIC catalogs contain **ids plus our own paraphrased wording only**, shipped as a separately licensed `catalogs-restricted/` data package.
- **Auditor features:**
  - Manual evidence uploads have an expiry date.
  - Risk acceptances have an owner, an expiry and an approver.
  - Policies are versioned, approved, and reviewed annually.
  - Type II period reporting includes a full population export reconciled against GitHub, **reproducible sampling** (seeded and recorded), and the rule definitions in the bundle.
  - Generated POA&M items need a person to set the owner and due date.
- **Collector rewrite:** the project-contract readers move from `sources.py` into an optional `bpc collect conductor`. It reads `current_phase.name` and the real BRD statuses, and has no first-5 cap.

### 5. Documents (`bpc.docs`)

- **Pipeline:** generator → structured model → renderers.
  - Markdown via Jinja.
  - **PDF:** the harvested WeasyPrint pipeline, then watermark, then **PAdES B-LTA on PDF/A-3** with the manifest embedded. The org **seal** is applied last. The approver is recorded in `/Reason` and in the ledger.
  - **OSCAL 1.2.x:**
    - component-definition for each project
    - SSP, with operator-entered system details
    - assessment-plan and assessment-results (the results import the plan)
    - POA&M
  - **Native formats:**
    - CycloneDX 1.7, with agents and MCP servers modelled as `services` or `application` components with namespaced properties
    - uploaded SBOMs stored **as-is**; SPDX accepted and passed through
    - OpenVEX / CycloneDX VEX
    - a **SLSA VSA**: bpcd *verifies* the platform's provenance and never invents its own
- **Each issued document is immutable:**
  - A signed manifest records `{doc_type, version, project, period, generator_version, catalog_versions, checkpoint_id, evidence[], outputs{fmt: sha256}}`.
  - Issuing appends a `document.issued` record. A new version links back with `supersedes`.
  - Evidence the document cites is placed on **legal hold**, which retention respects.
  - Markdown and JSON are byte-reproducible: UUIDv5 ids and timestamps fixed to the checkpoint.
  - Every claim footnotes a ledger record. Every output is labelled "management self-assessment".
- **Documents a human must sign:** each needs a gate, an MFA step-up, approver ≠ preparer, and **a named authorised official**. The CISA attestation needs one designated as CEO or designee. The tool never ticks boxes automatically.
- **Catalog (all four groups, delivered in slices):**
  - **SDLC core:**
    - SSDF conformance report
    - CISA attestation: a *voluntary* draft plus an evidence annex, with a note on M-26-05
    - SBOM/VEX bundle
    - SLSA VSA
    - SOC 2 CC8.1 change-management pack
  - **Agentic coding:**
    - **AI provenance record per PR** (agent, model, tools, sessions, human review, assurance levels)
    - AI-BOM
    - agent identity and permission inventory
    - AI RMF + AI 600-1 mapping
    - 800-218A and ISO 42001 reports, labelled *"applies only if the team trains or fine-tunes models"* where relevant
  - **ISMS:**
    - an **ISO 27001 A.8.25–8.34 secure-development statement** (not a full Statement of Applicability, which must cover all 93 controls)
    - per-project COMPLIANCE-OVERVIEW, seeded from `bulletproof-conductor-dev/templates/COMPLIANCE-OVERVIEW.md`
    - POA&M
    - bpcd access review
  - **Regulatory:** SOX 404, NY DFS 500, EU AI Act and NAIC, rebuilt from the control lists in `bulletproof-compliance-jobs/app/reports.py`.
- **Validation:** tests check every output against vendored schemas (OSCAL 1.2.x JSON, CycloneDX 1.7, in-toto/SLSA/VSA, OpenVEX) and check PAdES with pyHanko's validator.

### 6. Server (`bpcd`)

- **Process:**
  - One FastAPI process with **exactly one uvicorn worker**. The lifespan jobs must run only once, and startup asserts this.
  - SQLite WAL. No Redis and no Postgres.
  - Sessions use the harvested `auth/session.py` interface with a SQLite store. A small token-bucket rate limiter replaces slowapi.
- **Jobs:**
  - checkpoints, plus a TSA timestamp for each
  - the GitHub sync
  - blob retention, which respects legal holds and writes an erasure record
  - scheduled documents
  - nightly POA&M refresh
  - nightly self-verify, which alerts on failure
- **Roles:**
  - admin, compliance officer, authorised official, auditor (read-only, time-limited, scoped to projects), developer
  - Every action the system takes is itself written to the ledger.

### 7. Portal: impressive and easy to use

- **Stack and design:**
  - Jinja, plus HTMX and Alpine.js vendored and pinned with SRI hashes.
  - The pages and the posture charts share one stylesheet (`portal.css`), with colour tokens as CSS custom properties for both themes.
  - Light and dark themes, a ⌘K command palette, and responsive layouts down to 400 px.
  - Live updates are added in a later slice, using SSE.
- **Flows** (each reachable in at most 3 clicks):
  1. **Team overview:** posture rings for each project, gaps, my gates, and a live badge such as "verified · checkpoint #N · witnessed · TSA".
  2. **Connect-a-project wizard:** mints a token, generates the commands and YAML to copy, then confirms "first event received ✓".
  3. **Drill-down:** control → evidence (with assurance badges) → ledger record and proof.
  4. **Generate a document:** preview, issue or send for signature, download, verify.
  5. **Gate inbox** with MFA step-up.
  6. **AI activity:** agent sessions, models used, and AI-written changes against human-review coverage.
  7. **Auditor workspace:** population export, sampling, and a bundle export.
- **First run:**
  - `bpcd init` sets up the admin with MFA, the keys, the org certificate, the TSA and the witness template.
  - `bpcd demo` loads a realistic sample team so the portal looks complete when it first opens.

### 8. Harvested modules (copied with their tests; source SHAs recorded in `PROVENANCE.md`)

| From | What | Change |
|---|---|---|
| portal `pdf/` (~1.7k lines) | service, url_fetcher, metadata, watermark, weasy_config, cache | Replace the remote byterange step with local pyHanko PAdES and PDF/A-3 |
| portal `auth/` | mfa, rbac, session, csrf, oidc, models | Add a SQLite session store; rewrite `auditor_scope` |
| portal `middleware/` | security_headers, csrf_mw, forwarded, request_id, cors, audit_guard | Rewrite `audit.py` and `rate_limit.py` |
| jobs `app/` | `safe_paths.py`; the key-handling design in `signing.py` | Port to `cryptography` |

**Not carried over:** the service REST contract, the portal routers, templates and API client, `_fakes.py`, `dsr_portal`, and the Redis, Postgres, Qdrant and psycopg dependencies.

### 9. Packaging

| Install | Dependencies | For |
|---|---|---|
| `bulletproof-compliance` | `cryptography` only | `bpc` CLI, spool, hooks, offline verify, witness |
| `[mcp]` | + `mcp` | MCP server |
| `[server]` | + fastapi, uvicorn, pydantic, jinja2, python-multipart, itsdangerous, pyyaml, weasyprint (needs Pango), pikepdf, pyHanko | `bpcd` |
| `[oidc]` | + authlib | Optional IdP login |

Ships as a single Docker image (`deploy/Dockerfile`) plus `deploy/compose.yaml` (bpcd + Caddy for TLS). Which host to run it on is a separate, later decision.

## Repo layout

```
bulletproof-compliance/
  src/bpc/{core,client,hooks,mcp,controls,docs,server,portal}/
  catalogs/  catalogs-restricted/  schemas/ (vendored)  plugin/  action/ (ingest + witness)  deploy/  tests/  docs/
  PROVENANCE.md  README.md  LICENSE (Apache-2.0)  NOTICE  SECURITY.md
```

## Milestones (each ends with its checks passing and a local commit)

1. **M1 — Core ledger.**
   - Built test-first: records, canonical form, salted commitments, RFC 6962 trees and proofs, checkpoints, signer, receipts, offline verify.
   - Then it is attacked adversarially (forged, reordered, truncated and hostile ledgers and bundles), and a mutation-testing pass shows the tests actually catch faults.
2. **M2 — Thin vertical slice, which freezes the evidence schema.**
   - Ingest API with the credential/assurance matrix, the GitHub sync, and a minimal portal login with MFA and a gate decision.
   - **One full document end to end:** the AI-provenance record for a PR, in MD, OSCAL and a PAdES PDF.
   - **Dogfood here:** connect this repo to its own server.
3. **M3 — Clients and witness.** CLI with spool and receipts, MCP server, Claude Code plugin, Action, witness Action, TSA.
4. **M4 — Controls.** Internal control layer, catalogs, mappings, freshness, risk acceptance, policies, sampling, legal hold.
5. **M5 — Documents, in slices:**
   - (a) SDLC core
   - (b) the rest of agentic coding
   - (c) ISMS
   - (d) regulatory
6. **M6 — Full portal.** All seven flows, the design system, SSE, demo data, first-run setup, then a design audit.
7. **M7 — Package and document.**
   - Docker image, README and docs.
   - The product generates its own SSDF report, SBOM and VEX.
8. **M8 — Release.** The code lives in `BulletproofSoftwareAI/bulletproof-compliance` on GitHub; the three predecessor repositories are archived with a README pointing to it. The CI ingest steps run only once the `BPC_SERVER` repository variable is set (`.github/workflows/compliance.yml`).

## Verification (definition of done: each check runs, with its output shown)

1. **Tests:** `pytest` in a fresh Python 3.12 venv with every extra installed: 0 failures, ≥90% line coverage on `bpc.core`, and mutation score reported for `bpc.core`.
2. **Tamper suite:**
   - Each of these must be detected (`bpc verify` exits non-zero and names the record):
     - a flipped byte in a record, blob, signature, TSA token or document
     - a deleted middle record
     - a truncated tail
     - reordered records
     - an RFC 6962 second-preimage forgery
     - a checkpoint rollback, or a fork that is inconsistent with the witness
     - a direct SQLite edit that bypasses the triggers
     - a server that drops a record its client holds a receipt for
   - An untouched ledger and bundle exits 0.
3. **Trust matrix:**
   - An ingest token posting `review`, `gate_decision` or `assurance=platform_verified` gets 403.
   - An approval where approver = author fails the CC8.1 rule.
   - A spoofed or wrong-repo GitHub OIDC token is rejected.
4. **Privacy:** after erasure, the payload can't be recovered from the chain (tested with a dictionary attack against an erased low-entropy payload), the blob and salt are gone, and `verify` still exits 0.
5. **Idempotency and concurrency:**
   - 1,000 concurrent appends across 10 projects produce contiguous chains with no duplicates.
   - Replaying the spool is a no-op, and a conflicting replay returns 409.
6. **Documents:**
   - Every type is generated for the demo team.
   - Schema validation passes for OSCAL 1.2.x, CycloneDX 1.7, in-toto/SLSA/VSA and OpenVEX.
   - pyHanko validates the PAdES signature.
   - veraPDF passes PDF/A-3 (if it is installed; otherwise reported as not run).
   - Byte-identical regeneration of MD and JSON.
   - Every citation resolves.
   - Cited evidence survives a retention run.
7. **End to end** with two scratch git repos and a local `bpcd`:
   - Connect the repos.
   - MCP client script.
   - Recorded hook JSON, with p95 latency measured cold and warm.
   - Kill the server mid-run, then flush the spool.
   - Run the Action steps (`act`, or the same commands run by hand).
   - Run the witness against a local bare repo.
   - Get a CISA draft signed off by an authorised official with MFA.
   - Export the auditor bundle and verify it offline.
8. **Portal:**
   - Playwright walks all seven flows.
   - Screenshots of every page, light and dark, desktop and 400 px, for review.
   - axe reports 0 serious or critical issues.
   - First paint under 1 s on the demo data.
9. **Lightweight numbers:** record base-venv and image size (`du -sh`), idle RSS of `bpcd`, and ingest throughput.
10. **Security scans:** gitleaks reports 0 findings; Semgrep/CodeQL report 0 high; the product publishes its own SBOM and VEX.

## Implementation notes

Decisions made while building, where the build differs from or adds to the plan above.

**Not implemented (plan items above that were not built).** HTMX and Alpine.js are not vendored: the portal is server-rendered Jinja with one stylesheet (`src/bpc/portal/static/portal.css`) and no SRI-pinned scripts. There is no `[oidc]` extra and no IdP sign-in; OIDC is used only to verify GitHub Actions tokens on ingest. The auditor role is a plain role, not time-limited and not scoped to projects.

### M2 (thin vertical slice)

- **PDF seal level.** PDFs are sealed at PAdES baseline B-B. B-LTA needs the RFC 3161 TSA, which arrives in M3.
- **PDF/A-3 deferred.** PDF/A-3 conformance and the manifest embedded as an attachment move to M5. The manifest is a separate DSSE file for now.
- **OSCAL schema.** OSCAL output is validated against the vendored NIST **1.2.3** schema (`schemas/oscal/1.2.3/`, sha256 `4034e203…ff42c`). Its `\p{L}` patterns need the `regex` module, a dev dependency.
- **Legal holds.** Holds are one row per record, so releasing one would release it for every document citing that record. M2 only places holds; per-citation holds are required before M4 adds hold release and retention.
- **Gates.** One gate per `gate_request` record, so a replay never opens a second gate. A decision is idempotent per gate (`gate:<id>:decision`) and needs all of: a fresh TOTP code in the same request, the authorised-official or compliance-officer role, and a decider other than the requester. The requester is the request's declared `actor`: the MCP tool `gate_request`, and `bpc gate request` without `--actor`, send none, so for those requests the different-decider check does not apply. An `admin` account holds every role, so it passes the role check.
- **Change records.** GitHub sync records are keyed to state: the PR head SHA, and the review id plus state. A new push or a dismissed review appends a record. An edited title under the same head counts as a conflict and leaves the first observation in place.
- **Single process.** Enforced by an exclusive `flock` on `bpcd.lock` and a refusal when `WEB_CONCURRENCY` is above 1.
- **macOS and WeasyPrint.** SIP strips `DYLD_*` from venv `/bin/sh` trampolines, so Homebrew's Pango can't be found. `bpcd serve` and `bpcd issue` therefore re-exec through the interpreter with the library path set, and fail at startup with an install hint if Pango is missing.
- **Still to come.** Ingest rate limiting (token bucket) and the auditor role are not in this slice; they belong to M3 and M6.

### M3 (clients and witness)

- **TSA.** Each new global checkpoint gets an RFC 3161 token through pyHanko's `HTTPTimeStamper`. The URL must be https, and the default is Sectigo (DigiCert, the first choice, serves RFC 3161 only over http). Before storing a token, bpcd checks that it covers this exact note and that its signature verifies. Whether to trust the TSA certificate is left to the auditor, who passes trust roots to `verify`. An outage or a bad token leaves the checkpoint unstamped, and the next checkpoint run retries. Tests use a local RSA TSA, because pyHanko's dummy stamper is RSA-only.
- **PAdES B-LTA still deferred.** The TSA is in place, but the document seal stays at B-B until M5 adds PDF/A-3. Embedding the timestamp and the revocation data is part of the same rework.
- **Spool semantics.** A network failure, a 5xx or a 429 stops the flush and keeps every remaining line. Any other 4xx moves that line to `rejected/<project>.jsonl` and carries on. A line queued for a different server or project is never sent with this connection's token. Every line carries its idempotency key, so a crash between sending and rewriting the spool only produces replays, which the server answers with 200.
- **Receipts.** A receipt counts only if it is signed by the key pinned at `bpc connect` *and* names the same project, sequence number and hash as the record it is stored with.
- **Witness.** It accepts a checkpoint only if the signature verifies against the pinned key, the origin is the global log (not a project log signed by the same key), and there is a consistency proof from the last witnessed size. Rollback, a fork at the same size, and rewritten history are each refused, and nothing is written.
- **Transport.** Standard library only, with redirects disabled, in the client and (since 0.1.0.dev4) in the Action's `send.py`, for both the OIDC token request and the evidence POST; a 3xx is a failure there with a non-zero exit. urllib follows a 302 as a GET and copies the `Authorization` header to the new host. If a server or proxy closes the connection while sending an error body, the status code is still returned, so a reset never escapes as an exception.
- **Mutation testing.** There were 23 hand-written mutations of the M3 security checks. On the first pass 9 were killed. Every survivor marked a check that no negative test covered, so a negative test was added for each. On the second pass all 23 were killed.
- **Hook latency.** Every hook event starts a new interpreter, so the hook import path avoids `dataclasses`, `typing`, `subprocess`, `secrets`, `uuid`, `configparser` and `cryptography`, and a test enforces it. Measured p95 at M3 on an M-series Mac: 36.9 ms warm and 41.8 ms on the first run, against targets of 50 ms and 150 ms. The first-run number is not a cleared-cache measurement, because the cache drop needs sudo. The later end-to-end run measured 42.7 ms warm and 127.8 ms cold (Final verification, below); the README quotes that run. Where `PYTHONPYCACHEPREFIX` points at a directory the user can't write, such as a hardened managed setting, every import is recompiled from source and the hook takes about 100 ms.
- **MCP.** The server is built on the SDK's `MCPServer`, and errors are raised as the SDK's `ToolError`, so the agent sees the message. `evidence_add` accepts only regular files inside the project directory. No tool can decide a gate.

### M4a and M4b (legal holds, retention, controls engine, first catalogs)

- **Per-citation holds.** Holds are keyed by record and holder. Each issued document version holds what it cites (`doc:<id>:v<n>`), and litigation holds use their own holder names. Releasing one holder leaves the record held while others remain. `verify` replays holds per holder; release records written before this change, which have no holder, clear the record's only hold, as they did then. Older ledgers migrate their holds to one `legacy` holder.
- **Retention.** `retention_days` defaults to 0, which keeps everything, because the period is the organisation's policy. When it is set, a daily job erases unheld payloads older than the period, writing an erasure record for each. Records and commitments stay, so the ledger still verifies.
- **Catalogs.** NIST publishes OSCAL catalogs for SSDF v1.1 and AI RMF 1.0 in `usnistgov/oscal-content` (CC0). They are vendored unchanged and pinned by sha256. SOC 2, ISO/IEC 27001 and SLSA catalogs are generated by `tools/build_catalogs.py` with identifiers plus our own one-sentence summaries; a test fails if the committed files drift from the generator. SSDF v1.2 is still an initial public draft (December 2025) with no machine-readable form, so it is not included.
- **Rules.** Two rule kinds cover the default controls. `pr_check` reuses the AI provenance model, so a pull request is judged the same way in a document and in a control. `evidence` names record types, accepted assurance levels, attribute filters and a freshness window. A `client_ts` is written in ASCII digits; `verify` still accepts a stored one with other Unicode digits, which bpc took up to 0.4.1. Freshness counts from the earlier of `client_ts` and `received_ts`, so the sender's word can make evidence older, never fresher. A merge whose change record is missing counts as failing, never as passing.
- **Reproducibility.** Evaluation takes `as_of` and `upto_seq`. A project's received timestamps never go backwards, so the cut-off sequence is derived from `as_of` and the provenance models see exactly the same records.
- **Mappings.** These are exported as OSCAL 1.2.3 mapping-collections with `method: human`, `matching-rationale: semantic` and `status: draft`; an assessor should review a mapping before relying on it.
- **Mutation testing.** M4a: 16/16 mutations killed after one test was strengthened (the portal's held count could not tell this document's holds from all holds). M4b: 23/23 killed after one test was added (CI that arrives after `as_of` must not count for a PR judged at `as_of`).

### M4c (organisation records, risk acceptance, policies, expiry, sampling)

- **Organisation-wide records.** Policy approvals and access-review sign-offs belong to the organisation, not to one project. They go to the reserved ledger project `bpc.org` (the store refuses project ids starting `bpc.`), and every project's evidence rules see `bpc.org` records received by `as_of`. A result cites records from its own chain in `cite` and records from `bpc.org` in `cite_org`, so a citation never points at the wrong chain; the portal shows the latter as `org#N`.
- **Two-person risk acceptance.** Anyone signed in except an auditor may ask to accept the risk of a control; the request (reason, owner, end date at most 366 days away) is held in the store, not the ledger, until decided. An authorised official or compliance officer other than the asker decides with a fresh TOTP code (an `admin` account holds every role, so an admin other than the asker can decide too), and the decision is a `risk_acceptance` record at `human_mfa` carrying `requested_by`, `approved_by`, `expires` and the TOTP step. The engine turns a failing or stale control into `risk_accepted` only for an approved, unexpired, `human_mfa` acceptance of that control with `approved_by` different from `requested_by`, and it re-checks all of these at evaluation time rather than trusting the portal. Requirements covered only by accepted risks roll up to `accepted`; a gap or a stale control still outranks it. Two deciders racing on one request meet the ledger's idempotency key, and the second gets 409.
- **Policies.** The approved policy text is the record's payload, with its sha256 in the attributes, so the exact wording that was approved can be shown later. Validation happens before the TOTP code is checked, so a typo does not spend a code.
- **Evidence expiry.** `expires` is the last day evidence counts. The client checks it is a real calendar date; the engine treats any value that is not `YYYY-MM-DD` as expired, so a hand-written attribute cannot extend evidence forever.
- **Populations and sampling.** `bpcd population` exports every item a control applies to in `[from, to)` by received time: merged pull requests for per-change controls, matching unexpired evidence (including `bpc.org`) for evidence controls. `bpcd sample` ranks items by sha256(seed ‖ key), takes the smallest `size`, and records the seed, the population's sha256 and the selection as a `sample.drawn` system record before printing them. The same seed over the same population always yields the same sample. **Deferred:** reconciling the population against GitHub's own list of merged pull requests.
- **Mutation testing.** 49 mutations across the engine, store, trust matrix, portal decisions, sampling, `bpcd` and the client. The first run killed 45 of 48; the three survivors (a developer deciding someone else's request, a request already decided in the store, a rejection naming an approver) each got a test, and a rerun on a fresh copy killed them and the auditor check added later: 49/49.

### M4d (more framework catalogs)

- **NIST SP 800-218A and AI 600-1.** NIST publishes OSCAL only for SSDF, AI RMF, CSF and SP 800-53/171/172 (checked against `usnistgov/oscal-content` at `f0de6d8`), so `tools/build_nist_profiles.py` extracts these two profiles from the PDFs, which are pinned by sha256. The text is kept verbatim because both are US Government works. The extraction is checked against sources we already trust. For 800-218A, every SSDF task appears and the unchanged tasks match the vendored SSDF wording, except PO.5.2, which NIST reworded, and PW.1.3, whose OSCAL text carries a stray note. For 600-1, all 212 actions are found, each with at least one of the twelve GAI risks. AI 600-1's tables needed word coordinates (`pdftotext -bbox`) rather than character columns, because cramped lines leave one space between columns and ligatures shift character positions. One misprinted id (`GV4.3--001`) and NIST's shortened risk tags are corrected from explicit tables recorded in the catalog. Subcategory statements come from the AI RMF catalog rather than a second copy.
- **Mappings.** 800-218A keeps SSDF's task ids and meaning, so every SSDF mapping holds for it; the six tasks on training, testing and fine-tuning data have no control and report `not_covered` rather than being claimed. AI 600-1 actions are mapped only where a control does what the action says, for example independent approval of AI-assisted changes to MS-2.6-004 ("Review generated code").
- **Regulatory and management-system catalogs.** ISO/IEC 42001 Annex A (38 controls), the EU AI Act (24 articles), NYDFS Part 500 as amended in 2023 (16 sections), NAIC Model #668 (Section 4 A to I, plus Sections 5 and 6) and SOX IT general controls are written by `tools/build_catalogs.py` as identifiers plus our own one-sentence summaries. NAIC lettering was checked against the model law PDF. SOX does not number IT general controls, so `sox-itgc` is our own model of the four domains auditors usually test (access, change, development, operations). OSCAL ids must start with a letter, so section numbers are written `sec-500.2` and `sec-4.A`. The legacy jobs repo's report types cited identifiers that exist in no source (`MDL-2024-AI-01`, `ITGC-01`); these catalogs replace them.
- **Honest coverage.** Mappings are added only where a control's rule produces evidence for the requirement. Most EU AI Act obligations bind providers and deployers of high-risk systems or general-purpose models, so only Article 4 (AI literacy, through the AI use policy) is mapped and the rest report `not_covered`.
- **`bpc collect conductor`.** The legacy `bulletproof-compliance-service/sources.py` read a `currentPhase` key that conductor never writes (it writes `current_phase` as an object with `name` and `number`), kept only the first five BRD requirements per project, and counted three status spellings as done. The collector reads the real fields, keeps every requirement with its raw status, and groups the statuses that conductor projects use into six states; the four statuses it does not recognise (`merged`, `moot`, `not_applicable`, `closed (…)`) count as `other`, never as done. The summary is the record's payload and is `declared`.
- **Mutation testing.** Slice 1 (NIST profiles, pins, hrefs, mappings): 6/6 killed. Slice 2 (regulatory catalogs and mappings): 4/4 valid mutations killed; one mutation was malformed and not rerun because the requirement it targeted is also mapped by another control. Slice 3 (collector): 12/12 killed, including reintroducing the five-requirement cap.

### Ingest rate limiting (closes the gap left after M3)

- **What was missing.** The M2 notes moved ingest rate limiting to M3, but M3 never added it. Only portal sign-in was throttled.
- **Token bucket per credential.** `src/bpc/server/ratelimit.py`. Each ingest token (keyed by its hash) and each repository using GitHub OIDC gets `ingest_burst` tokens (default 200), refilled at `ingest_rate_per_min` (default 600). Setting the rate to 0 turns the limiter off. An empty bucket gets 429 with `Retry-After`, and the client already keeps a 429'd record in its spool and retries.
- **Only authenticated callers spend tokens.** The bucket is checked after the credential and before the body is read, so a stranger with a bad token can't drain a project's bucket, and a throttled request costs no body parsing.
- **Bounded memory.** At most 10,000 buckets. When the table is full, buckets that have refilled completely go first, then the fullest, so a credential with an empty bucket can't get a fresh one by crowding the table.
- **Mutation testing.** 13 mutations. The first run killed 12. The survivor (refill uncapped) showed that the cap test advanced the clock before the bucket existed; after that test was fixed, 13/13 were killed.

### M5a slice 1 (document layer, conformance reports, CC8.1 change pack)

- **Generic issuing.** `bpc.docs.issue.issue_document` takes a `DocumentKind` (build, outputs, HTML, file stem). AI provenance now runs on it unchanged. Issued records carry `stem` and `title`, so the portal and API find files without assuming a pull request; older records still resolve. Shared helpers live in `bpc.docs.base`.
- **Conformance reports, one builder for every framework.** `bpc.docs.conformance` evaluates the controls at the document's checkpoint and rolls them up to every requirement of one framework, with notes specific to that framework (SSDF is not certified by NIST; the ISO 27001 statement is not an SoA; 800-218A and 42001 data tasks apply only to teams that train models). A requirement no control maps to is `not_covered`: it is excluded from OSCAL `reviewed-controls` and never gets a finding. Only `met` is `satisfied` in OSCAL. This covers the SSDF report now and gives M5b to M5d their framework reports.
- **Organisation records.** Reports cite `bpc.org` records in their own chain (`org-rN`). The manifest lists them with `project`, records the org checkpoint, and puts them under legal hold. `evaluate` gained `org_upto_seq`, so both chains are pinned to checkpoints.
- **CC8.1 change pack.** `bpc.docs.changepack`, for a period that has ended. The population hash is computed exactly as `bpcd population` computes it, so it can be matched against an export or a recorded sample. The pack lists per-change checks, exceptions, risk acceptances in effect, release gates and samples drawn for the period. It states that the population is not reconciled against GitHub.
- **Surfaces.** `bpcd report conformance PROJECT FRAMEWORK`, `bpcd report change-pack PROJECT --from --to`, and portal forms (compliance officers only). Document downloads are limited to the issued record's own outputs.
- **Mutation testing.** 20 mutations. The first run killed 15. The survivors showed missing tests for checkpoint cut-offs in both chains, for OSCAL states of `accepted` and `no_activity`, and for gates after the period; with those tests added, 20/20 were killed.

### M5a slice 4 (CISA attestation; PDF/A-3 and B-LTA moved to the backlog)

- **Source.** The CISA Common Form, version 1.0, final of 8 March 2024 (sha256 `4727826e65cea8ce347a48cb4c5e13ea98e093f880828d70954a2b4619629924`). Section III and the appendix's SSDF mapping are quoted verbatim in `bpc.docs.cisa`; a test checks that every mapped task exists in the SSDF catalog. Each version carries the M-26-05 note that the form is now voluntary.
- **Draft.** A compliance officer prepares it with the Section I/II details. All boxes are empty, the evidence annex shows each item's SSDF tasks with their control status and citations, and gaps are flagged. Preparing it opens a gate; a newer draft for the same product version closes the older draft's gate as superseded.
- **Signed version.** Only an authorised official who is not the preparer can sign, from the draft's page (an `admin` account holds every role, so an admin who is not the preparer can sign too). They tick each item themselves, give their name and title, confirm they are the CEO or a designee, and enter a fresh TOTP code. That writes an `attestation_signoff` (human_mfa) and issues the signed version. `find_signoff` re-checks all of it from the ledger: right draft and manifest, human_mfa, all four items, the designation, a name and title, and a signer different from the preparer (a preparer whose identity was erased can't be told apart, so nobody can sign). The PDF seal's `/Reason` names the signer. The generic gate decision refuses signature gates. Declining rejects the gate and issues no new version.
- **Mutation testing.** 19 mutations; 18 killed after two tests were added (erased preparer; a draft replaced outside the portal). The survivor (a sign-off recorded before the draft) is equivalent: it would have to contain the draft's manifest hash in advance.
- **Moved to the backlog:** PDF/A-3 and the PAdES B-LTA seal, the SLSA VSA, and the full portal redesign.

### M5 wiring (SBOM, POA&M, overview, AI-BOM, agents; POA&M assignment; export with documents)

- **Surfaces.** The `bpcd report` command gained `sbom PROJECT REPO SHA`, `poam`, `overview`, `agents` and `ai-bom PROJECT [--from --to]`. The portal's issue form takes the same kinds; only compliance officers can use it. A request with no CI-verified SBOM for that repository and commit is refused with 422.
- **POA&M assignment.** On the newest POA&M, an authorised official or compliance officer (or an `admin`, which holds every role) can set an open item's owner and due date. The due date is today or later, and the request needs a fresh TOTP code. That writes a `poam_assignment` record (human_mfa), and the next POA&M version shows it. Older versions and items that are no longer open (accepted, closed) can't be assigned.
- **Offline export.** `bpcd export DEST [--project P...] [--with-documents] [--no-payloads]` writes the bundle. `--with-documents` adds the issued files under `documents/`, and `bpc verify` checks them offline against their manifests.
- **Mutation testing.** 8 mutations. The first run killed 7. The survivor (the open-item filter in `assignable_items`) needed a test where a risk acceptance turns an item into `accepted`; with that test added, 8/8 were killed.

### M6 core portal flows (the design system, SSE, ⌘K, demo data and the design audit stay in the backlog)

- **All seven flows work.** Four were built in parallel, one agent per flow, each in its own module with its own tests: `portal_connect`, `portal_records`, `portal_ai` and `portal_audit`. The overview and the shared wiring were built alongside.
- **Team overview.** Each project's control posture comes from `evaluate`, drawn as an SVG bar because the CSP forbids inline styles. Failing and stale controls are listed across the team. "Waiting on you" applies the same rules as deciding: never the requester, and a signature gate only for authorised officials. The integrity line shows the newest global checkpoint, whether its signature verifies (`server/integrity.py`: the anchor from the ledger's metadata plus every key event, the same rule `verify` applies) and whether a TSA token is stored for it. The witness is checked offline, so the portal doesn't claim it.
- **Connect a project** (admin, fresh TOTP). The token is shown once on the POST response with `Cache-Control: no-store`. Every snippet comes from the repo's real client, Action and config. The plugin install step is described rather than given as a command, because the repo has no marketplace. "First event" counts only records sent by a client.
- **Drill-down.** A record page shows the record, its assurance, its payload state (none, present, erased, missing or mismatched), its holds, and two inclusion proofs: record → project checkpoint, then that checkpoint's global-log entry → global checkpoint. Both are verified with `bpc.core.merkle`. The checkpoint signatures are verified, and the TSA token is verified against the signed checkpoint.
- **AI activity.** Every number comes from `aibom.inventory`, `aibom.ai_changes` and `evaluate`, restricted to BPC-AGT-01 and BPC-AGT-02, so the page matches the AI-BOM and the controls. Coverage is rounded down, so a single gap never shows as 100%.
- **Auditor workspace.** The population download is byte-identical to `bpcd population`. Samples are drawn at system assurance, the same as from the CLI, with `drawn_by` set to the signed-in user. The project bundle is written to the private data directory, deleted after it is sent, and verifies with `--allow-partial`.
- **Mutation testing.** Overview and integrity: 14 mutations, 14 killed, against a passing baseline. A first run without the baseline check reported every mutant killed while the unmutated tests were failing, so the scripts now check the baseline first. The four agents' passes, re-run in a scratch copy with that check: see M7.

### M7 packaging

- **Image** (`deploy/Dockerfile`): Python 3.12 slim on bookworm, pinned by digest; Pango and DejaVu for PDFs; every dependency pinned in `deploy/constraints.txt`. It runs as uid 10001 with pip removed, and has a `/healthz` health check. 428 MB. Smoke-tested in a container: init, project add, checkpoint, `report overview` (a sealed 5-page PDF), `/healthz` and `/login`.
- **Compose with Caddy** (`deploy/compose.yaml`, `deploy/Caddyfile`). bpcd shares Caddy's network namespace and listens on 127.0.0.1, with a read-only root filesystem, no capabilities and `no-new-privileges`.
- **Found while packaging:** behind any proxy, the sign-in throttle (keyed by client address) would have seen only the proxy's address, so five failed sign-ins by anyone would lock everyone out. `bpcd serve --trusted-proxy IP` now takes `X-Forwarded-For` from that address only; without the flag, forwarded headers are ignored as before. Checked live: through Caddy, bpcd logged the real peer (172.17.0.1) and not a forged `X-Forwarded-For: 6.6.6.6`. Without the flag it logged 127.0.0.1.
- **The product's own SBOM and scan.** Syft 1.55.0 produced a CycloneDX 1.7 SBOM of the image: 3,670 components, valid against the vendored schema. Grype 0.121.0 found WeasyPrint 69.0 and cryptography 49.0.0 advisories with fixes, none reachable here, and both were upgraded (to 70.0 and 50.0.2; suite 1027 passed). Grype also flagged pip, which is now removed from the image. The remaining matches are Debian packages Debian won't fix, plus Medium/Negligible CPython 3.12 CVEs fixed only in 3.13 or later. Details are in `docs/deploy.md`.
- **Self-issued SBOM/VEX bundle and SSDF report.** The bundle accepts only CI-verified SBOMs, so `.github/workflows/compliance.yml` sends the tests, the image SBOM and the Grype SARIF with the run's OIDC token. It can run only once the repo is on GitHub (M8) and connected to a reachable bpcd. VEX output appears only after someone records an analysis for a vulnerability in the SBOM, as designed.
- **Install line.** The client isn't on PyPI, so the README and the connect page install from `git+https://github.com/BulletproofSoftwareAI/bulletproof-compliance`, the same repository the Action path already names. Both work once M8 pushes the repo.

### Final verification, part 1

- **TSA tokens checked offline (an optional extra).** `bpcd export` and the portal's bundle export add `timestamps/global-<size>.tsr` for every stamped global checkpoint. The check moved from `bpc.server.tsa` to `bpc.core.tsa`, which imports pyHanko only when called; the server re-exports it. With the new `[tsa]` extra, `bpc verify` checks each token: it must cover a global checkpoint note in the bundle, that note must be signed by a ledger key for the global origin, and the token must be intact and validly signed. With `--tsa-root`, the TSA's certificate must also chain to a given root. Without the extra, it warns `tsa_not_checked` and counts 0. The base install stays cryptography-only. Checked from both installs on the same bundle. Mutation testing: 15 mutations; one survivor was equivalent (a trailing `continue`), now written as `pass`; two real survivors got tests (a token keyed to a project-only size; a token whose TSTInfo was re-encoded while its signature still verifies); 14/14 killed.
- **Covered by existing tests:** the tamper suite (`tests/core/test_verify*.py`: edited fields, flipped blob and signature bytes, deleted middle record, truncated tail, reordered and duplicated records, direct SQLite edits, rollback and rewritten history against the witness, a dropped record caught by receipts); RFC 6962 domain separation (`test_merkle.py`); flipped document bytes (`test_verify_documents.py`); replay idempotency and a conflicting replay returning 409 (`test_api.py`, `test_client.py`).
- **Concurrency, live:** 1,000 appends over HTTP from 32 threads across 10 projects against the container, each also replayed. Every append returned 201 and every replay returned the original record (200). Each chain runs 1..100 with no gaps or duplicates. `bpcd export` of the result verified offline from the base install: 1,000 records, 11 checkpoints, 0 errors.
- **Numbers:** base install 20 MB (bpc, cryptography, cffi, pycparser); image 428 MB; idle RSS 66 MiB, 71 MiB after load; 443 signed appends/s with 16 clients, p50 22 ms, p95 69 ms (Docker Desktop, Apple M4 Max, rate limit raised for the run).
- **Scans:** gitleaks 8.30.1 found no leaks in the 18 commits or the working tree. Semgrep 1.181.1 (`p/python`, `p/security-audit`, `p/secrets`) found 0 errors and 4 warnings, all false positives: the Action's urllib calls (the URL is checked for https; the OIDC URL comes from the runner), the deliberate non-autoescaped Markdown environment (escaped by the `md` filter), and a `chmod 0o700`. Two rule timeouts were re-run with a longer timeout: 0 findings.
- **End to end with two scratch repos** (`tests/e2e/test_two_repos.py`, about 25 s, runs in the normal suite).
  - It uses a real local bpcd and two git repos connected with `bpc connect`.
  - An MCP client calls `audit_log`, `evidence_add`, `gate_request`, `gate_status` and `compliance_status`.
  - Recorded hook JSON is replayed through `bpc-hook`.
  - The server is stopped mid-run while records spool; on restart each arrives exactly once, and `bpc audit-receipts` verifies.
  - The Action's `send.py` runs by hand with a fake OIDC token: the record is `ci_verified`, and a token from an unconnected repo gets 403.
  - The witness runs twice into a clone of a bare repo.
  - A CISA draft is signed by a separate authorised official with TOTP.
  - `bpcd export --with-documents` passes `bpc verify` with the witnessed note: 113 records, all anchored, 3 TSA tokens checked.
  - Hook latency on an idle M4 Max: warm p95 42.7 ms, cold p95 127.8 ms, within the README targets. The test reports the numbers and only fails on a pathology by default (1,000 ms); `BPC_HOOK_P95_MS` sets a real budget.
  - The outage is a graceful stop, not SIGKILL, and the Action runs by hand rather than under `act`.
- **Bug found by the e2e run and fixed:** `bpc verify --receipts` could not read the receipts file the client itself keeps, whose lines wrap each envelope as `{receipt, seq, hash, verified}`. It now accepts both that and bare envelopes. The reproduction is now a regular test.
- **Portal in a browser** (`tests/e2e/test_portal_browser.py`, Playwright 1.63.0, `[e2e]` extra; skipped without Playwright).
  - The seed uses the real APIs; the test walks all seven flows against `bpcd serve` with real sign-ins and step-up codes.
  - It screenshots 23 pages in light and dark, at 1280 px and 400 px.
  - axe-core 4.14.0 first found 34 serious dark-mode contrast failures (white text on the light dark-mode accent). Buttons now use `--on-accent`, and axe reports no findings at any level in either theme.
  - No page scrolls sideways at 400 px. The run caught one regression, a visually-hidden label that escaped its table; that label now stays in flow.
  - Max first paint is 92 ms over 89 loads.
  - The axe pass alone uses `bypass_csp` to inject axe; the flows run under the real CSP.
