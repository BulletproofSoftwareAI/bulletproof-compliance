# bulletproof-compliance 0.5.0: system overview

This page describes bulletproof-compliance 0.5.0, released 2026-12-30. The [README](../README.md) and [`docs/`](../docs/)
are the reference; where they differ from this page, they are right.

## What it solves

A team that develops many projects, including with AI coding agents, needs to show later what was
built, tested, reviewed and approved. Projects send that evidence to one server. The server keeps it in
a tamper-evident ledger and generates standards-based documents from it on request.

## The parts

| Part | What it does |
|---|---|
| `bpcd` | The server. It keeps the ledger, judges controls and issues documents. |
| `bpc` | The command-line client. It stores evidence locally first, so records are kept when the server is down. Gate requests need the server. Its MCP server needs the `[mcp]` extra. |
| GitHub Action | Sends test results, scans, SBOMs and builds from CI. If the server gives no answer it can keep the record, and `action/resend` sends it later. |
| Portal | The web interface for decisions, approvals and documents. It is light or dark, as the system setting or a page that frames it on the same origin says. |

## The ledger

Every project has its own hash chain, with signed Merkle checkpoints. Later changes to the evidence can
be detected; the ledger does not prevent them. A rollback to an older copy shows only when you compare
with checkpoints kept elsewhere, for example by the witness action.

Verification is strict by default: a record after the latest signed checkpoint is not covered by any
signature, so it fails. `--allow-unanchored` turns that into a warning, and such records never count as
evidence.

## Who may write what

| Credential | May write | Assurance recorded |
|---|---|---|
| Project ingest token | agent sessions, actions, model use, logs, evidence, gate requests, incident reports | `declared` |
| GitHub Actions OIDC token | test runs, scans, SBOMs, builds | `ci_verified` |
| bpcd's own GitHub sync | changes, reviews, approvals, merges | `platform_verified` |
| Portal session plus a fresh TOTP code | gate decisions, risk acceptances, policy approvals, sign-offs | `human_mfa` |

`declared` means the client said so; nobody checked it independently. The GitHub token must also pass
the project's CI policy. By default that means a workflow file of the connected repository on `main` or
`master`.

## How old evidence is

A control that needs evidence of a kind looks at how old the newest is. Its age counts from the time the
sender gave when that is before the arrival, otherwise from the arrival. Controls on pull requests look at
the merges of the last 90 days. A scan that is sent late is as old as it says.

## Documents

Documents include the AI provenance record for one pull request, conformance reports per framework, a
SOC 2 change-management pack, an SBOM/VEX bundle, a plan of action and milestones, a compliance
overview, an AI bill of materials, an agent inventory and the CISA attestation.

The Markdown and JSON can be reproduced byte for byte from the checkpoint they cite. Every document also
comes with a sealed PDF and a signed manifest. The seal's certificate is self-signed unless you replace
it.

## The 14 framework catalogs

1. NIST SP 800-218 SSDF
2. NIST AI RMF
3. NIST SP 800-218A, the SSDF profile for generative AI
4. NIST AI 600-1, the Generative AI Profile
5. SOC 2 common criteria CC6, CC7 and CC8
6. ISO/IEC 27001 A.8.25 to A.8.34
7. SLSA Build and Source tracks
8. ISO/IEC 42001 Annex A
9. EU AI Act
10. NYDFS 23 NYCRR Part 500
11. IT general controls for SOX 404
12. NAIC Insurance Data Security Model Law
13. OWASP ASVS Level 2, chapter V15
14. GDPR

A mapping shows which evidence supports a requirement. It is not a certification and not legal advice.
Requirements that no control covers stay `not_covered` (`no_evidence` for the GDPR); for the EU AI Act, only Article 4 is mapped.

`bpc laws` lists what a build requirement can cite. Today that is the GDPR. Each entry says what supports it and
what evidence cannot show. A reference that an agent chose is marked until a person has confirmed it.

## Without a server

Three commands work on the machine where a build ran:

- `bpc report` turns the files of a conductor run into a report for that build. Everything in it is declared
  by the build itself, and the report says so.
- `bpc dossier build` writes a folder that joins each requirement to its test, run, scans and gate verdicts. Signed
  with a key, `bpc dossier verify` checks it offline.
- `bp-audit show` merges the audit trails of a build into one timeline and says which of them verify.

## Try it on one machine

This needs only Docker. The server is published on `127.0.0.1:8740`, with no TLS proxy.

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-compliance.git
cd bulletproof-compliance/deploy
docker compose -f compose.local.yaml pull   # the published 0.5.0 image, pinned by digest
docker compose -f compose.local.yaml run --rm bpcd init --origin localhost/acme --org "Acme Ltd" \
     --public-url http://localhost:8740 --admin-email you@acme.com --no-timestamping
docker compose -f compose.local.yaml run --rm bpcd project add payments --name "Payments API" --repo acme/payments
docker compose -f compose.local.yaml up -d
```

`init` asks for an admin password and a code from your authenticator app. Then sign in at
`http://localhost:8740/`.

## Known limits of 0.5.0

- The Python package is not on PyPI. Install it from the repository, or use the published image.
- Reconciling the population against GitHub's own list of merged pull requests is not built yet.
- The person who requests a gate cannot decide it, but this is not checked when the request names no
  actor.
- An older copy of the same ledger is not detected when the server starts.
