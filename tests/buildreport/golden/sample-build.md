# Build compliance report: payments-api

> Every result below rests on **declared** evidence: files the build agent wrote in the project directory. It records what the build did; it is not CI-verified or approved by a person. For audit-grade evidence, connect the project to a bulletproof-compliance server (`bpc connect`) and issue `bpcd report conformance`.

| Build | |
|---|---|
| Build id | `7d0c4c1e-2b7a-4f7e-9a51-3f7f1e0a9b42` |
| Project | payments-api |
| Tier | STANDARD |
| Started | 2026-12-01T09:00:00Z |
| Evidence as of | 2026-12-01T16:42:10Z |
| Phase | 6 Security and supply chain |
| Step | 14 Penetration test (in_progress) |

## Yardstick

The build is graded against these frameworks. A verdict is FAIL when any build control mapped to the framework fails, NO EVIDENCE when none fails but one has no evidence, and PASS only when all pass.

### NIST SSDF (SP 800-218 v1.1): the development process: FAIL on 11 of 42 requirements

`nist-ssdf-1.1`: 7 pass, 1 fail, 2 no evidence. Build controls map to 11 of the 42 requirements in scope; build evidence does not show the other 31.

| Build control | Result | Requirements |
|---|---|---|
| BPC-BLD-01 Every requirement of the build is tracked to a final state | FAIL | PW.1.2 |
| BPC-BLD-02 Security requirements were reviewed before design | PASS | PO.1.2 |
| BPC-BLD-03 The design was reviewed before it was built | PASS | PW.2.1 |
| BPC-BLD-04 The build's tests were run and passed | PASS | PW.8.2 |
| BPC-BLD-05 The code was reviewed and the agreed findings were fixed | PASS | PW.7.2 |
| BPC-BLD-06 A security scan ran on the build and its loop completed | PASS | PW.7.2, RV.1.2 |
| BPC-BLD-07 The build was penetration tested | NO EVIDENCE | PW.8.2, RV.1.2 |
| BPC-BLD-08 Third-party components were checked | PASS | PW.4.1, PW.4.4 |
| BPC-BLD-10 Every file change in the build is attributed to an agent and phase | PASS | PO.3.3 |
| BPC-BLD-13 The build's output has signed SLSA provenance | NO EVIDENCE | PS.2.1, PS.3.1 |

### OWASP ASVS 5.0.0 Level 2: application security (V15, the build-time chapter): PASS on 2 of 13 requirements

`owasp-asvs-5.0`: 2 pass, 0 fail, 0 no evidence. Build controls map to 2 of the 13 requirements in scope; build evidence does not show the other 11.

ASVS chapters V1 to V14, V16 and V17 verify the running application; grade them with an ASVS Level 2 verification of the application, which build evidence does not provide.

| Build control | Result | Requirements |
|---|---|---|
| BPC-BLD-06 A security scan ran on the build and its loop completed | PASS | V15.2.1 |
| BPC-BLD-08 Third-party components were checked | PASS | V15.1.2, V15.2.1 |

### SLSA Build Level 2: signed, traceable builds: NO EVIDENCE

`slsa-1.2`: 0 pass, 0 fail, 1 no evidence. Build controls map to 2 of the 2 requirements in scope.

Build Level 2 also needs the provenance to be generated and signed by a hosted build platform; this report does not verify the signature or the builder.

| Build control | Result | Requirements |
|---|---|---|
| BPC-BLD-13 The build's output has signed SLSA provenance | NO EVIDENCE | build-l1, build-l2 |

## Summary

13 build controls: 9 pass, 1 fail, 3 no evidence.

| Framework | Met | Gap | No evidence | Not covered |
|---|---:|---:|---:|---:|
| NIST SP 800-218 Secure Software Development Framework v1.1 (`nist-ssdf-1.1`) | 6 | 1 | 4 | 31 |
| OWASP ASVS 5.0.0 Level 2, V15 Secure Coding and Architecture (`owasp-asvs-5.0`) | 2 | 0 | 0 | 11 |
| SLSA v1.2 Build and Source tracks (`slsa-1.2`) | 0 | 0 | 2 | 5 |
| NIST AI 100-1 Artificial Intelligence Risk Management Framework 1.0 (`nist-ai-rmf-1.0`) | 2 | 0 | 0 | 70 |
| NIST SP 800-218A SSDF Community Profile for Generative AI and Dual-Use Foundation Models (`nist-sp-800-218a`) | 6 | 1 | 4 | 37 |
| NIST AI 600-1 Generative AI Profile (suggested actions) (`nist-ai-600-1`) | 0 | 0 | 0 | 212 |
| SOC 2 Trust Services Criteria (selected common criteria) (`aicpa-tsc-2017`) | 1 | 0 | 1 | 12 |
| ISO/IEC 27001:2022 Annex A 8.25 to 8.34 (`iso-27001-2022-a8`) | 2 | 1 | 2 | 5 |
| ISO/IEC 42001:2023 Annex A AI management system controls (`iso-42001-2023`) | 1 | 0 | 0 | 37 |
| EU AI Act, Regulation (EU) 2024/1689 (selected obligations) (`eu-ai-act-2024`) | 0 | 0 | 0 | 24 |
| NYDFS 23 NYCRR Part 500 (as amended 2023) (`nydfs-500-2023`) | 0 | 0 | 0 | 16 |
| IT general controls for SOX 404 (bulletproof-compliance model) (`sox-itgc`) | 2 | 0 | 1 | 11 |
| NAIC Insurance Data Security Model Law (#668) (`naic-668`) | 0 | 0 | 0 | 11 |

## What is missing

The build recorded nothing that shows these controls. Each line names what it would need:

- BPC-BLD-07: conductor-state.json: verification_status.post_pentest = 'pass' (now 'pending')
- BPC-BLD-12: conductor-state.json: verification_status.pre_release = 'pass' (now absent)
- BPC-BLD-13: compliance-evidence/attestations/: signed SLSA provenance for the build's output (none)

## Build controls

### BPC-BLD-01 Every requirement of the build is tracked to a final state: FAIL

- Result: 1 of 5 requirements are not in a final state (1 closed not done, 3 done, 1 implemented)
- Evidence: BRD-tracker.json: every requirement is done (complete, verified, tested) or closed without being done
- Maps to: nist-ssdf-1.1 PW.1.2 (intersects-with), nist-sp-800-218a PW.1.2 (intersects-with), iso-27001-2022-a8 A.8.26 (intersects-with)
- Items (1):
  - REQ-004: implemented (implemented)

### BPC-BLD-02 Security requirements were reviewed before design: PASS

- Result: verification_status.post_ciso is 'pass'
- Evidence: conductor-state.json: verification_status.post_ciso
- Maps to: nist-ssdf-1.1 PO.1.2 (intersects-with), nist-sp-800-218a PO.1.2 (intersects-with), iso-27001-2022-a8 A.8.26 (intersects-with)

### BPC-BLD-03 The design was reviewed before it was built: PASS

- Result: verification_status.post_architect is 'pass'
- Evidence: conductor-state.json: verification_status.post_architect
- Maps to: nist-ssdf-1.1 PW.2.1 (intersects-with), nist-sp-800-218a PW.2.1 (intersects-with), iso-27001-2022-a8 A.8.27 (intersects-with)

### BPC-BLD-04 The build's tests were run and passed: PASS

- Result: verification_status.post_qa is 'pass'
- Evidence: conductor-state.json: verification_status.post_qa
- Maps to: nist-ssdf-1.1 PW.8.2 (intersects-with), nist-sp-800-218a PW.8.2 (intersects-with), aicpa-tsc-2017 CC8.1 (intersects-with), iso-27001-2022-a8 A.8.29 (intersects-with), sox-itgc PC-2 (intersects-with)

### BPC-BLD-05 The code was reviewed and the agreed findings were fixed: PASS

- Result: adversarialReview.status is 'completed', agreed findings: 3, remediationComplete is true
- Evidence: conductor-state.json: adversarialReview (status completed, remediationComplete true)
- Maps to: nist-ssdf-1.1 PW.7.2 (intersects-with), nist-sp-800-218a PW.7.2 (intersects-with), iso-27001-2022-a8 A.8.28 (intersects-with)

### BPC-BLD-06 A security scan ran on the build and its loop completed: PASS

- Result: hardening.status is 'completed'; scans recorded: 2; findings recorded as unfixable: 1
- Evidence: conductor-state.json: hardening (status completed; skipped_* means the scan did not run)
- Maps to: nist-ssdf-1.1 PW.7.2 (intersects-with), nist-ssdf-1.1 RV.1.2 (intersects-with), nist-sp-800-218a PW.7.2 (intersects-with), nist-sp-800-218a RV.1.2 (intersects-with), aicpa-tsc-2017 CC7.1 (intersects-with), iso-27001-2022-a8 A.8.29 (intersects-with), owasp-asvs-5.0 V15.2.1 (intersects-with)
- Items (1):
  - CWE-1333 in a vendored regex; accepted until the vendor fix (DEP-9)

### BPC-BLD-07 The build was penetration tested: NO EVIDENCE

- Result: verification_status.post_pentest is 'pending'
- Evidence: conductor-state.json: verification_status.post_pentest
- Maps to: nist-ssdf-1.1 PW.8.2 (intersects-with), nist-ssdf-1.1 RV.1.2 (intersects-with), nist-sp-800-218a PW.8.2 (intersects-with), nist-sp-800-218a RV.1.2 (intersects-with), iso-27001-2022-a8 A.8.29 (intersects-with)

### BPC-BLD-08 Third-party components were checked: PASS

- Result: verification_status.post_supply_chain is 'advisory_pass_with_findings'
- Evidence: conductor-state.json: verification_status.post_supply_chain
- Maps to: nist-ssdf-1.1 PW.4.1 (intersects-with), nist-ssdf-1.1 PW.4.4 (intersects-with), nist-sp-800-218a PW.4.1 (intersects-with), nist-sp-800-218a PW.4.4 (intersects-with), owasp-asvs-5.0 V15.1.2 (intersects-with), owasp-asvs-5.0 V15.2.1 (intersects-with)
- Items (1):
  - left-pad 1.3.0 is unmaintained; tracked as DEP-7

### BPC-BLD-09 Every agent that worked on the build has a recorded identity: PASS

- Result: 3 agent instances, each with an nhi_id
- Evidence: conductor-state.json: agent_instances (each with an nhi_id)
- Maps to: nist-ai-rmf-1.0 GOVERN_1.6 (intersects-with), nist-ai-rmf-1.0 MEASURE_2.8 (intersects-with), iso-42001-2023 A.9.2 (intersects-with)
- Items (3):
  - nhi-ciso-01: ciso (completed)
  - nhi-builder-01: builder (completed)
  - nhi-pentest-01: pentest (running)

### BPC-BLD-10 Every file change in the build is attributed to an agent and phase: PASS

- Result: 4 file changes to 3 files, each with an agent and phase
- Evidence: .conductor/change-log.jsonl: entries written since the build started
- Maps to: nist-ssdf-1.1 PO.3.3 (intersects-with), nist-sp-800-218a PO.3.3 (intersects-with), aicpa-tsc-2017 CC8.1 (intersects-with), iso-27001-2022-a8 A.8.32 (intersects-with)

### BPC-BLD-11 No task of the build was left failed: PASS

- Result: failed_tasks is empty
- Evidence: conductor-state.json: failed_tasks is empty
- Maps to: sox-itgc CO-3 (intersects-with)

### BPC-BLD-12 The release gate passed: NO EVIDENCE

- Result: verification_status.pre_release is absent
- Evidence: conductor-state.json: verification_status.pre_release
- Maps to: aicpa-tsc-2017 CC8.1 (intersects-with), iso-27001-2022-a8 A.8.32 (intersects-with), sox-itgc PD-1 (intersects-with)

### BPC-BLD-13 The build's output has signed SLSA provenance: NO EVIDENCE

- Result: no compliance-evidence/attestations/
- Evidence: compliance-evidence/attestations/: a DSSE envelope (in-toto statement, SLSA provenance predicate) with at least one signature
- Maps to: slsa-1.2 build-l1 (intersects-with), slsa-1.2 build-l2 (intersects-with), nist-ssdf-1.1 PS.2.1 (intersects-with), nist-ssdf-1.1 PS.3.1 (intersects-with), nist-sp-800-218a PS.2.1 (intersects-with), nist-sp-800-218a PS.3.1 (intersects-with)

## Framework requirements

Only requirements a build control maps to are listed; the rest are counted as not covered above. Each build control intersects with the requirements it maps to and covers only this build's part of them, so `met` means every mapped control passes, not that the requirement is met in full for the organisation.

### NIST SP 800-218 Secure Software Development Framework v1.1 (`nist-ssdf-1.1`)

| Requirement | Status | Build controls |
|---|---|---|
| PO.1.2 Identify and document all security requirements for organization-developed software to meet, and maintain the requirements over time. | met | BPC-BLD-02 (PASS) |
| PO.3.3 Configure tools to generate artifacts of their support of secure software development practices as defined by the organization. | met | BPC-BLD-10 (PASS) |
| PS.2.1 Make software integrity verification information available to software acquirers. | no evidence | BPC-BLD-13 (no evidence) |
| PS.3.1 Securely archive the necessary files and supporting data (e.g., integrity verification information, provenance data) to be retained for eac… | no evidence | BPC-BLD-13 (no evidence) |
| PW.1.2 Track and maintain the software’s security requirements, risks, and design decisions. | GAP | BPC-BLD-01 (FAIL) |
| PW.2.1 Have 1) a qualified person (or people) who were not involved with the design and/or 2) automated processes instantiated in the toolchain re… | met | BPC-BLD-03 (PASS) |
| PW.4.1 Acquire and maintain well-secured software components (e.g., software libraries, modules, middleware, frameworks) from commercial, open-sou… | met | BPC-BLD-08 (PASS) |
| PW.4.4 Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the… | met | BPC-BLD-08 (PASS) |
| PW.7.2 Perform the code review and/or code analysis based on the organization’s secure coding standards, and record and triage all discovered issu… | met | BPC-BLD-05 (PASS), BPC-BLD-06 (PASS) |
| PW.8.2 Scope the testing, design the tests, perform the testing, and document the results, including recording and triaging all discovered issues… | no evidence | BPC-BLD-04 (PASS), BPC-BLD-07 (no evidence) |
| RV.1.2 Review, analyze, and/or test the software’s code to identify or confirm the presence of previously undetected vulnerabilities. | no evidence | BPC-BLD-06 (PASS), BPC-BLD-07 (no evidence) |

### OWASP ASVS 5.0.0 Level 2, V15 Secure Coding and Architecture (`owasp-asvs-5.0`)

| Requirement | Status | Build controls |
|---|---|---|
| V15.1.2 An inventory such as an SBOM lists every third-party library, and components come from predefined, trusted and maintained repositories (Lev… | met | BPC-BLD-08 (PASS) |
| V15.2.1 Every component is within its documented update and remediation time frame (Level 1). | met | BPC-BLD-06 (PASS), BPC-BLD-08 (PASS) |

### SLSA v1.2 Build and Source tracks (`slsa-1.2`)

| Requirement | Status | Build controls |
|---|---|---|
| build-l1 Provenance describing how the artifact was built exists and is distributed with it. | no evidence | BPC-BLD-13 (no evidence) |
| build-l2 Builds run on a hosted build platform that generates and signs the provenance itself. | no evidence | BPC-BLD-13 (no evidence) |

### NIST AI 100-1 Artificial Intelligence Risk Management Framework 1.0 (`nist-ai-rmf-1.0`)

| Requirement | Status | Build controls |
|---|---|---|
| GOVERN_1.6 Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities. | met | BPC-BLD-09 (PASS) |
| MEASURE_2.8 Risks associated with transparency and accountability – as identified in the MAP function – are examined and documented. | met | BPC-BLD-09 (PASS) |

### NIST SP 800-218A SSDF Community Profile for Generative AI and Dual-Use Foundation Models (`nist-sp-800-218a`)

| Requirement | Status | Build controls |
|---|---|---|
| PO.1.2 Identify and document all security requirements for organization-developed software to meet, and maintain the requirements over time. | met | BPC-BLD-02 (PASS) |
| PO.3.3 Configure tools to generate artifacts of their support of secure software development practices as defined by the organization. | met | BPC-BLD-10 (PASS) |
| PS.2.1 Make software integrity verification information available to software acquirers. | no evidence | BPC-BLD-13 (no evidence) |
| PS.3.1 Securely archive the necessary files and supporting data (e.g., integrity verification information, provenance data) to be retained for eac… | no evidence | BPC-BLD-13 (no evidence) |
| PW.1.2 Track and maintain the software’s security requirements, risks, and design decisions. | GAP | BPC-BLD-01 (FAIL) |
| PW.2.1 Have 1) a qualified person (or people) who were not involved with the design and 2) automated processes instantiated in the toolchain revie… | met | BPC-BLD-03 (PASS) |
| PW.4.1 Acquire and maintain well-secured software components (e.g., software libraries, modules, middleware, frameworks) from commercial, open-sou… | met | BPC-BLD-08 (PASS) |
| PW.4.4 Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the… | met | BPC-BLD-08 (PASS) |
| PW.7.2 Perform the code review and/or code analysis based on the organization’s secure coding standards, and record and triage all discovered issu… | met | BPC-BLD-05 (PASS), BPC-BLD-06 (PASS) |
| PW.8.2 Scope the testing, design the tests, perform the testing, and document the results, including recording and triaging all discovered issues… | no evidence | BPC-BLD-04 (PASS), BPC-BLD-07 (no evidence) |
| RV.1.2 Review, analyze, and/or test the software’s code to identify or confirm the presence of previously undetected vulnerabilities. | no evidence | BPC-BLD-06 (PASS), BPC-BLD-07 (no evidence) |

### NIST AI 600-1 Generative AI Profile (suggested actions) (`nist-ai-600-1`)

No build control maps to this framework.

### SOC 2 Trust Services Criteria (selected common criteria) (`aicpa-tsc-2017`)

| Requirement | Status | Build controls |
|---|---|---|
| CC7.1 Configuration changes and newly found vulnerabilities are detected and monitored. | met | BPC-BLD-06 (PASS) |
| CC8.1 Changes to infrastructure, data, software and procedures are authorised, tested, approved and documented before they are put into operation. | no evidence | BPC-BLD-04 (PASS), BPC-BLD-10 (PASS), BPC-BLD-12 (no evidence) |

### ISO/IEC 27001:2022 Annex A 8.25 to 8.34 (`iso-27001-2022-a8`)

| Requirement | Status | Build controls |
|---|---|---|
| A.8.26 Security requirements are identified and agreed when applications are specified or acquired. | GAP | BPC-BLD-01 (FAIL), BPC-BLD-02 (PASS) |
| A.8.27 Engineering principles for secure systems are documented, kept current and applied. | met | BPC-BLD-03 (PASS) |
| A.8.28 Secure coding principles are applied when writing software. | met | BPC-BLD-05 (PASS) |
| A.8.29 Security testing is defined and carried out during development and before acceptance. | no evidence | BPC-BLD-04 (PASS), BPC-BLD-06 (PASS), BPC-BLD-07 (no evidence) |
| A.8.32 Changes to information processing facilities and systems follow change management procedures. | no evidence | BPC-BLD-10 (PASS), BPC-BLD-12 (no evidence) |

### ISO/IEC 42001:2023 Annex A AI management system controls (`iso-42001-2023`)

| Requirement | Status | Build controls |
|---|---|---|
| A.9.2 Processes for using AI systems responsibly are defined. | met | BPC-BLD-09 (PASS) |

### EU AI Act, Regulation (EU) 2024/1689 (selected obligations) (`eu-ai-act-2024`)

No build control maps to this framework.

### NYDFS 23 NYCRR Part 500 (as amended 2023) (`nydfs-500-2023`)

No build control maps to this framework.

### IT general controls for SOX 404 (bulletproof-compliance model) (`sox-itgc`)

| Requirement | Status | Build controls |
|---|---|---|
| PC-2 Changes are tested before they reach production. | met | BPC-BLD-04 (PASS) |
| PD-1 New systems and major projects are approved, tested and accepted before go-live, with data conversion checked. | no evidence | BPC-BLD-12 (no evidence) |
| CO-3 Incidents and problems are recorded, tracked and resolved. | met | BPC-BLD-11 (PASS) |

### NAIC Insurance Data Security Model Law (#668) (`naic-668`)

No build control maps to this framework.

## Evidence files

| File | sha256 |
|---|---|
| `.conductor/change-log.jsonl` | 4b4049ea27250e1acecf563e33b5432a15a989483fc330aaa7f5d81c4ddcaacb |
| `BRD-tracker.json` | b8823083c4c541b0e9de79a7bd989cc9172c432839c3c1deeb8dc904cf193454 |
| `conductor-state.json` | ca2660bb8e6cb0e21754a7ba1084220a44d9f22e7daaaa45791bb597c7989e24 |

## Notes

- .conductor/change-log.jsonl: 1 lines are from before this build started (or undated) and were not counted
