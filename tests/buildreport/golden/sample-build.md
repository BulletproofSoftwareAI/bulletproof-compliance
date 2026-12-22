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

- EU General Data Protection Regulation (GDPR), Regulation (EU) 2016/679: what software evidence can support (`gdpr-2016-679`): 40 entries: 0 evidence shown, 2 evidence incomplete, 38 no evidence.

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
- Maps to: nist-ssdf-1.1 PO.1.2 (intersects-with), nist-sp-800-218a PO.1.2 (intersects-with), iso-27001-2022-a8 A.8.26 (intersects-with), gdpr-2016-679 Art.32.1 (intersects-with)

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
- Maps to: nist-ssdf-1.1 PW.7.2 (intersects-with), nist-sp-800-218a PW.7.2 (intersects-with), iso-27001-2022-a8 A.8.28 (intersects-with), gdpr-2016-679 Art.32.1.d (intersects-with)

### BPC-BLD-06 A security scan ran on the build and its loop completed: PASS

- Result: hardening.status is 'completed'; scans recorded: 2; findings recorded as unfixable: 1
- Evidence: conductor-state.json: hardening (status completed; skipped_* means the scan did not run)
- Maps to: nist-ssdf-1.1 PW.7.2 (intersects-with), nist-ssdf-1.1 RV.1.2 (intersects-with), nist-sp-800-218a PW.7.2 (intersects-with), nist-sp-800-218a RV.1.2 (intersects-with), aicpa-tsc-2017 CC7.1 (intersects-with), iso-27001-2022-a8 A.8.29 (intersects-with), owasp-asvs-5.0 V15.2.1 (intersects-with), gdpr-2016-679 Art.32.1.d (intersects-with)
- Items (1):
  - CWE-1333 in a vendored regex; accepted until the vendor fix (DEP-9)

### BPC-BLD-07 The build was penetration tested: NO EVIDENCE

- Result: verification_status.post_pentest is 'pending'
- Evidence: conductor-state.json: verification_status.post_pentest
- Maps to: nist-ssdf-1.1 PW.8.2 (intersects-with), nist-ssdf-1.1 RV.1.2 (intersects-with), nist-sp-800-218a PW.8.2 (intersects-with), nist-sp-800-218a RV.1.2 (intersects-with), iso-27001-2022-a8 A.8.29 (intersects-with), gdpr-2016-679 Art.32.1.d (intersects-with)

### BPC-BLD-08 Third-party components were checked: PASS

- Result: verification_status.post_supply_chain is 'advisory_pass_with_findings'
- Evidence: conductor-state.json: verification_status.post_supply_chain
- Maps to: nist-ssdf-1.1 PW.4.1 (intersects-with), nist-ssdf-1.1 PW.4.4 (intersects-with), nist-sp-800-218a PW.4.1 (intersects-with), nist-sp-800-218a PW.4.4 (intersects-with), owasp-asvs-5.0 V15.1.2 (intersects-with), owasp-asvs-5.0 V15.2.1 (intersects-with), gdpr-2016-679 Art.32.1 (intersects-with)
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

## EU General Data Protection Regulation (GDPR), Regulation (EU) 2016/679: what software evidence can support (`gdpr-2016-679`)

This report reads what the build says about itself and no test run, so no entry gets past "evidence incomplete" here. `bpc dossier build --framework` works the states out from the recorded test runs.

**40 entries: 0 evidence shown, 2 evidence incomplete, 38 no evidence.**

Text: OJ L 119, 4.5.2016, p. 1, with the corrigendum OJ L 127, 23.5.2018, p. 2, https://eur-lex.europa.eu/eli/reg/2016/679/oj (entries checked against it on 2026-12-22).

- This shows evidence, not a legal opinion. It never says that a product or an organisation complies with the GDPR.
- Only paragraphs that software and its build evidence can speak to are listed. A paragraph that is not listed, such as the legal basis in Article 6 or transfers in Chapter V, is not looked at.
- Whether the GDPR, or one of these paragraphs, applies to the software is a legal question that this catalog does not answer.

Evidence shown: Every test of every requirement that cites the entry passed in a run that counts for the release, and no control mapped to it failed. A run counts when it names the release commit, or whoever made the dossier states it, or gave the fingerprint of the code. A run that names the commit does not show changes that were not committed when it ran. Evidence incomplete: a citing requirement is not proven by recorded test runs, no release commit was named, a control failed, or only a build control speaks to the entry. No evidence: nothing in this build speaks to it.

To get an entry to "evidence shown", give the build a requirement that cites it (`legal_refs` in BRD-tracker.json) and a test for that requirement that passes in a run of the release. A scan or a gate alone stops at "evidence incomplete".

| Entry | State and what stands behind it | What this cannot show | Stays an organisational or legal duty |
|---|---|---|---|
| Art.5.1.b: Purpose limitation. Personal data is collected for stated, legitimate purposes and not used later in a way that is incompatible with them. Archiving in the public interest, scientific or historical research and statistics under Article 89(1) count as compatible. | **No evidence**. Would support it: A requirement that ties each stored personal field to its purposes, with a test that a use not on the list of compatible uses is refused. | Whether the purposes are legitimate, or whether staff reuse the data outside the software. | Deciding and stating the purposes, and judging whether a new use is compatible. |
| Art.5.1.c: Data minimisation. Personal data is adequate, relevant and limited to what the purposes need. | **No evidence**. Would support it: A requirement that lists the personal fields collected, with a test that other fields are refused or not stored. | Whether each listed field is really needed. | Judging what is necessary for each purpose. |
| Art.5.1.d: Accuracy. Personal data is accurate and, where necessary, kept up to date. Every reasonable step is taken to erase or correct without delay data that is inaccurate for the purposes it is processed for. | **No evidence**. Would support it: A requirement for validating and correcting personal data, with a test that a correction replaces the old value. | Whether the stored data is true. | Taking reasonable steps to keep the data accurate in daily work. |
| Art.5.1.e: Storage limitation. Data that identifies people is kept no longer than the purposes need. It may be stored longer only if it is used solely for archiving in the public interest, scientific or historical research or statistics under Article 89(1), with appropriate safeguards. | **No evidence**. Would support it: A requirement with a retention period, with a test that expired personal data is deleted or made anonymous. | Whether the period is justified, or whether copies and backups outside the tested system expire too. | Setting and justifying each retention period. |
| Art.5.1.f: Integrity and confidentiality. Personal data has appropriate security, with protection against unauthorised or unlawful processing and against accidental loss, destruction or damage. | **No evidence**. Would support it: A requirement for access control or protection against loss of personal data, with a passing test. | Whether the protection is appropriate to the risk, or works in production. | Choosing measures that fit the risk and running them. |
| Art.5.2: Accountability. The controller is responsible for the principles in paragraph 1 and must be able to demonstrate compliance with them. | **No evidence**. Would support it: A requirement for records that show how personal data was handled, with a passing test. | That the principles are followed; the records are one input to that. | Carrying the responsibility and demonstrating compliance to the authority. |
| Art.7.1: Proof of consent. Where processing rests on consent, the controller can demonstrate that the person consented. | **No evidence**. Would support it: A requirement to record who consented to what and when, with a passing test. | Whether the consent was freely given, specific, informed and valid. | Deciding whether consent is the right legal basis, and its wording. |
| Art.7.3: Withdrawal of consent. A person can withdraw consent at any time and is told so before giving it. Withdrawing is as easy as giving consent, and does not make the earlier processing unlawful. | **No evidence**. Would support it: A requirement for withdrawing consent, with a test that processing that rests only on it stops afterwards. | Whether withdrawing is as easy in practice as giving consent. | Informing people of the right, and stopping processing outside the software. |
| Art.12.3: Answering requests in time. The person is told what was done about a request under Articles 15 to 22 without undue delay and within one month of its receipt. Two more months are possible where the complexity and number of requests make it necessary, if the person is told of it and why within the first month. An electronic request is answered electronically where possible, unless the person asks otherwise. | **No evidence**. Would support it: A requirement that records each request with its date of receipt and due date, with a test that a late one is flagged. | Whether real requests were answered in time. | Handling each request, deciding on extensions and explaining delays. |
| Art.13.1: Information at collection. When data is collected from the person, they are told who the controller is and how to reach it, its representative and its data protection officer, if any; the purposes and the legal basis; the legitimate interests, if relied on; the recipients, if any; and any intended transfer to a third country or international organisation, with the adequacy decision or its absence, or the safeguards and how to get a copy. What the person already knows need not be repeated (paragraph 4). | **No evidence**. Would support it: A requirement that the notice is shown when data is collected, with a test that it appears and has a text for each of these points that applies. | Whether the notice is true, complete and clear. | Writing the notice and keeping it correct. |
| Art.13.2: Further information at collection. The person is also told the storage period or how it is set; their rights, including withdrawal of consent where processing rests on it; the right to complain to an authority; whether the data are required by law, by a contract or to enter into one, whether they must provide it and what follows if they do not; and any automated decision under Article 22, with its logic and consequences. What the person already knows need not be repeated (paragraph 4). | **No evidence**. Would support it: A requirement that the notice covers each of these points that applies, with a test that each is present. | Whether the information matches what really happens. | Writing the information and keeping it correct. |
| Art.15.1: Right of access. A person can learn whether their data is processed and, if so, get access to it and to these details: purposes, categories of data, recipients, the storage period or how it is set, their rights and the right to complain, what is known of the source if the data did not come from them, and any automated decision under Article 22, with its logic and consequences. | **No evidence**. Would support it: A requirement for an access function, with a test that it returns the person's data and each of these details that applies. | Whether data held outside the tested system is included. | Checking identity and answering each request in full. |
| Art.15.3: Copy of the data. The person gets a copy of the data being processed. A reasonable fee may be charged for further copies. An electronic request is answered in a commonly used electronic form, unless the person asks otherwise. | **No evidence**. Would support it: A requirement for an export, with a test that the copy holds all data stored about the person. | Whether a copy harms the rights of others (paragraph 4). | Reviewing copies for other people's data and handing them over safely. |
| Art.16: Right to rectification. A person can have inaccurate data about them corrected without undue delay. They can have incomplete data completed, as far as the purposes of the processing call for it, also by adding a statement. (The article has one paragraph.) | **No evidence**. Would support it: A requirement for correcting personal data, with a test that the correction is stored and used. | Whether a disputed fact is true. | Deciding on disputed corrections, and on what the purposes need to be complete. |
| Art.17.1: Right to erasure. A person can have their data erased without undue delay when one of the listed grounds applies, for example that the data is no longer needed, or that consent was withdrawn and no other legal ground remains. The exceptions are in paragraph 3. | **No evidence**. Would support it: A requirement for erasure, with a test that data due for erasure is gone from every store the software uses. | Whether a ground or an exception (paragraph 3) applies, or whether copies outside the tested system are erased. | Deciding on each request, and erasing in backups and at processors. |
| Art.17.2: Telling others about erasure. A controller that made the data public and must erase it takes reasonable steps, given the available technology and the cost, to inform controllers that process the data that the person asked them to erase links to it and copies of it. | **No evidence**. Would support it: A requirement to notify other systems of an erasure, with a test that the notice is sent. | Whether the others act on it, or whether the steps are reasonable. | Deciding which steps are reasonable, and taking them. |
| Art.18.1: Right to restriction. A person can have processing restricted in the listed cases, for example when they contest the accuracy of the data, for as long as the controller needs to check it. | **No evidence**. Would support it: A requirement to mark data as restricted, with a passing test. | Whether one of the cases applies. | Deciding on each request. |
| Art.18.2: Effect of restriction. Restricted data may be stored. Any other use needs the person's consent, or must serve legal claims, the protection of another person's rights, or an important public interest of the Union or a Member State. | **No evidence**. Would support it: A requirement that restricted data is left out of normal processing, with a test that shows it. | Whether an exception was used rightly. | Approving any use of restricted data. |
| Art.19: Telling recipients. Each recipient of the data is told about a correction under Article 16, an erasure under Article 17(1) or a restriction under Article 18, unless that is impossible or takes disproportionate effort. The person is told who the recipients are on request. (The article has one paragraph.) | **No evidence**. Would support it: A requirement to pass changes on to recipients, with a test that the message is sent. | Whether the list of recipients is complete, or whether they acted. | Keeping the list of recipients. |
| Art.20.1: Right to portability. Where automated processing rests on consent or a contract, a person can get the data about them that they provided in a structured, commonly used, machine-readable format, and pass it on to another controller without hindrance. | **No evidence**. Would support it: A requirement for a machine-readable export, with a test that it can be read back. | Whether the right applies to the processing. | Deciding which data falls under the right, and answering requests. |
| Art.20.2: Direct transfer. When a person uses the right in paragraph 1, they can have the data sent directly from one controller to another where that is technically feasible. | **No evidence**. Would support it: A requirement for a direct transfer, with a passing test. | Whether the right in paragraph 1 applies, or whether transfer to a given controller is feasible. | Agreeing the transfer with the other controller. |
| Art.21.1: Right to object. A person can object at any time, on grounds of their particular situation, to processing that rests on Article 6(1)(e) (public interest or official authority) or (f) (legitimate interests), including profiling. It then stops, unless the controller demonstrates compelling legitimate grounds that override the person's interests, rights and freedoms, or needs the data for legal claims. | **No evidence**. Would support it: A requirement to record an objection and stop the processing, with a passing test. | Whether the controller's grounds are compelling, or whether legal claims need the data. | Weighing each case; the controller has to demonstrate its grounds. |
| Art.21.3: Objection to direct marketing. After an objection to direct marketing, the data is no longer used for it. | **No evidence**. Would support it: A requirement that an objection stops marketing, with a test that no message goes out afterwards. | Whether marketing outside the tested system also stops. | Passing the objection on to every marketing channel and supplier. |
| Art.22.3: Human review of automated decisions. Where a solely automated decision with legal or similarly significant effect is allowed because entering into or performing a contract with the person needs it, or because of explicit consent, the controller takes suitable measures to safeguard the person's rights, freedoms and legitimate interests. These are at least the right to get human intervention, to give their view and to contest the decision. | **No evidence**. Would support it: A requirement that sends a contested decision to a person, with a passing test. | Whether the human review is real, or whether the automated decision was allowed at all. | Providing reviewers with the authority to change the decision. |
| Art.25.1: By design. Both when the means are chosen and during processing, the controller takes appropriate measures, such as pseudonymisation, that put the principles into effect and build in the safeguards. What is appropriate depends on the state of the art, the cost, the nature, scope, context and purposes of the processing, and the risks to people. | **No evidence**. Would support it: A privacy requirement written before the code, with a passing test for its safeguard. | Whether the measures are appropriate, given all of these factors. | Weighing these factors, and reviewing the measures during use. |
| Art.25.2: By default. By default only the data needed for each purpose is processed; this covers how much is collected, how far it is processed, how long it is stored and who can reach it. Data is not open to an indefinite number of people without the person's action. | **No evidence**. Would support it: A requirement for private default settings, with a test of a new account's defaults. | Whether the defaults are the least that the purpose needs, or are kept in production. | Deciding what is necessary for each purpose. |
| Art.30.1: Controller's record. The controller, and its representative if there is one, keeps a record of processing: names and contacts; purposes; categories of people, data and recipients; any transfers with the country or organisation they go to and, for transfers under the second subparagraph of Article 49(1), the safeguards; and where possible erasure limits and security measures. Paragraph 5 exempts some organisations under 250 people. | **No evidence**. Would support it: A requirement for a data map kept with the code, with a test that every stored personal field is in it. | Whether the record covers processing outside this software. | Keeping the organisation's record and giving it to the authority on request. |
| Art.30.2: Processor's record. A processor, and its representative if there is one, keeps a record of the kinds of processing done for each controller: names and contacts; any transfers with the country or organisation they go to and, for transfers under the second subparagraph of Article 49(1), the safeguards; and where possible security measures. Paragraph 5 exempts some organisations under 250 people. | **No evidence**. Would support it: A requirement that processing is recorded per customer, with a passing test. | Whether the record is complete for all customers and services. | Keeping the record and giving it to the authority on request. |
| Art.32.1: Security appropriate to the risk. Controller and processor take technical and organisational measures that give a level of security appropriate to the risk. They take into account the state of the art, the cost, the nature, scope, context and purposes of the processing, and how likely and how severe the harm to people's rights and freedoms is. | **Evidence incomplete**. BPC-BLD-02: the build recorded a pass; BPC-BLD-08: the build recorded a pass | Whether the level fits the risk, or how the running system is protected. | Weighing these factors, and organisational measures such as training and access rules. |
| Art.32.1.a: Pseudonymisation and encryption. Pseudonymisation and encryption of personal data, as appropriate to the risk. | **No evidence**. Would support it: A requirement to encrypt or pseudonymise personal data, with a test that the stored form is unreadable or not linked to the person. | Whether keys are kept safely, or production uses the tested settings. | Managing keys and deciding where encryption is needed. |
| Art.32.1.b: Lasting security of systems. The ability to keep processing systems and services confidential, intact, available and resilient on an ongoing basis, as appropriate to the risk. | **No evidence**. Would support it: A requirement for access control, integrity or resilience, with a passing test. | Whether the running service stays so over time. | Operating, monitoring and staffing the service. |
| Art.32.1.c: Recovery. The ability to restore availability of and access to personal data in time after a physical or technical incident, as appropriate to the risk. | **No evidence**. Would support it: A requirement for restore, with a test that restores personal data from a backup. | How long a restore takes in a real incident. | Making backups, rehearsing recovery and setting recovery times. |
| Art.32.1.d: Regular testing of measures. A process to test, assess and evaluate regularly how effective the technical and organisational security measures are, as appropriate to the risk. | **Evidence incomplete**. BPC-BLD-05: the build recorded a pass; BPC-BLD-06: the build recorded a pass; BPC-BLD-07: nothing recorded | That testing is regular, since one build shows one point in time, or that organisational measures work. | Running the process on a schedule and acting on the results. |
| Art.32.4: Access only on instructions. Controller and processor take steps to ensure that people under their authority with access to personal data process it only on the controller's instructions, unless Union or Member State law requires them to. | **No evidence**. Would support it: A requirement that limits access by role, with a test that other roles are refused. | Whether people with access follow the instructions. | Giving the instructions and making sure they are followed. |
| Art.33.1: Notifying the authority. The controller notifies a breach to the competent supervisory authority (Article 55) without undue delay and, where feasible, within 72 hours of becoming aware of it, unless a risk to people's rights and freedoms is unlikely. A later notice gives the reasons for the delay. | **No evidence**. Would support it: A requirement that a detected breach raises an alert with its time, with a passing test. | Whether a real breach would be noticed or notified in time. | Judging the risk and notifying the authority. |
| Art.33.2: Processor tells the controller. A processor notifies the controller without undue delay after becoming aware of a breach. | **No evidence**. Would support it: A requirement for a breach notice to the controller the data is processed for, with a test that it is sent. | Whether a real notice would go out without undue delay. | Notifying the controller. |
| Art.33.5: Record of breaches. The controller documents every breach: the facts, its effects and the remedial action. | **No evidence**. Would support it: A requirement for a breach log with these fields, with a passing test. | Whether every breach was recorded. | Keeping the record so that the authority can check it. |
| Art.34.1: Telling the people affected. When a breach is likely to put people's rights and freedoms at high risk, the controller tells the people concerned without undue delay. | **No evidence**. Would support it: A requirement to find and contact affected people, with a test that finds them. | Whether the risk is high, or an exception (paragraph 3) applies. | Judging the risk, and writing and sending the message. |
| Art.35.1: Assessment before high-risk processing. Before processing that, given its nature, scope, context and purposes, is likely to put people's rights and freedoms at high risk, the controller assesses its impact on the protection of personal data. One assessment may cover a set of similar operations with similar high risks. Paragraph 10 exempts some processing whose legal basis was already assessed. | **No evidence**. Would support it: A requirement that high-risk processing stays off until an assessment that covers it is recorded, with a passing test. | Whether the processing is high-risk, or whether the assessment is sound. | Deciding whether an assessment is needed and carrying it out. |
| Art.35.7: Content of the assessment. The assessment holds at least a systematic description of the processing and its purposes, with the legitimate interest if relied on; an assessment of necessity and proportionality; an assessment of the risks to people's rights and freedoms; and the measures against those risks, including safeguards, security and ways to demonstrate compliance, with regard to the rights and interests of the persons concerned. | **No evidence**. Would support it: A requirement that the assessment holds each of these parts, with a test that they are present. | Whether the content is right. | Writing the assessment, with the data protection officer's advice where there is one. |

## Evidence files

| File | sha256 |
|---|---|
| `.conductor/change-log.jsonl` | 4b4049ea27250e1acecf563e33b5432a15a989483fc330aaa7f5d81c4ddcaacb |
| `BRD-tracker.json` | b8823083c4c541b0e9de79a7bd989cc9172c432839c3c1deeb8dc904cf193454 |
| `conductor-state.json` | ca2660bb8e6cb0e21754a7ba1084220a44d9f22e7daaaa45791bb597c7989e24 |

## Notes

- .conductor/change-log.jsonl: 1 lines are from before this build started (or undated) and were not counted
