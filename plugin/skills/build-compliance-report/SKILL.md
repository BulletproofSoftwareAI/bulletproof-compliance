---
name: build-compliance-report
description: Make a control-mapped compliance report for a build the conductor ran, graded against NIST SSDF, OWASP ASVS Level 2 and SLSA Build Level 2 (and mapped to SOC 2, ISO/IEC 27001 and 42001, NIST AI RMF, SOX ITGC and others), from the evidence that build left in the project directory. Use when the user asks for a compliance report, an audit or controls report, or how a build maps to a framework.
---

# Build compliance report

The report comes from the files the conductor writes while it builds, in the project directory:
`conductor-state.json`, `BRD-tracker.json` and `.conductor/change-log.jsonl`. It needs no server and
no other Bulletproof tool.

1. Run, from the project directory (or pass `--path`):

   ```bash
   "${CLAUDE_PLUGIN_ROOT}/bin/bpc" report --out compliance-report.md
   ```

   Add `--build <id>` to name the build (the conductor's audit session id; the report prints the id it
   used), `--framework nist-ssdf-1.1` (repeatable) to limit the frameworks, and `--format json` for
   machine-readable output. The first run installs bpc itself from the source pinned in the plugin,
   which needs Python 3.12 or newer, git and network access; later runs start at once.

2. Read the exit status:
   - `0`: the report was written.
   - `3`: no conductor evidence for that build, or a `legal_refs` value in `BRD-tracker.json` that names
     no entry of a law. The message lists each missing file, or the value and the nearest entries; tell
     the user what it says. Do not write a report by hand instead.
   - `4`: bpc could not install itself; relay the message (it names what is missing, such as Python
     3.12 or git).

3. Tell the user the three yardstick verdicts (NIST SSDF, OWASP ASVS Level 2, SLSA Build Level 2) with
   how many requirements each one covers, every FAIL control, and the "What is missing" section, with
   the path of the report. A PASS that covers only some of a framework's requirements is a pass on
   those requirements only; say so. A law such as the GDPR has other states: evidence shown, evidence
   incomplete, no evidence. None of them means that the law is met; never say so.

Every result in this report is declared evidence written by the build agent. Never describe it as
verified, audited or certified. Audit-grade evidence (CI-verified scans, human approvals with MFA)
comes from a bulletproof-compliance server: `bpc connect`, then `bpcd report conformance`.
