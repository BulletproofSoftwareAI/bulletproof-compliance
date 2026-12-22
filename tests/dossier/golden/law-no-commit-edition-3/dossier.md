# Proof dossier: demo

Build `af7d181885c7036a` · started 2026-12-14T12:00:00Z · tier STANDARD · commit `not given` · dossier made 2026-12-22T00:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 1 of 5 requirements are proven by a passing test in a recorded run. 0 have a failing test. 4 are not proven.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `AjFRU7Z3qqIg1w9FnjlDYXpUgCO-YGzPYwnkycUEMis`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| FR-1 | Rule 1 | complete | 0 | no test | Not proven |
| FR-2 | Rule 2 | complete | 0 | no test | Not proven |
| FR-3 | Rule 3 | complete | 1 | 1 passed | Proven |
| FR-4 | Rule 4 | complete | 0 | no test | Not proven |
| FR-5 | Rule 5 | complete | 0 | no test | Not proven |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-plain.xml` | not recorded | 1 | 0 | 0 | 0 | 0 | `4dd363f077a26d8e1c0a4b0599df20ef1d91163d1c6f87cd91606348a0e25046` |

## Scans

No scan output was given for this build.

## Privacy Act of Utopia

**7 entries: 0 evidence shown, 6 evidence incomplete, 1 no evidence.**

Text: Utopian Gazette 7, https://eur-lex.europa.eu/eli/reg/2016/679/oj (entries checked against it on 2026-12-22).

- This shows evidence, not a legal opinion. It never says that a product or an organisation complies with the GDPR.
- Only paragraphs that software and its build evidence can speak to are listed. A paragraph that is not listed, such as the legal basis in Article 6 or transfers in Chapter V, is not looked at.
- Whether the GDPR, or one of these paragraphs, applies to the software is a legal question that this catalog does not answer.

Evidence shown: Every test of every requirement that cites the entry passed in a run that counts for the release, and no control mapped to it failed. A run counts when it names the release commit, or whoever made the dossier states it, or gave the fingerprint of the code. A run that names the commit does not show changes that were not committed when it ran. Evidence incomplete: a citing requirement is not proven by recorded test runs, no release commit was named, a control failed, or only a build control speaks to the entry. No evidence: nothing in this build speaks to it.

To get an entry to "evidence shown", give the build a requirement that cites it (`legal_refs` in BRD-tracker.json) and a test for that requirement that passes in a run of the release. A scan or a gate alone stops at "evidence incomplete".

| Entry | State and what stands behind it | What this cannot show | Stays an organisational or legal duty |
|---|---|---|---|
| s-1: Rule s-1. The statement of rule s-1. | **Evidence incomplete**. FR-1: Not proven | The limits of rule s-1. | The duty of rule s-1. |
| s-2: Rule s-2. The statement of rule s-2. | **Evidence incomplete**. FR-2: Not proven | The limits of rule s-2. | The duty of rule s-2. |
| s-3: Rule s-3. The statement of rule s-3. | **Evidence incomplete**. FR-3: Proven (no release commit is named) | The limits of rule s-3. | The duty of rule s-3. |
| s-4: Rule s-4. The statement of rule s-4. | **Evidence incomplete**. FR-4: Not proven | The limits of rule s-4. | The duty of rule s-4. |
| s-5: Rule s-5. The statement of rule s-5. | **Evidence incomplete**. FR-5: Not proven | The limits of rule s-5. | The duty of rule s-5. |
| s-6: Rule s-6. The statement of rule s-6. | **Evidence incomplete**. BPC-BLD-05: nothing recorded; BPC-BLD-06: the build recorded a failure; BPC-BLD-07: nothing recorded; BPC-BLD-08: nothing recorded | The limits of rule s-6. | The duty of rule s-6. |
| s-7: Rule s-7. The statement of rule s-7. | **No evidence**. Would support it: The evidence of rule s-7. | The limits of rule s-7. | The duty of rule s-7. |


## Sign-off

No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build agent recorded.

The build recorded no gate verdicts.

## Other evidence

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`8349b14bf8f51ce965c44638c9d672d0a88f7316e34cf71f8d06365bef39cc62`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`35cc701cf974c63cd0b5f9299bcc68c1506c7c4e0b9beecde179786bf3e1694a`)

## Requirement detail

### FR-1: Not proven

No test in a recorded run checks this requirement.

### FR-2: Not proven

No test in a recorded run checks this requirement.

### FR-3: Proven

- `tests.test_a::test_FR_3_a`: passed (the test names it), in `evidence/runs/01-plain.xml`

### FR-4: Not proven

No test in a recorded run checks this requirement.

### FR-5: Not proven

No test in a recorded run checks this requirement.
