# Proof dossier: sample

Build `a7bce914225a4d92` · started 2026-12-20T09:00:00Z · tier STANDARD · commit `a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1` · dossier made 2026-12-26T10:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 1 of 3 requirements are proven by a passing test in a recorded run. 0 have a failing test. 2 are not proven.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `E-we4PU1jKbB3KMbZExBl7dtEnMdzdT3zBmrYO4QH2E`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| SC-1 | Refuse a wrong password | complete | 1 | 1 passed | Not proven |
| FR-1 | Show the order | complete | 1 | 1 passed | Proven |
| SC-1 | Lock the account after ten tries | complete | 1 | 1 passed | Not proven |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-junit.xml` | not recorded | 2 | 0 | 0 | 0 | 0 | `f5edffe5efb628b5202f2cdac35abbcbb47552d0312db59ce0e8041fab4a0d80` |

## Scans

| Scan file | Tool | Findings | SHA-256 |
|---|---|---|---|
| `evidence/scans/01-gitleaks.json` | not recognised | not counted | `538a22dd4547d09ccfedbfa14b4c38e5fd19ff51528ddd395051ffc9c820fba3` |

## Sign-off

No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build agent recorded.

The build recorded no gate verdicts.

## Other evidence

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`1cf23b6bababdf2038bb6baa4c418f1ad0b8765d8a594a4bf8bc7d6b6b474ecd`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`660830ea74df86abb37c56ac3efd32333fd59b35ce1bca9fc6774447ce0fbcca`)

## Requirement detail

### SC-1: Not proven

- `tests.test_a::test_SC_1_login`: passed (the test names it), in `evidence/runs/01-junit.xml`

### FR-1: Proven

- `tests.test_a::test_FR_1_order`: passed (the test names it), in `evidence/runs/01-junit.xml`

### SC-1: Not proven

- `tests.test_a::test_SC_1_login`: passed (the test names it), in `evidence/runs/01-junit.xml`

## Notes

- BRD-tracker.json: 1 entries have no id and are not in the matrix
- evidence/runs/01-junit.xml: names no commit for 2 of its tests; that they ran on this build's commit is the word of whoever made this dossier
- BRD-tracker.json: 2 requirements have the id SC-1, so no test can show which of them it checks, and none of them counts as proven
