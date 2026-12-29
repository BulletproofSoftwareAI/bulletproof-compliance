# Proof dossier: sample

Build `a7bce914225a4d92` · started 2026-12-20T09:00:00Z · tier STANDARD · commit `a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1` · dossier made 2026-12-28T10:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 0 of 2 requirements are proven by a passing test in a recorded run. 0 have a failing test. 2 passed, but a test for them changed after its first run and no review of that change is recorded, so they are not proven: a person must look at the changed test. 0 are not proven for other reasons.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `H4WWcbduVqcODjsAZiCExvWziqTfs2oU6bq6XG-BjPs`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| SC-1 | Refuse a wrong password | complete | 1 | 1 passed but test changed | Passed, test changed, review not recorded |
| FR-1 | Show the order | complete | 1 | 1 passed but test changed | Passed, test changed, review not recorded |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Passed, test changed, review not recorded: every test for it passed, but one or more changed after the first run. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-junit.xml` | not recorded | 1 | 0 | 0 | 0 | 0 | `d7fc6865b590650d3eb7687350dba46b226c09b1e49976a5d6559b93367ac236` |

## Design rules

Rules set before the code was written, each with one test. The green run is the test on the finished code.

| Rule | Kind | What it demands | Requirements | Test | Run | Result | Record |
|---|---|---|---|---|---|---|---|
| P-1 | security | a wrong password is refused | SC-1 | `tests/test_a.py::test_FR_1_login` | green | passed; the test changed after its first run, and no review of that change is recorded, so it does not count as proven | `evidence/design/01-green.json` |

## Scans

No scan output was given for this build.

## Sign-off

No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build agent recorded.

The build recorded no gate verdicts.

## Other evidence

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`5f06faedd43c3d1771c1ff1f53e235aabcfccf69cc3117278957e3060c283ace`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`660830ea74df86abb37c56ac3efd32333fd59b35ce1bca9fc6774447ce0fbcca`)

## Requirement detail

### SC-1: Passed, test changed, review not recorded

- `tests/test_a.py::test_FR_1_login`: a design rule's test that passed, but changed after its first run; no review of that change is recorded, so this requirement is not proven.

- `tests/test_a.py::test_FR_1_login`: passed but test changed (the test checks a design rule for it), in `evidence/design/01-green.json`

### FR-1: Passed, test changed, review not recorded

- `tests.test_a::test_FR_1_login`: passed but test changed (the test names it), in `evidence/runs/01-junit.xml`

## Notes

- evidence/runs/01-junit.xml: names no commit for 1 of its tests; that they ran on this build's commit is the word of whoever made this dossier
- The recorded checks and design rules are held to the commit they name; changes that were not committed then do not show
