# Proof dossier: demo

Build `build-0001` · started 2026-12-14T12:00:00Z · tier STANDARD · commit `7897df7bc685f74f129043423e6fef759513f966` · dossier made 2026-12-22T12:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 0 of 6 requirements are proven by a passing test in a recorded run. 0 have a failing test. 1 passed, but a test for them changed after its first run and no review of that change is recorded, so they are not proven: a person must look at the changed test. 5 are not proven for other reasons.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

**Findings the operator dropped: 1.** A review reported them, and the operator decided that they need no fix. The question is the build agent's wording, the answer is the operator's as the build recorded it.

| Finding | Severity | What the operator was asked | The operator's words | When |
|---|---|---|---|---|
| `3:security_impl:HIGH-1` | HIGH | HIGH-1 was wrong. Drop it? | Drop it | 2026-12-22T11:44:24.257773Z |

**Recorded checks: 1 passed, 2 refused (guard, old).**

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `jIPMUmvgV8jQz-8efULNtF_eCE5YnZHJRN4ujKEGPhg`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| FR-1 | Shorten a URL. | - | 2 | 2 passed | Not proven |
| FR-2 | x\[U+202E\]y | - | 0 | no test | Not proven |
| FR\_2 |  | - | 0 | no test | Not proven |
| SC-1 |  | - | 5 | 3 passed, 1 passed but test changed, 1 other commit | Not proven |
| SC-2 |  | - | 0 | no test | Not proven |
| SC-3 |  | - | 1 | 1 passed but test changed | Passed, test changed, review not recorded |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Passed, test changed, review not recorded: every test for it passed, but one or more changed after the first run. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

Recorded checks and design rules count here when they ran on code with the fingerprint `sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, whatever commit they name: the fingerprint stays the same when only the build's own bookkeeping is committed. That it is the fingerprint of this build's commit is not shown here: the fingerprint is the word of whoever made this dossier.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-other.xml` | not recorded | 0 | 0 | 0 | 0 | 1 | `c67980e787e64bb5e04c35fef589a7204780112978bebae109deaaac63a690ac` |
| `evidence/runs/02-junit.xml` | 2026-12-19T08:14:11.131715-05:00 | 4 | 1 | 0 | 1 | 0 | `4b6b3f3532076a58985841415062a6c55ad3403489a684440d07a1b72262ddfd` |

## Design rules

Rules set before the code was written, each with one test. The green run is the test on the finished code. A red run is the test before the code existed, when it had to fail.

| Rule | Kind | What it demands | Requirements | Test | Run | Result | Record |
|---|---|---|---|---|---|---|---|
| FIRST | security | an empty name is refused | SC-1 | `tests/test_names.py::FIRST` | red | failed, as it must | `evidence/design/01-more-red.json` |
| LATE | security | an empty name is refused | SC-1 | `tests/test_names.py::LATE` | red | failed, but not before the green run | `evidence/design/01-more-red.json` |
| MET | security | an empty name is refused | SC-1 | `tests/test_names.py::MET` | red | passed: already met before the code by src/a.py | `evidence/design/01-more-red.json` |
| ONLYRED | security | an empty name is refused | SC-1 | `tests/test_names.py::ONLYRED` | red | failed, as it must | `evidence/design/01-more-red.json` |
| SAME | security | an empty name is refused | SC-1 | `tests/test_names.py::SAME` | red | failed on the same code as the green run, so the two contradict each other | `evidence/design/01-more-red.json` |
| CHANGED | security | an empty name is refused | SC-1 | `tests/test_names.py::CHANGED` | green | passed; the test changed after its first run, and no review of that change is recorded, so it does not count as proven | `evidence/design/02-more-green.json` |
| COMMAND | security | an empty name is refused | SC-1 | `tests/test_names.py::COMMAND` | green | passed; the test's command changed after its first run, so a person must look at it | `evidence/design/02-more-green.json` |
| ENDED | security | an empty name is refused | SC-1 | `tests/test_names.py::ENDED` | green | passed; so it does not count: its process ended with exit code -9, which no failed rule explains | `evidence/design/02-more-green.json` |
| FIRST | security | an empty name is refused | SC-1 | `tests/test_names.py::FIRST` | green | passed | `evidence/design/02-more-green.json` |
| LATE | security | an empty name is refused | SC-1 | `tests/test_names.py::LATE` | green | passed | `evidence/design/02-more-green.json` |
| MET | security | an empty name is refused | SC-1 | `tests/test_names.py::MET` | green | passed | `evidence/design/02-more-green.json` |
| OTHER | security | an empty name is refused | SC-1 | `tests/test_names.py::OTHER` | green | passed; ran on other code than this build's, so it does not count | `evidence/design/02-more-green.json` |
| REVIEW | security | an empty name is refused | SC-3 | `tests/test_names.py::REVIEW` | green | passed; the test changed after its first run, and no review of that change is recorded, so it does not count as proven | `evidence/design/02-more-green.json` |
| SAME | security | an empty name is refused | SC-1 | `tests/test_names.py::SAME` | green | passed; its test failed on the same code in the red run, so it does not count | `evidence/design/02-more-green.json` |
| SKIP | security | an empty name is refused | SC-1 | `tests/test_names.py::SKIP` | green | skipped | `evidence/design/02-more-green.json` |
| UNKNOWN | security | an empty name is refused | SC-9 | `tests/test_names.py::UNKNOWN` | green | passed | `evidence/design/02-more-green.json` |

## Recorded checks

Each row is one recorded run: of a check the project declared (kind "declared command"), of another command ("command"), or of a guard hook given the change it was asked to allow ("hook"). Refused means it did not pass: it exited non-zero, timed out, changed the code while it ran, or the guard denied or blocked the change. The record and its own output are in `evidence/checks/`. An output marked "not copied" stayed with the project; the record gives its hash.

| Check | Command | Kind | Exit code | Verdict | Record | Output SHA-256 |
|---|---|---|---|---|---|---|
| guard | `guard.sh` | hook | 0, hook decision block | Refused | `evidence/checks/01-guard.json` | `bf0f53649772913c97a2cb3347a76f97c0bd3468e903f598a5eb72542a084902` |
| old | `ruff check .` | declared command | 0 | Refused (ran on other code than this build) | `evidence/checks/02-old.json` | `6c976049d1ffbb4ac87f3bda9a1487335c5d3abd3585241c3785acd32b315840` (not copied) |
| type | `mypy src` | declared command | 0 | Passed | `evidence/checks/03-type.json` | `6c976049d1ffbb4ac87f3bda9a1487335c5d3abd3585241c3785acd32b315840` (not copied) |

## Scans

| Scan file | Tool | Findings | SHA-256 |
|---|---|---|---|
| `evidence/scans/01-gitleaks.json` | gitleaks | 2 | `8835b50feef2f484f3281d4c1b3f6d9813d9b9ff0b9efea4b9820f6caf2d0e44` |
| `evidence/scans/02-semgrep.json` | semgrep | 0 | `c05f24b6468cb71c21a9d183d0c65a303274dc7fa9902c2921136d15d0778e6e` |
| `evidence/scans/03-trivy.json` | trivy | 1 | `59bcce131d466b4d1ebdf315d719b4ea1d203f0fd1788dc9371c3f36ad9624ea` |
| `evidence/scans/04-grype.sarif` | grype | 3 | `dec2575ff3366007b5bc25debc3e3e0effc45df069e45cee8329768247e6e915` |

## Sign-off

No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build agent recorded.

| Gate | Verdict |
|---|---|
| post\_implementation | pass |
| post\_qa | advisory\_pass\_with\_findings |
| pre\_release | pass |

Release candidate v1.0.0-rc.1: refused; missing: secret\_findings.

## Other evidence

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`fc48a80503308f25e09b6fd202ae89843ec794deab224db55bcde829addd2278`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`432d6d6180eccdaaaa55422276d295c5fad232a05a0b664c91547293ae26e46b`)
- `evidence/attachments/01-threat-model.md` (`1e24355686a4999b01d1b49ffc1351beea211039b6f335cc3d873ce44e0aa0d6`)
- `evidence/attachments/02-design-summary.json` (`37cda6965972b72e2b35a121d5be016755a4288728e5fa879c98b1b5dd9ce74e`)

## Requirement detail

### FR-1: Not proven

- The tracker lists `tests/never_ran.py` for it, but the recorded runs show no test from that file that ran (only Python and JavaScript test files are matched to runs), so this requirement is not counted as proven.

- `tests.test_links::test_FR_1_FR_2_round_trip`: passed (the test names it), in `evidence/runs/02-junit.xml`
- `tests.test_links::test_FR_1_create_returns_201`: passed (the test names it), in `evidence/runs/02-junit.xml`

### FR-2: Not proven

No test in a recorded run checks this requirement.

### FR\_2: Not proven

No test in a recorded run checks this requirement.

### SC-1: Not proven

- `tests/test_names.py::CHANGED`: a design rule's test that passed, but changed after its first run; no review of that change is recorded, so this requirement is not proven.
- `tests/test_names.py::COMMAND`: a design rule's test with no passing run that counts, so this requirement is not proven.
- `tests/test_names.py::ENDED`: a design rule's test with no passing run that counts, so this requirement is not proven.
- `tests/test_names.py::ONLYRED`: a design rule's test with no passing run that counts, so this requirement is not proven.
- `tests/test_names.py::OTHER`: a design rule's test with no passing run that counts, so this requirement is not proven.
- `tests/test_names.py::SAME`: a design rule's test with no passing run that counts, so this requirement is not proven.
- `tests/test_names.py::SKIP`: a design rule's test with no passing run that counts, so this requirement is not proven.

- `tests/test_names.py::CHANGED`: passed but test changed (the test checks a design rule for it), in `evidence/design/02-more-green.json`
- `tests/test_names.py::FIRST`: passed (the test checks a design rule for it), in `evidence/design/02-more-green.json`
- `tests/test_names.py::LATE`: passed (the test checks a design rule for it), in `evidence/design/02-more-green.json`
- `tests/test_names.py::MET`: passed (the test checks a design rule for it), in `evidence/design/02-more-green.json`
- `t::test_SC_1`: other commit (the test names it), in `evidence/runs/01-other.xml`

### SC-2: Not proven

No test in a recorded run checks this requirement.

### SC-3: Passed, test changed, review not recorded

- `tests/test_names.py::REVIEW`: a design rule's test that passed, but changed after its first run; no review of that change is recorded, so this requirement is not proven.

- `tests/test_names.py::REVIEW`: passed but test changed (the test checks a design rule for it), in `evidence/design/02-more-green.json`

## Notes

- evidence/runs/01-other.xml: 1 tests ran on another commit than this build's, so their results do not count
- evidence/runs/02-junit.xml: names no commit for 6 of its tests; that they ran on this build's commit is the word of whoever made this dossier
- evidence/design/02-more-green.json: the rule UNKNOWN names SC-9, which is not in the tracker
- evidence/design/01-more-red.json: rules changed or removed after their first run: GONE (removed)
- BRD-tracker.json: a test name cannot tell FR-2 and FR\_2 apart, so it names none of them
