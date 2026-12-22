# Proof dossier: demo

Build `build-0001` · started 2026-12-14T12:00:00Z · tier STANDARD · commit `7897df7bc685f74f129043423e6fef759513f966` · dossier made 2026-12-22T12:00:00.000000Z

## What this document is

This dossier joins, for one build, every requirement the build was asked to meet to the tests that check it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, the check below fails. The one exception is an output that stayed with the project: its record here gives the output's hash.

**Result: 3 of 5 requirements are proven by a passing test in a recorded run. 1 have a failing test. 1 are not proven.**

A test counts for a requirement because its name, its file or a design rule says so. That link is the builder's claim: nothing here shows that the test really checks what the requirement asks, so read the tests of the requirements that matter most to you.

**Recorded checks: 2 passed, 0 refused.**

## How to check it

Get the signer's public key from someone you trust, not from this folder. Install `bpc` from bulletproof-compliance and run:

    bpc dossier verify <this folder> --anchor <public key>

It prints VERIFIED or FAILED and needs no network. This dossier was signed by key `jIPMUmvgV8jQz-8efULNtF_eCE5YnZHJRN4ujKEGPhg`. A signature shows who made the dossier and that nothing changed since; it does not show that the recorded run happened as recorded. The run's own file is in `evidence/runs/` to compare with your CI's copy.

## The matrix

One row per requirement: the tests that check it and what the recorded run says about them. The scans and the sign-off cover the whole build; they follow the matrix.

| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |
|---|---|---|---|---|---|
| FR-1 | Shorten a URL. | complete | 2 | 2 passed | Proven |
| FR-2 | Reject bad URLs \| with a pipe and a newline. | complete | 2 | 2 passed | Proven |
| FR-10 | Count clicks. | complete | 1 | 1 failed | Failing |
| NFR-1 | Fast enough. | implemented | 2 | 1 passed, 1 skipped | Not proven |
| SC-1 | Scan for secrets. | implemented | 1 | 1 passed | Proven |

Proven: every test for it passed in a recorded run that counts, and every test file the tracker lists for it shows in the recorded runs. Failing: a test for it failed or errored. Not proven: otherwise. A run that names another commit than this build's, or a record of other code, does not count.

## Recorded runs

| Run file | When | Passed | Failed | Errors | Skipped | On another commit | SHA-256 |
|---|---|---|---|---|---|---|---|
| `evidence/runs/01-junit.xml` | 2026-12-19T08:14:11.131715-05:00 | 4 | 1 | 0 | 1 | 0 | `4b6b3f3532076a58985841415062a6c55ad3403489a684440d07a1b72262ddfd` |

## Design rules

Rules set before the code was written, each with one test. The green run is the test on the finished code. A red run is the test before the code existed, when it had to fail.

| Rule | Kind | What it demands | Requirements | Test | Run | Result | Record |
|---|---|---|---|---|---|---|---|
| SEC-1 | security | an empty name is refused | SC-1 | `tests/test_names.py::test_refuses_empty` | red | failed, as it must | `evidence/design/01-design-red.json` |
| SEC-1 | security | an empty name is refused | SC-1 | `tests/test_names.py::test_refuses_empty` | green | passed | `evidence/design/02-design-green.json` |

## Recorded checks

Each row is one recorded run: of a check the project declared (kind "declared command"), of another command ("command"), or of a guard hook given the change it was asked to allow ("hook"). Refused means it did not pass: it exited non-zero, timed out, changed the code while it ran, or the guard denied or blocked the change. The record and its own output are in `evidence/checks/`. An output marked "not copied" stayed with the project; the record gives its hash.

| Check | Command | Kind | Exit code | Verdict | Record | Output SHA-256 |
|---|---|---|---|---|---|---|
| lint | `ruff check .` | declared command | 0 | Passed | `evidence/checks/01-lint.json` | `6c976049d1ffbb4ac87f3bda9a1487335c5d3abd3585241c3785acd32b315840` |
| type | `mypy src` | declared command | 0 | Passed | `evidence/checks/02-type.json` | `6c976049d1ffbb4ac87f3bda9a1487335c5d3abd3585241c3785acd32b315840` (not copied) |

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

- `evidence/build/BRD-tracker.json`: the requirements as the build tracked them (`2ced560125d96cb17ecccea5d1345aa62c37b8d11672ad9e03e92a5bd5bcce55`)
- `evidence/build/conductor-state.json`: the build's own state and gate records (`432d6d6180eccdaaaa55422276d295c5fad232a05a0b664c91547293ae26e46b`)
- `evidence/attachments/01-threat-model.md` (`1e24355686a4999b01d1b49ffc1351beea211039b6f335cc3d873ce44e0aa0d6`)

## Requirement detail

### FR-1: Proven

- `tests.test_links::test_FR_1_FR_2_round_trip`: passed (the test names it), in `evidence/runs/01-junit.xml`
- `tests.test_links::test_FR_1_create_returns_201`: passed (the test names it), in `evidence/runs/01-junit.xml`

### FR-2: Proven

- `tests.test_links::test_FR_1_FR_2_round_trip`: passed (the test names it), in `evidence/runs/01-junit.xml`
- `tests.test_urls::test_FR_2_rejects_javascript[javascript:x]`: passed (the test names it), in `evidence/runs/01-junit.xml`

### FR-10: Failing

- `tests.test_clicks::test_FR_10_counts`: failed (the test names it), in `evidence/runs/01-junit.xml`

### NFR-1: Not proven

- `tests.test_perf::test_latency_budget`: passed (the test is in a file the tracker lists for it), in `evidence/runs/01-junit.xml`
- `tests.test_perf::test_latency_cold`: skipped (the test is in a file the tracker lists for it), in `evidence/runs/01-junit.xml`

### SC-1: Proven

- `tests/test_names.py::test_refuses_empty`: passed (the test checks a design rule for it), in `evidence/design/02-design-green.json`

## Notes

- evidence/runs/01-junit.xml: names no commit for 6 of its tests; that they ran on this build's commit is the word of whoever made this dossier
- The recorded checks and design rules are held to the commit they name; changes that were not committed then do not show
