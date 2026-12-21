# Proof dossier per build (`bpc dossier`): design

Status: shipped in bulletproof-compliance 0.2.0 (`src/bpc/dossier.py`, added in #39 at `0c10266`, released as `v0.2.0` at `160922f`). This document records the design as built, the done check and its evidence, and what is still open.

Goal: one signed document per build that someone who is not an engineer can read, joining requirement → test → passing run → scan → sign-off, and an offline verifier that accepts it as built and rejects it after any change.

## 1. Decision in one paragraph

The generator and the verifier live in bulletproof-compliance as `bpc dossier`. Compliance already owns the signing approach the rest of the program uses (Ed25519 DSSE envelopes over RFC 8785 canonical JSON, `src/bpc/core/signing.py` and `src/bpc/core/canonical.py`), the existing offline verifier (`bpc verify`) and the per-build reader of conductor evidence (`src/bpc/buildreport.py`, reused for loading and build ids). The base install stays `cryptography` only. It does not live in the conductor kernel, because the kernel produces the evidence and a verifier that ships with the producer is not independent. It does not live in bulletproof-evals, which is the benchmark harness.

## 2. Commands

```
bpc dossier keygen KEYFILE
bpc dossier build  --path DIR --key KEYFILE --out DOSSIER --run JUNIT.xml [--run ...]
                   [--scan FILE ...] [--attach FILE ...] [--commit SHA] [--build ID]
bpc dossier verify DOSSIER --anchor PUBLIC_KEY [--require-complete] [--json]
```

- `keygen` writes an Ed25519 private key with mode 0600 and prints the public key and key id. `build` refuses a key file that other users can read.
- `build` reads `conductor-state.json` and `BRD-tracker.json` from `--path`, at least one JUnit XML run, any scans and attachments, and writes a new folder. It refuses an existing output folder, a tracker with no requirements, a run that is not JUnit, any XML with a DOCTYPE or ENTITY declaration, a symlinked input, and a commit that is not 7 to 64 hex characters.
- `verify` needs only the folder and a public key the reader pinned from somewhere they trust, never from the folder. It makes no network call.

## 3. The folder

```
dossier.json                     the matrix, as data (format bpc.proof-dossier.v1)
dossier.md                       the matrix, as a document, rendered from dossier.json
dossier.sig.json                 DSSE envelope, Ed25519, payload type application/vnd.bpc.proof-dossier.v1+json
evidence/build/conductor-state.json
evidence/build/BRD-tracker.json
evidence/runs/NN-<name>          recorded test runs (JUnit XML)
evidence/scans/NN-<name>         scan output (gitleaks, semgrep, trivy and SARIF are counted; others are kept, not counted)
evidence/attachments/NN-<name>   anything else the build cites (threat model, review reports)
```

The signed payload is a manifest of every other file with its SHA-256 and size, sorted by path, encoded as RFC 8785 canonical JSON. Limits: 64 MiB per input, 512 MiB in all, 1000 files, 200 000 test cases.

## 4. How the matrix is worked out

- **Requirement → test.** A requirement links to every test whose name carries its id in underscore form (`FR-2` → `test_FR_2_…`, the conductor's convention; `test_FR_2_1_…` belongs to FR-2.1), and to every test in the Python files the tracker lists for it.
- **Test → run.** Each linked test carries its outcome in the recorded run. A test seen twice keeps its worst outcome.
- **Verdict.** `proven`: at least one linked test passed, none failed, and every listed test file had a test that ran. `failing`: a linked test failed or errored. `no_passing_run`: anything else. The document says "Proven", "Failing" or "No passing test".
- **Scan.** Each scan records its tool, its finding count and whether it completed.
- **Sign-off.** The gate verdicts the build recorded in `conductor-state.json`, and the release-candidate status with anything it was missing. The document says plainly when no person's sign-off is recorded.

## 5. What `verify` checks, in order

1. The DSSE signature, by the pinned key only, with this payload type (`no_signature`, `bad_signature`).
2. The manifest is well formed, its paths are safe and it is in canonical order (`bad_manifest`, `manifest_order`).
3. The folder holds exactly the listed files, byte for byte, with no links or other file types (`missing_file`, `hash_mismatch`, `unlisted_file`, `unlisted_dir`, `symlink`, `not_regular`). A `.DS_Store` written by a file browser is reported and ignored, never signed.
4. `dossier.md` is exactly what `dossier.json` renders to (`document_mismatch`).
5. `dossier.json` is exactly what the evidence in the folder yields when the matrix is worked out again, and it cites every evidence file (`model_invalid`, `model_mismatch`).
6. With `--require-complete`, every requirement is `proven` (`incomplete`).

Check 5 means a doctored dossier that has been re-signed with the right key still fails: its claims do not follow from its own evidence.

What a signature cannot prove: that the recorded run happened as recorded. The key holder vouches for that. The run's bytes are in the folder, so anyone can compare them with CI's copy.

## 6. Done check (deployment ledger F6, program plan row W7-7)

"The offline verifier accepts a dossier from a real build and rejects a copy with one line altered."

### 6.1 Unit tests

`tests/dossier/test_dossier.py` (`68 passed` on main at `160922f`, 2026-12-20). Each tampering test is a negative control against `test_a_built_dossier_verifies` on the same fixture: one line altered in `dossier.md` and, separately, in the recorded run (`hash_mismatch`); a different pinned key and a dossier signed by another key (`bad_signature`); a missing, added or symlinked file; reordered manifest entries, unsigned and re-signed; reordered rows, a forged verdict and a dropped scan citation, each re-signed (`model_mismatch`); a document that disagrees with its model, re-signed (`document_mismatch`); a path traversal in the signed manifest (`bad_manifest`); and the generator refusals in section 2. The mutation pass recorded in #39 disabled each verifier check in turn, and at least one test failed for each.

### 6.2 On a real build, with the released 0.2.0

Re-run on 2026-12-20 with `bpc` installed from the `v0.2.0` tag (`pip install -c deploy/constraints.txt .`), independently of the run recorded in #39.

Input: a Conductor build of the Snip URL-shortener API (build `5cc7369ab99194f7`, commit `7897df7`, 36 requirements in `BRD-tracker.json`). The committed tree was exported with `git archive 7897df7`, and its own test suite was re-run with `uv run --frozen pytest --junitxml=…` (`343 passed in 8.60s`). Its committed `scans/` (gitleaks, semgrep, trivy) went in as scans, and its acceptance matrix and compliance overview as attachments. The signing key was a throwaway one made by `bpc dossier keygen`.

```
$ bpc dossier build --path snip --key keys/dossier.pem --out dossier --run snip-junit.xml \
    --scan snip/scans/gitleaks.json --scan snip/scans/semgrep.json --scan snip/scans/trivy.json \
    --attach snip/docs/ACCEPTANCE-MATRIX.md --attach snip/docs/COMPLIANCE-OVERVIEW.md --commit 7897df7
Wrote dossier: build 5cc7369ab99194f7, 36 requirements: 35 proven, 0 failing, 1 with no passing run; signed by key vFImfghn6qnXyqHy-5K2Igt33IXzwswB7g87sZt7mqU

$ bpc dossier verify dossier --anchor FBMeW5QGPgVwZxNcMJ4-cnPkLlhZ7mSk7TZuCBbuMDM
VERIFIED: dossier for build 5cc7369ab99194f7 (project Snip, a URL-shortener API), 10 files, 36 requirements: 35 proven, 0 failing, 1 with no passing run
exit=0

# copy, with line 57 of dossier.md altered: SC-1 "No passing test" -> "Proven"
$ bpc dossier verify tampered-md --anchor FBMeW5QGPgVwZxNcMJ4-cnPkLlhZ7mSk7TZuCBbuMDM
ERROR   hash_mismatch: dossier.md: this file changed after the dossier was signed
FAILED: 1 errors
exit=1

# copy, with failures="0" -> failures="1" in the recorded run
$ bpc dossier verify tampered-run --anchor FBMeW5QGPgVwZxNcMJ4-cnPkLlhZ7mSk7TZuCBbuMDM
ERROR   hash_mismatch: evidence/runs/01-snip-junit.xml: this file changed after the dossier was signed
FAILED: 1 errors
exit=1

$ bpc dossier verify dossier --anchor FBMeW5QGPgVwZxNcMJ4-cnPkLlhZ7mSk7TZuCBbuMDM --require-complete
ERROR   incomplete: SC-1: verdict no_passing_run
exit=1
```

Result: met. The second half of the plan's done line, "every requirement row links to a recorded run", holds for 35 of 36 rows on this build. SC-1 ("zero unresolved HIGH/CRITICAL findings from semgrep, gitleaks and trivy") has no test; its evidence is the gitleaks scan, which reports 67 findings, and the build's release candidate was refused for `secret_findings`. The dossier reports that gap rather than hiding it, and `--require-complete` turns it into a failure. That gap belongs to the build, not to the tool.

## 7. Open

- **Dashboard rendering.** W7-7's other half: the bulletproofsoftware dashboard's current-project view renders the dossier. Not built. The dashboard would read `dossier.json` after `bpc dossier verify --json` passes, never before.
- **Inputs from rows still open.** On 2026-12-13 (ledger F0) W2-8 (per-PR evidence bundles), W4-9 (recorded check runs), W4-12 (threat model) and W4-13 (human decisions) were open. The dossier joins what exists today: the tracker, JUnit runs, scans, recorded gate verdicts, and attachments for a threat model or review reports. As each row lands, it becomes another input: W4-9's recorded runs (exit code and output hash) next to the JUnit runs, W4-13's human decisions as sign-off rows signed by the person, W4-12's threat model as a required attachment, W2-8's bundles cited per pull request.
- **Key distribution.** The reader pins the public key out of band. There is no key-transparency log or certificate chain for dossier keys yet; keyless signing (Sigstore) would be the conventional next step if dossiers are published.
- **W7-8 (ledger F7).** The planted-flaw demo needs this dossier to record each refusal and the clean run, and needs W4-9, W2-7 and W2-13 to refuse the plants.
