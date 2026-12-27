# Proof dossier per build (`bpc dossier`): design

Status: shipped in bulletproof-compliance 0.2.0 (`src/bpc/dossier.py`, added in #39 at `0c10266`, released as `v0.2.0` at `160922f`). Recorded checks (`--check`, section 4) were added after 0.2.0 for the W7-8 demo. This document records the design as built, the done check and its evidence, and what is still open.

Goal: one signed document per build that someone who is not an engineer can read, joining requirement → test → passing run → scan → sign-off, and an offline verifier that accepts it as built and rejects it after any change to a signed file (a `.DS_Store` a file browser adds is reported and ignored, section 5).

## 1. Decision in one paragraph

The generator and the verifier live in bulletproof-compliance as `bpc dossier`. Compliance already owns the signing approach the rest of the program uses (Ed25519 DSSE envelopes over RFC 8785 canonical JSON, `src/bpc/core/signing.py` and `src/bpc/core/canonical.py`), the existing offline verifier (`bpc verify`) and the per-build reader of conductor evidence (`src/bpc/buildreport.py`, reused for loading and build ids). The base install stays `cryptography` only. It does not live in the conductor kernel, because the kernel produces the evidence and a verifier that ships with the producer is not independent. It does not live in bulletproof-evals, which is the benchmark harness.

## 2. Commands

```
bpc dossier keygen KEYFILE
bpc dossier build  [--path DIR] (--key KEYFILE | --unsigned) --out DOSSIER [--run JUNIT.xml]...
                   [--design RECORD.json]... [--check RECORD.json]... [--check-record RECORD.json]... [--scan FILE]...
                   [--attach FILE]... [--framework LAW]... [--commit SHA] [--build ID]
bpc dossier verify DOSSIER (--anchor PUBLIC_KEY | --unsigned) [--require-complete] [--json]
```

- `keygen` writes an Ed25519 private key with mode 0600 and prints the public key and key id. `build` refuses a key file that anyone but its owner can read or write.
- `build` reads `conductor-state.json` and `BRD-tracker.json` from `--path` (default: the current directory), at least one JUnit XML run, green design run or recorded check, any scans and attachments (each file with its own flag), and writes a new folder. `--build ID` insists the state file is that build. It refuses: an existing output folder; a missing tracker, or one with no requirements; a run that is not JUnit, or that is gitleaks' JUnit report (recognised by its suite name in the first 64 KiB); a JUnit run with a DOCTYPE or ENTITY declaration (checked before parsing, which shuts out XXE and entity expansion); gitleaks JSON, SARIF or CSV output, as a scan or an attachment, whose known secret fields are not redacted (JSON and CSV `Secret` and `Match`, the SARIF snippet; run gitleaks with `--redact`); a symlinked input; and a commit that is not 7 to 64 lower-case hex characters. The gitleaks refusal is a check of those fields, not a proof that a report holds no secret: a `Match` field or SARIF snippet that contains `REDACTED` passes even if it holds other text. When redacted gitleaks findings name commit authors, the dossier notes it.
- `verify` needs only the folder and a public key (`--anchor`, the key itself or a file holding it). The reader must pin that key from somewhere they trust, never from the folder; the tool cannot enforce where it came from. It makes no network call.

## 3. The folder

```
dossier.json                     the matrix, as data (format bpc.proof-dossier.v1)
dossier.md                       the matrix, as a document, rendered from dossier.json
dossier.sig.json                 DSSE envelope, Ed25519, payload type application/vnd.bpc.proof-dossier.v1+json
evidence/build/conductor-state.json
evidence/build/BRD-tracker.json
evidence/runs/NN-<name>          recorded test runs (JUnit XML)
evidence/design/NN-<name>        design rules and their red and green runs (bulletproof.design-run.v1)
evidence/checks/NN-<name>        recorded check runs (bulletproof.recorded-run.v1) and, beside each, its output
evidence/scans/NN-<name>         scan output (gitleaks JSON, semgrep JSON, trivy JSON and SARIF 2.1 are counted; others are kept, not counted; an empty gitleaks report is recognised only when its file name contains "gitleaks")
evidence/laws/NN-<id>.json       each law asked for with --framework, as the bpc that built the dossier ships it
evidence/attachments/NN-<name>   anything else the build cites (threat model, review reports)
```

The signed payload is a manifest of every other file with its SHA-256 and size, sorted by path, encoded as RFC 8785 canonical JSON. Limits at `build`: `conductor-state.json` and `BRD-tracker.json` 5 MiB each (the shared conductor reader's cap); each run, scan or attachment 64 MiB; the evidence 512 MiB in all; 1000 files; 200 000 test cases per JUnit file. At `verify`: 1000 files in the manifest, 64 MiB per listed file (64 MiB plus 1 KiB for a file under `evidence/checks/`, whose output may carry the recorder's truncation notice), 4 MiB for the signature file, 200 000 test cases per JUnit file; no total for a signed dossier, 512 MiB for an unsigned one.

## 4. How the matrix is worked out

- **Requirement → test.** A requirement links to every test whose name carries its id in underscore form (`FR-2` → `test_FR_2_…`, the conductor's convention), and to every test in the Python files the tracker lists for it (matched by the JUnit `classname` against the file's dotted module name, as pytest writes it). Name matching needs an id with at least one letter and one digit. From edition 3 JavaScript titles and files count too, and the id also as the tracker writes it (see "Added after"). A name that carries a longer tracker id extending this one (`test_FR_2_1_…` when FR-2.1 is in the tracker) does not count for FR-2 by name; without such an id it does. It still counts for FR-2 if it sits in a file the tracker lists for FR-2. Tracker entries with no id are left out of the matrix, and the dossier notes how many; `verify --require-complete` fails when there are any.
- **Test → run.** Each link carries the test's outcome in one recorded run. A test seen twice in one JUnit file keeps its worst outcome; across runs each run's outcome is kept as its own link, and a failure in any of them makes the row failing.
- **Verdict.** `proven`: every linked test passed in a run that counts: a JUnit test that names no other commit than the build's, or a design rule on the build's code by `--fingerprint` (the word of whoever made the dossier) or else by `--commit` (editions 1 and 2: at least one passed and none failed), and every listed test file had a test that ran. `failing`: a linked test failed or errored. `unreviewed` (edition 3): every test for it passed, but one of a design rule changed after its first run, in any of the runs given, and no record shows a review of that. Such a test proves no requirement through JUnit either. `no_passing_run`: anything else. The document says "Proven", "Failing", "Passed, test changed, review not recorded" or "Not proven" (editions 1 and 2: "No passing test").
- **Scan.** Scans cover the whole build, not single rows. Each records its tool, its finding count and a completed flag (all three empty for a format the dossier does not count). The flag is false only when the scan itself says it did not run cleanly (semgrep errors, a SARIF invocation marked unsuccessful); native gitleaks JSON and trivy JSON reports are always marked completed.
- **Recorded checks.** A `--check` record is one run of a declared check command or a guard hook, written by conductor-kernel's `scripts/record-run.py` (W4-9, format `bulletproof.recorded-run.v1`): the command, its exit code, the SHA-256 of its output and the code fingerprint. `build` copies the record and the output file it names (a plain file name beside it, up to 64 MiB plus the recorder's truncation notice) and refuses: an output without the recorded hash and size, a record with no valid check name or a kind other than command or hook, and a hook record whose `hook_decision` (null, deny or block) is not what the hook's own recorded output says. A check's verdict is `passed` only when the record says passed, the exit code is 0, it did not time out, it did not change the code while it ran, and no hook denied or blocked; otherwise `refused`. From edition 3 the record must also be of the build's code, by `--fingerprint` or `--commit`; before, that was the signer's word alone. A command row is called a declared command only when the record says `declared: true` (a `record` run of the project's declared check), otherwise a command. The document gets a "Recorded checks" table and a result line naming each refused check. A dossier built without `--check` has no `checks` field, so dossiers made by 0.2.0 verify unchanged.
- **Added after the W7-8 demo (2026-12-22).** `--design` cites design rules with their tests' red and green runs (`bulletproof.design-run.v1`, conductor-kernel). A green rule links its requirements to its test; a rule whose test was skipped, missing or not started keeps them unproven, and a green run that changed the code proves nothing. The red run is shown and never counts. `--check-record` cites a check record without its output. A JavaScript test title names a requirement as `FR-2` or `FR_2`, and a listed JavaScript or TypeScript file is matched by its path; a value in a pytest parameter names nothing. Every linked test must have passed in some run, not just one, and a test whose suite names another commit in a JUnit `commit` property does not count; where none is named, a note says that the commit is the signer's word. An id inside a longer id of the tracker (FR-1 in FR-1.2 or API-FR-1) names only the longer one. A green rule or a passed check counts only for the build's code: by `--fingerprint` when given, else by `--commit`. A rule whose test changed after the red run, or that has only a red run, keeps its requirements unproven. So does a changed command, a test that failed in the red run on the same code as the green one, and a process that ended with an error no failed rule explains; a rule that crashed or that its report names twice proves nothing. Records that count must all be of one code: without `--fingerprint`, two that name one commit but have another fingerprint are refused. Rules that the recorder says were changed or removed after their first run are named in the notes. Names that are cut or changed for display carry a hash, so two of them never count as one. At least one JUnit run, check or green design run is needed. With `--unsigned`, `signer` is null and there is no signature file; `verify --unsigned` runs checks 2 to 6 of section 5 on the folder as it is and exits 3, never 0, which shows that the document follows from the evidence and nothing about who made it.
- **Editions (2026-12-22).** The model carries `edition`, the number of the rules and the text it was made with (no field: 1). `verify` works the matrix out and renders the document by that edition, so every word of an earlier dossier is still checked, and a text that contradicts its data is refused whatever edition it claims. The alternative, letting the signature alone vouch for a text of another version, was rejected: a signer could then sign a text that contradicts the data. The cost: a changed rule or sentence needs a new edition and the old behaviour stays in the code. `tests/dossier/golden/` holds a dossier of each edition, made by the bpc of that time, and fails when a change forgets this. An older edition gives a warning, since a signer could choose the looser rules; a newer one asks for a newer bpc. Edition 4 (2026-12-25) is written only when the dossier shows a law and a requirement's `legal_refs_proposed` names one of its references; every other dossier keeps edition 3 and its text. `verify` warns about an edition 3 dossier whose copied tracker holds such references, because its tables do not mark them. Edition 5 (2026-12-26) is written only when requirements in the tracker share an id: a note names each such id with the number of requirements, and none of them is `proven` or `unreviewed` (a failure still counts). `verify` refuses edition 5 when no id is shared, and warns (`repeated_ids`) about an earlier edition whose tracker shares one.
- **Laws.** `--framework gdpr-2016-679` (repeatable) copies the law's catalog and the build control definitions into the folder and adds one row per entry of the law, including those with no evidence. An entry is `evidence_shown` when every linked test of every tracker requirement that cites it (`"legal_refs": ["gdpr-2016-679:Art.17.1"]`) passed in a run that counts for the release (next point) and no build control mapped to it failed; `evidence_incomplete` when it is cited but a citing requirement is not proven, when no release commit was named, when a mapped control failed, or when only a control speaks to it; else `no_evidence`. Each row carries what the evidence cannot show and what stays an organisational or legal duty. `build` refuses a reference to an entry that does not exist, in any installed law. `verify` judges by the copies in the folder and warns when the installed ones differ (`law_differs`, `controls_differ`). The summary line counts all entries. On the real build of section 6.2, whose tracker cites no law, the result is 0 shown, 2 incomplete (Art.32.1 and Art.32.1.d, through its recorded reviews, scan and penetration test) and 38 with no evidence. Without `--framework` there is no `laws` field, so older dossiers verify unchanged. `--require-complete` ignores this table: it is evidence, not a verdict.
- **Which commit a law's evidence is of.** Only a `proven` requirement counts, so every linked test passed in a run that names the build's commit or none, or, for a design rule, on code with the given fingerprint; a JUnit run of another commit never counts. A run that names the commit does not show changes that were not committed when it ran, so the table says "whose runs name the commit", never "passed on the commit". **Decision:** a run that names no commit counts through the `--commit` given to `build`. Common test runners write no commit into JUnit, so refusing such runs would leave most honest builds with nothing to show. It is a statement by whoever made the dossier, not a proof, so the row says so when any linked test rests on it, and the summary counts these entries apart from those whose runs all name the commit; the two numbers are never merged. A design record can count by the fingerprint of its code (`--fingerprint`) while it names another commit or none. The fingerprint, too, is the word of whoever made the dossier: nothing that `verify` can check ties it to the release commit. These entries are a third number. The row and the summary tell only the weakest tie. A fingerprint ranks above a run that names nothing, because it must at least equal the one the run recorded; so an entry that rests on both is told and counted as resting on the statement. Without `--commit` no entry gets past "evidence incomplete".
- **The plugin's lock file.** **Decision:** between releases `plugin/bpc.lock` follows the tree, not the last tag, so on a branch its digest differs from the source of the tag it names. `tools/pin_plugin_source.py` explains it: the version is raised for a release, and the tag's own lock file then pins the tag's own source. The test suite checks the lock against the tree on every change, and `plugin-release.yml` checks it again on the tag. A plugin taken from an unreleased branch therefore refuses to install `bpc`; that is intended.
- **Sign-off.** The gate verdicts the build recorded in `conductor-state.json`, and the release-candidate status with the first 20 things it was missing. These too cover the whole build. The document always says that no person's sign-off is recorded, because no input carries one yet (section 7).

## 5. What `verify` checks, in order

0. The path is a directory (`not_a_dossier`) holding `dossier.sig.json` (`no_signature`).
1. The DSSE signature, by the pinned key only, with this payload type (`bad_signature`).
2. The manifest is well formed, its paths are safe, it is in canonical JSON form (`bad_manifest`) and its entries are in sorted, unique order (`manifest_order`).
3. The folder holds exactly the listed files, byte for byte, with no symbolic links or special files (`missing_file`, `hash_mismatch`, `unlisted_file`, `unlisted_dir`, `symlink`, `not_regular`, `unreadable`). A `.DS_Store` written by a file browser is reported as an `ignored_file` warning, never signed and never fails the check.
4. `dossier.json` is a model in this format (`model_invalid`); it cites every evidence file and only files in the folder; and it is byte for byte what the evidence in the folder yields when the matrix is worked out again, for the build the manifest names (`model_mismatch`).
5. `dossier.md` is exactly what that model renders to (`document_mismatch`).
6. With `--require-complete`, every row of the matrix is `proven`, every design rule has a passing run that counts and no recorded check was refused (`incomplete`). Tracker entries with no id are not rows (section 4), so this flag does not catch them; the dossier's notes do.

Checks 4 and 5 mean that a dossier whose claims do not follow from its own evidence fails even when it has been re-signed with the right key: a forged verdict, a reordered row, a dropped citation or a document that says something other than its model.

What this cannot catch: the key holder replacing the evidence and the claims together, consistently, and signing the result. The model's `build.commit` and the code fingerprint given with `--fingerprint` are also the signer's assertions; nothing that the verifier can check ties the fingerprint to the commit. For the commit, the verifier checks only that it looks like a commit id, unless the evidence itself names the commit (a JUnit `commit` property, a recorded check, a design run), in which case results of another commit do not count (except recorded checks and design runs when `--fingerprint` is given: they count by it, whatever commit they name). A signature proves that the holder of the pinned key signed the dossier and that nothing changed since (who that is depends on how the reader got the key); it cannot prove that the recorded run happened as recorded. The key holder vouches for that. The run's bytes are in the folder, so anyone can compare them with CI's copy.

## 6. Done check (deployment ledger F6, program plan row W7-7)

"The offline verifier accepts a dossier from a real build and rejects a copy with one line altered."

### 6.1 Unit tests

`tests/dossier/test_dossier.py` (`68 passed` on main at `160922f`, 2026-12-20). Each tampering test is a negative control against `test_a_built_dossier_verifies` on the same fixture: one line altered in `dossier.md` and, separately, in the recorded run (`hash_mismatch`); a different pinned key and a dossier signed by another key (`bad_signature`); a missing, added or symlinked file; reordered manifest entries, with the old signature kept and re-signed; reordered rows, a forged verdict and a dropped scan citation, each re-signed (`model_mismatch`); a document that disagrees with its model, re-signed (`document_mismatch`); a path traversal in the signed manifest (`bad_manifest`); and generator refusals (an existing output folder, a missing tracker, a non-JUnit run, a DOCTYPE, a symlinked input, no run, a bad commit, a key others can read, unredacted gitleaks output, gitleaks JUnit as a run). The `.DS_Store` exception has no test of its own. The mutation pass recorded in #39 disabled each verifier check in turn, and at least one test failed for each.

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
FAILED: dossier for build 5cc7369ab99194f7 (project Snip, a URL-shortener API), 10 files, 36 requirements: 35 proven, 0 failing, 1 with no passing run
exit=1
```

Result: met. The second half of the plan's done line, "every requirement row links to a recorded run", holds for 35 of 36 rows on this build. SC-1 ("zero unresolved HIGH/CRITICAL findings from semgrep, gitleaks and trivy") has no test; its evidence is the gitleaks scan, which reports 67 findings, and the build's release candidate was refused for `secret_findings`. The dossier reports that gap rather than hiding it, and `--require-complete` turns it into a failure. That gap belongs to the build, not to the tool.

## 7. Open

- **Dashboard rendering.** W7-7's other half: the bulletproofsoftware dashboard's current-project view renders the dossier. Not built. The dashboard would read `dossier.json` after `bpc dossier verify --json` passes, never before.
- **Inputs from rows still open.** On 2026-12-13 (ledger F0) W2-8 (per-PR evidence bundles), W4-9 (recorded check runs), W4-12 (threat model) and W4-13 (human decisions) were open. The dossier joins what exists today: the tracker, JUnit runs, scans, recorded gate verdicts, and attachments for a threat model or review reports. As each row lands, it becomes another input. W4-9's recorded runs are now an input (`--check`, section 4); still to come: W4-13's human decisions as sign-off rows signed by the person, W4-12's threat model as a required attachment, W2-8's bundles cited per pull request.
- **Key distribution.** The reader pins the public key out of band. There is no key-transparency log or certificate chain for dossier keys yet; keyless signing (Sigstore) would be the conventional next step if dossiers are published.
- **gitleaks field check.** The refusal of unredacted gitleaks output (section 2) looks at known fields only. Tightening the `Match` and SARIF snippet rule (refuse a field with any text outside `REDACTED` markers) is a follow-up in code.
- **W7-8 (ledger F7).** The planted-flaw demo (bulletproof-marketplace `demo/planted-flaw/`) records each refusal and the clean run through `--check`.
