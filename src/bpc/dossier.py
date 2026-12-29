"""`bpc dossier`: one signed proof dossier per build, and the offline verifier that checks it.

    bpc dossier keygen KEYFILE
    bpc dossier build --path DIR (--key KEYFILE | --unsigned) --out DOSSIER [--run JUNIT.xml ...]
                      [--design DESIGN-RUN.json ...] [--check RECORD.json ...] [--check-record RECORD.json ...]
                      [--scan FILE ...] [--attach FILE ...] [--commit SHA] [--fingerprint FP] [--build ID]
    bpc dossier verify DOSSIER (--anchor PUBLIC_KEY | --unsigned) [--require-complete] [--json]

A dossier is a folder that joins, for one conductor build, every requirement in
`BRD-tracker.json` to the tests that check it, the recorded test run (JUnit XML)
those tests passed or failed in, the security scans, and the gate verdicts the
build recorded: requirement -> test -> run -> scan -> sign-off. It is written for
a reader who is not an engineer (`dossier.md`), with the same content as data
(`dossier.json`). Every file it cites is copied into `evidence/`.

    dossier.json                     the matrix, as data
    dossier.md                       the matrix, as a document (rendered from dossier.json)
    dossier.sig.json                 DSSE envelope, Ed25519, over the manifest of every other file
    evidence/build/conductor-state.json, evidence/build/BRD-tracker.json
    evidence/runs/NN-<name>          recorded test runs (JUnit XML)
    evidence/design/NN-<name>        design rules and their tests' red and green runs (bulletproof.design-run.v1)
    evidence/checks/NN-<name>        recorded check runs (bulletproof.recorded-run.v1) and their output
    evidence/scans/NN-<name>         scan output (gitleaks, semgrep, trivy, SARIF; others kept, not counted)
    evidence/laws/NN-<id>.json       the laws asked for with --framework, as this bpc ships them
    evidence/attachments/NN-<name>   anything else the build wants cited (threat model, reports)

The signature is the one the rest of compliance uses: a DSSE envelope signed with
Ed25519 (`core/signing.py`), over the RFC 8785 canonical JSON of a manifest that
lists every file with its SHA-256 and size, sorted by path.

`verify` runs offline with only a public key the reader pins from somewhere they
trust (never from the folder). It checks, in order: the signature; that the
manifest is well formed and in canonical order; that the folder holds exactly the
listed files, byte for byte, with no links; that `dossier.md` is exactly what
`dossier.json` renders to; and that `dossier.json` is exactly what the evidence
in the folder yields when the matrix is worked out again. So a changed line in any
file, a wrong key, a missing or added file and reordered entries all fail, and so
does a dossier whose claims do not follow from its own evidence even when it is
re-signed with the right key.

What a signature cannot prove: that the recorded run happened as recorded. The
key holder vouches for that. The run's own bytes are in the folder, so anyone can
compare them with CI's copy.

A recorded check is one run of a declared check command or a guard hook, written by
conductor-kernel's `scripts/record-run.py` (format `bulletproof.recorded-run.v1`): the
command, its exit code, the SHA-256 of its output, and the code it ran on. `--check` takes
the record; its output file (the record's `output_file`, beside it) is copied with it and
must have the recorded hash and size; a hook record's decision must be what its output
says. Its verdict in the dossier is `passed` only when the record says passed, the exit
code is 0, it did not time out, it did not change the code while it ran and no hook denied
or blocked, and it ran on the build's code: by `--fingerprint` when given, else by
`--commit`; otherwise `refused`. The signer vouches that the record is what happened. A
dossier given no `--check` has no `checks` field, so dossiers made
before recorded checks existed verify unchanged. `verify --require-complete` also fails a
dossier with a refused check or a design rule without a passing run that counts,
and one whose tracker has entries without an id or requirements that share one.

`--framework LAW` copies a law's catalog into the folder and adds a table with a state for each of its entries,
worked out from the requirements that cite it (`legal_refs` in the tracker), their recorded tests and the build
controls (controls/laws.py). `verify` works it out again from that copy, and warns when the installed law differs.
A run that names no commit (a JUnit `commit` property) rests on the `--commit` given to `build`, a design rule
that names another commit or none on the `--fingerprint`; the table tells the weakest. Without `--framework` there is no `laws` field.

A requirement links to every test whose name carries the requirement id in
underscore form (`FR-2` -> `test_FR_2_...`, the conductor's convention; not
`test_FR_2_1_...`, which is FR-2.1's) or as a JavaScript title writes it, and to every
test in the Python, JavaScript or TypeScript files the tracker lists for it. Its verdict
is `proven` (every linked test passed in a run that counts, and every listed file had a
test that ran), `failing` (a linked test failed or errored) or `no_passing_run`. A test
whose JUnit suite names another commit (a `commit` property) does not count.
"""

from __future__ import annotations

import argparse
import binascii
import csv
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from xml.parsers import expat
from pathlib import Path
from typing import Any

from .buildreport import (BUILD_CONTROLS, BuildControl, BuildEvidenceError, Evidence, _read_bytes, build_id, evaluate,
                          load_evidence)
from .client.conductor import BRD_FILE, STATE_FILE
from .controls import laws as L
from .controls.laws import law_file
from .core.canonical import CanonicalError, canonical_bytes
from .core.signing import (DsseError, FileSigner, Keyring, KeyringError, Signer, b64url, b64url_decode, dsse_sign,
                           dsse_verify, kid_for)
from .core.timefmt import check_ts, utc_now

FORMAT = "bpc.proof-dossier.v1"
PAYLOAD_TYPE = "application/vnd.bpc.proof-dossier.v1+json"
MODEL_FILE = "dossier.json"
DOC_FILE = "dossier.md"
SIG_FILE = "dossier.sig.json"
STATE_COPY = "evidence/build/conductor-state.json"
BRD_COPY = "evidence/build/BRD-tracker.json"
RUNS_DIR, SCANS_DIR, ATTACH_DIR = "evidence/runs", "evidence/scans", "evidence/attachments"
CHECKS_DIR = "evidence/checks"
DESIGN_DIR = "evidence/design"
DESIGN_FORMAT = "bulletproof.design-run.v1"
SUMMARY_FORMAT = "bulletproof.design-summary.v1"  # what conductor-kernel's design gate judged; given as an attachment
# What a rule's recorded result counts as; None: its test did not run to an end, so it is evidence not seen.
_RULE_OUTCOME = {"passed": "passed", "failed": "failed", "timeout": "error", "skipped": None, "missing": None,
                 "not_started": None, "crashed": None, "ambiguous": None}
# what a test case's own `status` or `result` says, for runners that write it without a child element (GoogleTest: notrun)
_STATUS = {**dict.fromkeys(("notrun", "notexecuted", "disabled", "suppressed", "skipped", "skip", "ignored", "pending", "todo"),
                           "skipped"),
           **dict.fromkeys(("failed", "fail", "failure", "timeout", "timedout"), "failure"),
           **dict.fromkeys(("error", "errored", "crashed"), "error"),
           **dict.fromkeys(("", "passed", "pass", "success", "successful", "succeeded", "ok", "run", "completed", "executed"), None)}
# The rules and the text a dossier was made with, signed in its model. `verify` works a dossier out again and renders
# it again with ITS edition, so a later bpc still checks every word of an earlier dossier. Any change to a rule or to a
# sentence below needs a new edition, with the old behaviour kept for the old one; tests/dossier/golden/ holds a
# dossier of each and fails otherwise. 1: released up to 0.2.0, no field. 2: never released, field `matcher`.
# 6 only when it changes the outcome (_outcome), 5 only when requirements share an id, 4 only when
# references an agent proposed are shown, else 3 (assemble).
EDITION = 6
LAWS_DIR = "evidence/laws"
CONTROLS_COPY = "evidence/build/build_controls.json"  # with a law: what its build controls check
RUN_RECORD_FORMAT = "bulletproof.recorded-run.v1"
_OUTPUT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_CHECK_NAME_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")  # the recorder's rule for a check name
_STDERR_MARK = b"\n--- stderr ---\n"  # the recorder appends stderr after this line
# the recorder keeps the first 64 MiB of output and appends a one-line truncation notice
MAX_CHECK_OUTPUT_BYTES = 64 * 1024 * 1024 + 1024
IGNORED_NAMES = frozenset({".DS_Store"})  # written by a file browser that opened the folder; never signed

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_SIG_BYTES = 4 * 1024 * 1024
MAX_FILES = 1000
MAX_TESTCASES = 200_000
MAX_ROWS = 5000  # requirements, and design rules: each is compared with every other
EPOCH = "1970-01-01T00:00:00.000000Z"

VERDICTS = ("proven", "failing", "no_passing_run")
VERDICT_LABEL = {"proven": "Proven", "failing": "Failing", "no_passing_run": "No passing test"}
# "unreviewed", from edition 3, and in the summary only when there is one: everything for it passed, but a design rule's
# test changed after its first run. No record says reliably that somebody looked at such a change.
VERDICT_LABEL_3 = {**VERDICT_LABEL, "unreviewed": "Passed, test changed, review not recorded",
                   "no_passing_run": "Not proven"}  # from edition 3: some of its tests may have passed
OUTCOMES = ("failed", "error", "passed", "skipped")
_OUTCOME_RANK = {"skipped": 0, "passed": 1, "failed": 2, "error": 3}  # a test seen twice in one file keeps the higher
_OUTCOME_RANK_3 = {**_OUTCOME_RANK, "skipped": 1, "passed": 0}  # from edition 3 truly its worst: two tests can share a name

_COMMIT_RE = re.compile(r"[0-9a-f]{7,64}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SEGMENT = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}"
_PATH_RE = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT}){{0,7}}")
_DOCTYPE_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_KEY_RE = re.compile(r"-?[A-Za-z0-9_-]{43}")


class DossierError(ValueError):
    """The dossier cannot be built from what was given."""


# ---------- reading inputs ----------

def _limit_for(rel: str) -> int:
    """The size limit of one dossier file: a recorded check's output may carry the recorder's truncation notice."""
    return MAX_CHECK_OUTPUT_BYTES if rel.startswith(CHECKS_DIR + "/") else MAX_INPUT_BYTES


def _read_input(path: Path, what: str, limit: int | None = None) -> bytes:
    """A regular file, never through a symbolic link, at most MAX_INPUT_BYTES (or `limit`)."""
    limit = MAX_INPUT_BYTES if limit is None else limit
    path = Path(path)
    if path.is_symlink():
        raise DossierError(f"{what} {path} is a symbolic link; give the file itself")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        raise DossierError(f"{what} {path} is missing") from None
    except OSError as exc:
        raise DossierError(f"cannot read {what} {path}: {exc.strerror or type(exc).__name__}") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):  # before wrapping: a directory cannot be wrapped for reading
        os.close(fd)
        raise DossierError(f"{what} {path} is not a regular file")
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise DossierError(f"{what} {path} is over {limit // 1024 // 1024} MiB")
    return data


def _json_or_none(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _text(value: Any, limit: int) -> str | None:
    """Bounded, single-line text for the document; None stays None."""
    if value is None:
        return None
    if not isinstance(value, str):
        try:
            value = json.dumps(value, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            value = "(a value that cannot be shown)"
    value = " ".join(value.split())
    value = value.encode("utf-8", "replace").decode("utf-8")  # lone surrogates cannot be canonically encoded
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _name(value: str, limit: int, edition: int = EDITION) -> str:
    """A name that stands for one test or file: when _text cut or changed it, a hash keeps two such names apart."""
    text = _text(value, limit) or ""
    return text if edition < 3 or text == value else f"{text} #{_sha(value.encode('utf-8', 'replace'))[:12]}"


def _visible(text: str) -> str:
    """Characters that steer a terminal, hide, or turn the reading direction around, as [U+001B], on one line."""
    return re.sub("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]",
                  lambda m: f"[U+{ord(m[0]):04X}]", text)


def _safe_name(name: str) -> str:
    return (re.sub(r"[^A-Za-z0-9._-]", "_", name) or "file")[:100]


# ---------- recorded runs (JUnit XML) ----------

def _refuse_doctype(*_args: Any) -> None:
    raise _DoctypeFound


class _DoctypeFound(Exception):
    pass


def _has_doctype(raw: bytes) -> bool:
    """True when the document declares a DOCTYPE or an entity, in whatever encoding expat reads it in.
    A byte regex alone misses UTF-16; this pre-pass runs expat itself with handlers that stop at the first
    declaration, before anything is expanded."""
    if _DOCTYPE_RE.search(raw):
        return True
    scanner = expat.ParserCreate()
    scanner.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    scanner.StartDoctypeDeclHandler = _refuse_doctype
    scanner.EntityDeclHandler = _refuse_doctype
    try:
        scanner.Parse(raw, True)
    except _DoctypeFound:
        return True
    except expat.ExpatError:
        return False  # not well-formed: ET.fromstring reports it below
    return False


def _cases(root: ET.Element, commit: str | None) -> Iterator[tuple[ET.Element, bool, bool]]:
    """(test case, whether a commit is named for it, whether that is another commit than the build's). A `commit`
    property counts on the test or on a suite around it; what one suite names says nothing about its neighbour."""
    todo = [(root, False, False)]
    while todo:
        node, named, other = todo.pop()
        for p in node.findall("properties/property"):
            if p.get("name") == "commit":
                named = True
                other = other or not _same_commit((p.get("value") or "").strip().lower(), commit or "")
        if node.tag == "testcase":
            yield node, named, other
        todo += [(child, named, other) for child in reversed(node)]


def _same_commit(a: str, b: str) -> bool:
    return bool(_COMMIT_RE.fullmatch(a) and _COMMIT_RE.fullmatch(b)) and (a.startswith(b) or b.startswith(a))


def _of_build(code: dict[str, Any], commit: str | None, fingerprint: str | None) -> bool:
    """Whether a record's code is the build's: by the code fingerprint when the build has one, which stays the same
    when only the build's own bookkeeping is committed; else by the commit; anything when neither was given."""
    if fingerprint is not None:
        return code.get("fingerprint") == fingerprint
    return commit is None or _same_commit(str(code.get("commit")), commit)


def parse_junit(raw: bytes, name: str, commit: str | None = None, edition: int = EDITION) -> dict[str, Any]:
    """{"timestamp": str|None, "tests": {test id: outcome}, "other": {test id: outcome}} from a JUnit XML file.
    Test id: classname::name. "other" holds the tests that name another commit than the one given,
    "unnamed" counts the test cases that name none and "unnamed_ids" holds their ids."""
    if _has_doctype(raw):
        raise DossierError(f"{name}: a JUnit file with a DOCTYPE or ENTITY declaration is refused")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise DossierError(f"{name} is not a JUnit XML file: {exc}") from None
    if edition > 2:
        for el in root.iter():  # `{urn:x}testcase` is a test case
            el.tag = el.tag.rsplit("}", 1)[-1]
    if root.tag not in ("testsuites", "testsuite"):
        raise DossierError(f"{name} is not a JUnit XML file: its root element is <{_text(root.tag, 40)}>")
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    unnamed, rank = 0, _OUTCOME_RANK if edition < 3 else _OUTCOME_RANK_3
    ours: dict[str, str] = {}
    other: dict[str, str] = {}
    unnamed_ids: set[str] = set()
    for n, (case, named, elsewhere) in enumerate(_cases(root, commit)):
        if named and commit is None and edition > 2:
            raise DossierError(f"{name} names the commit it ran on; give the build's commit too (--commit)")
        unnamed += not named
        tests = other if edition > 2 and elsewhere else ours
        if n >= MAX_TESTCASES:
            raise DossierError(f"{name} has more than {MAX_TESTCASES} test cases")
        cls = case.get("classname") or ""
        cls = _path(cls) if edition > 5 else _name(cls, 300, edition)
        test = _compared(case.get("name") or "", 500, edition)
        tags = {child.tag for child in case}
        if edition > 2:
            # a word nobody knows is no pass
            tags |= {_STATUS.get(re.sub("[ _-]", "", case.get(k) or "").lower(), "skipped") for k in ("status", "result")}
        outcome = ("error" if "error" in tags else "failed" if "failure" in tags
                   else "skipped" if "skipped" in tags else "passed")
        tid = f"{cls}::{test}"
        if tid not in tests or rank[outcome] > rank[tests[tid]]:
            tests[tid] = outcome
        if not named:
            unnamed_ids.add(tid)
    return {"timestamp": _text(suite.get("timestamp"), 60) if suite is not None else None, "tests": ours,
            "other": other, "unnamed": unnamed, "unnamed_ids": unnamed_ids}


# ---------- scans ----------

def _is_gitleaks(data: Any, name: str) -> bool:
    if isinstance(data, list) and data and all(isinstance(i, dict) and "RuleID" in i for i in data):
        return True
    return data == [] and "gitleaks" in name.lower()  # a clean gitleaks run is an empty list


def summarise_scan(raw: bytes, name: str = "") -> tuple[str | None, int | None, bool | None]:
    """(tool, number of findings, completed) for the formats recognised here; (None, None, None) otherwise.
    completed is False when the scan itself reports that it did not run cleanly."""
    data = _json_or_none(raw)
    if _is_gitleaks(data, name):
        return "gitleaks", len(data), True
    if not isinstance(data, dict):
        return None, None, None
    if isinstance(data.get("runs"), list) and str(data.get("version", "")).startswith("2.1"):
        runs = [r for r in data["runs"] if isinstance(r, dict)]
        tool = None
        if runs:
            driver = runs[0].get("tool", {}).get("driver", {}) if isinstance(runs[0].get("tool"), dict) else {}
            tool = _text(driver.get("name"), 60) if isinstance(driver, dict) else None
        invocations = [i for r in runs if isinstance(r.get("invocations"), list) for i in r["invocations"]]
        ok = not any(isinstance(i, dict) and i.get("executionSuccessful") is False for i in invocations)
        return tool or "sarif", sum(len(r["results"]) for r in runs if isinstance(r.get("results"), list)), ok
    if "SchemaVersion" in data and "Results" in data:
        results = data["Results"] if isinstance(data["Results"], list) else []
        count = 0
        for res in results:
            if isinstance(res, dict):
                for kind in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                    if isinstance(res.get(kind), list):
                        count += len(res[kind])
        return "trivy", count, True
    if isinstance(data.get("results"), list) and ("errors" in data or "version" in data):
        errors = data.get("errors") if isinstance(data.get("errors"), list) else []
        return "semgrep", len(data["results"]), not errors
    return None, None, None


def _gitleaks_findings(data: Any, name: str) -> list[tuple[str, str, bool]] | None:
    """(secret, match, names a person) per finding when data is gitleaks output, JSON or SARIF; else None."""
    if _is_gitleaks(data, name):
        return [(str(f.get("Secret", "")), str(f.get("Match") or ""), bool(f.get("Author") or f.get("Email")))
                for f in data]
    if not (isinstance(data, dict) and isinstance(data.get("runs"), list)):
        return None
    out, seen = [], False
    for run in data["runs"]:
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run, dict) and isinstance(run.get("tool"), dict) else {}
        if not (isinstance(driver, dict) and str(driver.get("name", "")).lower() == "gitleaks"):
            continue
        seen = True
        for res in run.get("results") if isinstance(run.get("results"), list) else []:
            if not isinstance(res, dict):
                continue
            snippets = []
            for loc in res.get("locations") if isinstance(res.get("locations"), list) else []:
                phys = loc.get("physicalLocation") if isinstance(loc, dict) else None
                region = phys.get("region") if isinstance(phys, dict) else None
                snippet = region.get("snippet") if isinstance(region, dict) else None
                text = snippet.get("text") if isinstance(snippet, dict) else snippet
                snippets.append("" if text is None else text if isinstance(text, str) else json.dumps(text))
            pf = res.get("partialFingerprints") if isinstance(res.get("partialFingerprints"), dict) else {}
            for text in snippets or [""]:
                out.append(("REDACTED" if "REDACTED" in text else text, text, bool(pf.get("author") or pf.get("email"))))
    return out if seen else None


_GITLEAKS_CSV_HEADER = "RuleID,Commit,File,SymlinkFile,Secret,Match"
_GITLEAKS_JUNIT_RE = re.compile(rb"<testsuite\b[^>]*\bname=[\"']gitleaks[\"']")


def _gitleaks_csv(raw: bytes) -> list[tuple[str, str, bool]] | None:
    text = raw.decode("utf-8", "replace").lstrip("\ufeff")
    if not text.startswith(_GITLEAKS_CSV_HEADER):
        return None
    return [(row.get("Secret") or "", row.get("Match") or "", bool(row.get("Author") or row.get("Email")))
            for row in csv.DictReader(io.StringIO(text))]


def run_problem(raw: bytes, name: str) -> str | None:
    """A refusal for a --run file that is gitleaks' JUnit report, which carries what it found, not a test run."""
    if _GITLEAKS_JUNIT_RE.search(raw[:65536]):
        return f"{name}: this is gitleaks output, not a test run; give it to --scan as JSON or SARIF with --redact"
    return None


def scan_problems(raw: bytes, name: str) -> tuple[str | None, str | None]:
    """(refusal, note) for a file before it goes into a folder meant to be shared, as a scan or an attachment.
    gitleaks without --redact writes every secret it found (JSON Secret and Match, SARIF snippet): refused.
    Its findings carry commit authors' names and emails: noted, so whoever shares the dossier knows."""
    findings = _gitleaks_findings(_json_or_none(raw), name)
    if findings is None:
        findings = _gitleaks_csv(raw)
    if not findings:
        return None, None
    raw_secrets = sum(1 for secret, match, _ in findings
                      if secret not in ("", "REDACTED") or (match and "REDACTED" not in match))
    if raw_secrets:
        return (f"{name}: {raw_secrets} gitleaks findings hold the secret itself; re-run gitleaks with --redact "
                "so the dossier never carries a secret"), None
    people = sum(1 for *_, person in findings if person)
    note = f"{name}: {people} gitleaks findings name the commit's author and email" if people else None
    return None, note


def shared_refusal(raw: bytes, name: str, given: str, scan: bool) -> str | None:
    """Why `build` does not copy this file, else None. `given` is its own name, which the copy may cut.

    It reads the text in any encoding JSON may have, with or without a byte-order mark, and JSON Lines line by line.
    The matrix does not, and must not: `verify` works it out again as the bpc that made the dossier did. So a report
    whose count or author note the matrix would miss is refused here."""
    given, encoding = given.lower(), json.detect_encoding(raw)
    text = raw.decode(encoding, "replace")
    plain = text.encode("utf-8", "replace")
    refusal, note = scan_problems(plain, name)
    if refusal:
        return refusal
    if note != scan_problems(raw, name)[1] or (scan and summarise_scan(plain, name) != summarise_scan(raw, name)):
        return (f"{name}: the dossier could not count what this report found or say that it names people; write it "
                "again as UTF-8 without a byte-order mark")
    by_line = given.endswith((".jsonl", ".ndjson"))
    if not by_line and not (scan and (given.endswith((".json", ".sarif")) or re.match(r"\s*(?:\[\s*)?\{\s*\"", text))):
        return None
    if not by_line and not text.strip():
        return f"{name}: this scan is empty, so it shows nothing; write the report again"
    unreadable = ("this scan looks like JSON but cannot be read, so nobody can tell whether it holds a secret; write the "
                  "report again (one JSON value per line needs the ending .jsonl)")
    if scan:
        try:
            strict = raw.decode(encoding, "surrogatepass")
            if not by_line:
                json.loads(strict)
        except (ValueError, RecursionError):
            return f"{name}: {unreadable}"
    for n, line in enumerate(text.split("\n") if by_line else [], 1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            one = json.dumps([data] if isinstance(data, dict) and "RuleID" in data else data).encode()
        except (ValueError, RecursionError):
            if scan:
                return f"{name}, line {n}: {unreadable}"
            continue
        refusal, note = scan_problems(one, f"{name}, line {n}")
        if refusal or note:
            return refusal or f"{note}, which the dossier could not say; give the report as one JSON file"
    return None


# ---------- the matrix ----------

def _edition(model: dict[str, Any]) -> Any:
    return model.get("edition", model.get("matcher", 1))


def _token_re(req_id: str, edition: int = EDITION) -> re.Pattern[str] | None:
    """The pattern a test name must contain to name this requirement, or None when the id is too plain to
    name anything (it needs a letter and a digit: `FR-1`, not `test` or `1`). Edition 2 also reads the id as a
    JavaScript test title writes it (`links > FR-1: rejects`)."""
    token = re.sub(r"[^A-Za-z0-9]", "_", req_id)
    if not (re.search(r"[A-Za-z]", token) and re.search(r"[0-9]", token)):
        return None
    if edition == 1:
        return re.compile(rf"(?:^|_){re.escape(token)}(?=_|\[|$)")
    if edition > 2:  # as the tracker writes it, or with - _ . in place of its separators
        body = "".join(c if re.match("[A-Za-z0-9]", c) else rf"[-_.{re.escape(c)}]" for c in req_id)
        return re.compile(rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])")
    return re.compile(rf"(?<![A-Za-z0-9]){token.replace('_', '[-_.]')}(?![A-Za-z0-9])")


def _title(test: str, edition: int) -> str:
    """The part of a test's name that can name a requirement: not a pytest parameter's value."""
    if edition > 2:  # `check_x[value]`, and a subtest's `test_x [value]` or `test_x (key='value')`
        return re.sub(r"^(?:(\w+)\[|(test_\w*) [\[(]).*", r"\1\2", test, flags=re.DOTALL)
    return re.sub(r"^(test\w*)\[.*", r"\1", test, flags=re.DOTALL) if edition > 1 else test


def _module(test_file: str, edition: int = EDITION) -> str | None:
    """The JUnit classname a listed test file's tests carry: the dotted module for Python, the file's own path
    for JavaScript and TypeScript (as vitest writes it). None when it has none."""
    if not isinstance(test_file, str):
        return None
    while test_file.startswith("./"):
        test_file = test_file[2:]
    if edition > 1 and re.search(r"\.[cm]?[jt]sx?$", test_file):
        return test_file
    if not test_file.endswith(".py"):
        return None
    return test_file[:-3].strip("/").replace("/", ".") or None


def _in_module(cls: str, module: str, edition: int = EDITION) -> bool:
    if edition > 2 and re.search(r"\.[cm]?[jt]sx?$", module):  # a path, not a dotted module
        return _path(cls, edition) == module
    return cls == module or cls.startswith(module + ".")


def _path(value: str, edition: int = EDITION) -> str:
    """The name of a test or its file as compared with others, whichever record gives it: without a leading ./, however
    often it stands there (earlier editions took off one). Nothing else is taken for the same name, so .//a keeps its ./"""
    return re.sub(r"^(\./)+(?!/)", "", value) if edition > 5 else value.removeprefix("./")


def _unclear(path: str) -> bool:
    """Whether a path would have to be resolved to say which file it names (a//b, a/./b, a/../b, a\\b)."""
    first, *rest = path.split("/")
    return "\\" in path or first in (".", "..") or any(part in ("", ".", "..") for part in rest)


def _last(path: str) -> str:
    return re.split(r"[/\\]", path)[-1]


def _place(rule: dict[str, Any], edition: int = EDITION) -> tuple[str, str]:
    """The file and the test a design rule names, as compared with other records. A title that only looks like a path
    (`./utils > parses`) stays as it is."""
    file, test = _path(rule["file"], edition), _path(rule["test"])
    return file, test if edition > 5 and test.startswith(file + "::") else rule["test"]


def _compared(name: str, limit: int, edition: int) -> str:
    """A name to compare by: whole from edition 6, which shortens it only where the model shows it (_show_names)."""
    return name if edition > 5 else _name(name, limit, edition)


def _show_names(rows: list[dict[str, Any]], design_runs: list[tuple[str, dict[str, Any]]]) -> None:
    for row in rows:
        for link in row["tests"]:
            link["test"] = _name(link["test"], 800)
        row["unsettled_rule_tests"] = [_name(t, 800) for t in row["unsettled_rule_tests"]]
    for _, run in design_runs:
        for rule in run["rules"]:
            rule["file"], rule["test"] = _name(rule["file"], 200), _name(rule["test"], 300)


def _rule_test(rule: dict[str, Any], edition: int = EDITION) -> str:
    """The id of a design rule's test: file::test, or the test alone when it is a whole pytest node id."""
    if edition > 2 and rule["test"].startswith(rule["file"] + "::"):
        return rule["test"]
    return f"{rule['file']}::{rule['test']}"


def _changed_in_junit(tests: dict[str, str], marked: list[dict[str, Any]], edition: int = EDITION) -> dict[str, bool]:
    """The passed JUnit tests that are the changed test of a design rule, each with whether the change is all that speaks
    against it. Runners write one test in many ways: the titles are compared from their end, and a file or class keeps a
    test out only where JUnit names one and it is another. A path that is not clear keeps none out from edition 6."""
    def plain(text: str) -> str:
        return " " + " ".join(re.sub(r">|::", " ", text).split())

    def path(text: str) -> list[str]:
        return text.replace("\\", "/").split("/")

    def ends_alike(a: list[str], b: list[str]) -> bool:
        n = min(len(a), len(b))
        return n > 0 and a[-n:] == b[-n:]

    def python_place(cls: str, module: list[str], scopes: list[str]) -> bool:
        parts = [x for x in cls.split(".") if x]
        if not parts or len(parts) == 1 and parts[0][0].isupper():  # no module, or a class alone
            return not scopes or not parts or parts[-1] == scopes[-1]
        return any(ends_alike(parts[:n], module) for n in range(1, len(parts) + 1)) and (not scopes or parts[-1] == scopes[-1])

    def script_place(cls: str, file: list[str]) -> bool:
        stem, _, ending = file[-1].rpartition(".")
        if ending == "java":
            return not cls or cls.rpartition(".")[2].partition("$")[0] == stem
        script = r"[cm]?[jt]sx?"
        named = re.search(rf"\.{script}$" if re.fullmatch(script, ending) else re.escape("." + ending) + "$", cls)
        # A title or a describe block can end like a file too, so only what looks like a file of tests is one.
        tests_file = re.search(r"^\S*[._-](test|spec)\.\w+$|^(\S*[/\\])?(__tests__|tests?|specs?|e2e)[/\\]\S*$", cls)
        return not (named and tests_file) or ends_alike(path(cls), file)

    def doubtful(rule: dict[str, Any]) -> bool:
        return edition > 5 and _unclear(rule["file"])

    python: dict[str, list[tuple[dict[str, Any], list[str], list[str]]]] = {}
    others: dict[str, list[tuple[dict[str, Any], str, list[str]]]] = {}  # by the last word, which two alike titles share
    for rule in marked:
        name, file = rule["test"].removeprefix(rule["file"] + "::"), path(rule["file"])
        if rule["file"].endswith(".py"):
            *scopes, last = re.split(r"::|\.", name.partition("[")[0])
            python.setdefault(last, []).append((rule, [*file[:-1], file[-1][:-3]], scopes))
        else:
            title = plain(name)
            others.setdefault(title.rpartition(" ")[2], []).append((rule, title, file))
    found = {}
    for tid, outcome in tests.items():
        if outcome != "passed":
            continue
        cls, name = tid.split("::", 1)
        hits = [r for r, module, scopes in python.get(name.partition("[")[0], ())
                if doubtful(r) or python_place(cls, module, scopes)]
        if others:
            title = plain(name)
            hits += [r for r, rule_title, file in others.get(title.rpartition(" ")[2], ())
                     if (title.endswith(rule_title) or rule_title.endswith(title))
                     and (doubtful(r) or edition > 5 and _unclear(cls) or script_place(cls, file))]
        if hits:
            found[tid] = all(r.get("unreviewed", False) for r in hits)
    return found


def _requirement_row(req: dict[str, Any], runs: list[tuple[str, dict[str, str]]],
                     tracker_ids: tuple[str, ...] = (), edition: int = EDITION,
                     designs: list[tuple[str, dict[str, Any]]] = (),
                     others: list[tuple[str, dict[str, str]]] = (),
                     changed_tests: dict[str, dict[str, bool]] | None = None) -> dict[str, Any]:
    rid = _text(req.get("id"), 80) or ""
    pattern = _token_re(rid, edition)
    # A test named after a longer tracker id that extends this one (`test_FR_1_2_login` when FR-1.2 is in the
    # tracker) belongs to that requirement only. Without such an id, `test_FR_3_2fa_required` is FR-3's.
    token = re.sub(r"[^A-Za-z0-9]", "_", rid)
    longer = [p for p in (_token_re(t, edition) for t in tracker_ids
                          if (re.sub(r"[^A-Za-z0-9]", "_", t).startswith(token + "_") if edition < 3 else
                              t != rid and f"_{token}_" in "_" + re.sub(r"[^A-Za-z0-9]", "_", t) + "_")) if p is not None]

    def names_it(title: str) -> bool:
        if not pattern.search(title):
            return False
        if edition > 2:  # what is left without the longer ids; a title can name both
            for p in longer:
                title = p.sub(" ", title)
            return bool(pattern.search(title))
        return bool(pattern.search(title)) and not any(p.search(title) for p in longer)

    files = req.get("test_files") if isinstance(req.get("test_files"), list) else []
    listed = sorted({f for f in files if isinstance(f, str) and f})
    modules = {m for m in (_module(f, edition) for f in listed if edition < 6 or not _unclear(_path(f))) if m}
    # A listed file none of whose tests ran in any recorded run (not found, not Python, or all skipped) is
    # evidence the dossier cannot see; the requirement is then never proven, whatever else passed.
    # A design rule for this requirement: its test's green run is a link, and its file counts as seen.
    # A rule whose test did not pass, or that has only its red run, keeps the requirement unproven.
    rule_links, rule_files, rule_unseen, changed = [], set(), [], {}
    names = {_path(f, edition) for f in listed}
    for path, run in designs:
        for rule in run["rules"] if run["run"] == "green" or edition > 2 else ():
            if rid not in rule["requirements"] and not (edition > 2 and run["run"] == "green" and rule["file"] in names):
                continue
            tid = _rule_test(rule, edition)
            if rule["outcome"] is None or run["run"] == "red":
                rule_unseen.append(tid)
                if run["run"] == "green":  # only the change of its test speaks against it, in every green run that has it
                    changed[tid] = changed.get(tid, True) and rule.get("unreviewed", False)
                if rule.get("unreviewed"):
                    rule_links.append({"run": path, "test": tid, "outcome": "passed_but_test_changed",
                                       "basis": "rule" if rid in rule["requirements"] else "test_file"})
                    rule_files.add(rule["file"])
            else:
                rule_links.append({"run": path, "test": tid, "outcome": rule["outcome"],
                                   "basis": "rule" if edition < 3 or rid in rule["requirements"] else "test_file"})
                rule_files.add(rule["file"])

    def seen(file: str) -> bool:
        if _path(file, edition) in rule_files:
            return True
        m = _module(file, edition)
        return bool(m) and any(_in_module(tid.split("::", 1)[0], m, edition) and outcome != "skipped"
                               for _, tests in runs for tid, outcome in tests.items())

    # What did not pass in a path that is not clear may be in a listed file of that name, so that file does not count as seen.
    doubt: set[str] = set()
    if edition > 5 and listed:
        doubt = {_last(r["file"]) for _, run in designs if run["run"] == "green" for r in run["rules"]
                 if r["outcome"] != "passed" and _unclear(r["file"])}
        doubt |= {_last(cls) for _, tests in runs for tid, outcome in tests.items() if outcome in ("failed", "error")
                  if _unclear(cls := tid.split("::", 1)[0])}
    unseen = [_text(f, 200) for f in listed
              if edition > 5 and (_unclear(_path(f)) or _last(f) in doubt) or not seen(f)]
    ran = {link["test"] for link in rule_links if link["outcome"] == "passed"} if edition > 2 else set()
    unsettled = sorted(set(rule_unseen) - ran)
    if edition < 3:
        unseen, unsettled = unseen + unsettled, []
    links = rule_links
    # Both sets count: a test that names the requirement, and every test in a file the tracker lists for it.
    # A failure in either makes the requirement failing; a passing named test cannot hide a failing listed one.
    for path, tests in [*runs, *others]:
        for tid, outcome in tests.items():
            cls, test = tid.split("::", 1)
            basis = "named" if pattern is not None and names_it(_title(test, edition)) else \
                "test_file" if any(_in_module(cls, m, edition) for m in modules) else None
            if basis is None:
                continue
            only = (changed_tests or {}).get(path, {}).get(tid) if outcome == "passed" else None
            if only is not None:  # a changed test proves nothing here either
                outcome, changed[tid] = "passed_but_test_changed", changed.get(tid, True) and only
            links.append({"run": path, "test": tid, "outcome": outcome, "basis": basis})
    links.sort(key=lambda link: (link["run"], link["test"]))
    outcomes = {link["outcome"] for link in links}
    # A rule's test and a JUnit test are never taken for the same one, even under one name.
    which = (lambda link: (edition > 2 and link["run"].startswith(DESIGN_DIR + "/"), link["test"]))
    passed = {which(link) for link in links if link["outcome"] == "passed"}
    # every linked test passed in some run of this commit; before edition 3 one of them was enough
    enough = passed and (edition < 3 or passed == {which(link) for link in links})
    verdict = "failing" if outcomes & {"failed", "error"} else "proven" if enough and not unseen and not unsettled else "no_passing_run"
    waiting = {t for t, only in changed.items() if only}
    if verdict == "no_passing_run" and links and waiting and not unseen and set(unsettled) <= waiting and all(
            which(link) in passed or link["test"] in waiting and link["outcome"] == "passed_but_test_changed" for link in links):
        verdict = "unreviewed"
    return {
        "id": rid,
        "description": _text(req.get("description"), 300) or "",
        "tracker_status": _text(req.get("status"), 40),
        "priority": _text(req.get("priority"), 40),
        "tests": links,
        "unseen_test_files": unseen,
        **({"unsettled_rule_tests": unsettled} if edition > 2 else {}),
        "verdict": verdict,
    }


def parse_design(raw: bytes, path: str, commit: str | None = None, fingerprint: str | None = None,
                 edition: int = EDITION) -> dict[str, Any]:
    """One recorded run of the design rules' tests (conductor-kernel `record-run.py design --red | --green`)."""
    rec = _json_or_none(raw)
    if not isinstance(rec, dict) or rec.get("format") != DESIGN_FORMAT or rec.get("run") not in ("red", "green") \
            or not isinstance(rec.get("rules"), dict) or not isinstance(rec.get("code_changed_during_run"), bool):
        raise DossierError(f"{path}: not a {DESIGN_FORMAT} record")
    if edition > 2 and len(rec["rules"]) > MAX_ROWS:
        raise DossierError(f"{path} has more than {MAX_ROWS} design rules")
    rules = []
    results = {r.get("result") for r in rec["rules"].values() if isinstance(r, dict) and isinstance(r.get("result"), str)}
    explained = bool(results & {"failed", "timeout"})
    for rid, r in sorted(rec["rules"].items()):
        if not (isinstance(r, dict) and all(isinstance(r.get(k), str) and r[k] for k in ("kind", "rule", "file", "test"))
                and isinstance(r.get("requirements"), list) and all(isinstance(q, str) for q in r["requirements"])
                and isinstance(r.get("result"), str) and r["result"] in _RULE_OUTCOME
                and r.get("test_changed_after_red", False) in (True, False)
                and isinstance(r.get("test_changed_after_red", False), bool)
                and (edition < 3 or isinstance(r.get("command_changed_after_red", False), bool))):
            raise DossierError(f"{path}: rule {_text(rid, 80)} is not a recorded rule")
        code = r.get("code") if isinstance(r.get("code"), dict) else {}
        # Not counted as a pass: a run that changed the code it ran on, one of other code than the build's, and a test
        # or command that changed after its red run, until a person looked at it. One process can run all rules, so an
        # exit code above 0 speaks against a passed rule unless a failed rule explains it; a killed one always does.
        other = edition > 2 and rec["run"] == "green" and not _of_build(code, commit, fingerprint)
        exit_code = r.get("exit_code")
        ended_badly = edition > 2 and not (type(exit_code) is int and (exit_code == 0 or explained and 0 < exit_code < 126))
        command_changed = edition > 2 and r.get("command_changed_after_red") is True
        void = rec["code_changed_during_run"] or other or ended_badly or command_changed
        test_changed = edition > 2 and r.get("test_changed_after_red") is True
        met = r.get("already_met")
        file, test = _place(r, edition)
        rules.append({
            "id": _text(rid, 80), "kind": _text(r["kind"], 40), "rule": _text(r["rule"], 300),
            "requirements": [_text(q, 80) for q in r["requirements"]],
            "file": _compared(file, 200, edition), "test": _compared(test, 300, edition), "result": r["result"],
            "outcome": None if (void or test_changed) and r["result"] == "passed" else _RULE_OUTCOME[r["result"]],
            "already_met": met is True if edition < 3 else _text(met, 200) if isinstance(met, str) else None,
            "test_changed_after_red": r.get("test_changed_after_red") is True,
            "output_sha256": _text(r.get("output_sha256"), 64), "commit": _text(code.get("commit"), 64),
            "fingerprint": _text(code.get("fingerprint"), 80), **({"other_code": other,
                "exit_code": exit_code if type(exit_code) is int else None, "ended_badly": ended_badly,
                "command_changed_after_red": command_changed, "started_at": _text(r.get("started_at"), 40),
                "test_sha256": _text(r.get("test_sha256"), 64)} if edition > 2 else {}),
            **({"unreviewed": True} if rec["run"] == "green" and test_changed and not void and r["result"] == "passed" else {})})
    revised = rec.get("revised") if edition > 2 and isinstance(rec.get("revised"), dict) else {}
    return {"run": rec["run"], "code_changed_during_run": rec["code_changed_during_run"], "rules": rules,
            **({"revised": [f"{_text(v.get('id'), 80)} ({_text(v.get('change'), 20)})" for _, v in sorted(revised.items())
                            if isinstance(v, dict)]} if edition > 2 else {})}


DROP_FIELDS = ("finding", "severity", "question", "words", "at")


def _dropped(attachments: list[tuple[str, bytes]]) -> list[dict[str, Any]] | None:
    """The findings the operator dropped, as the design gate's summary records them. None: no such summary was given.
    A file that is meant to be one, by its name or by the format it names, is read in full or refused."""
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(dict(pairs)) != len(pairs):
            raise ValueError("a key stands there twice")
        return dict(pairs)

    found: list[dict[str, Any]] | None = None
    seen: set[str] = set()
    for path, raw in attachments:
        rec = _json_or_none(raw)
        kind = SUMMARY_FORMAT.rpartition(".")[0]
        named = isinstance(rec, dict) and rec.get("format") == SUMMARY_FORMAT
        if rec is None:  # not readable as JSON, perhaps cut off or in another encoding
            text = raw.replace(b"\0", b"").lstrip(b"\xef\xbb\xbf\xff\xfe \t\r\n")
            looks = text.startswith(b"{") and kind.encode() in text
        else:
            looks = isinstance(rec, dict) and (str(rec.get("format")).startswith(kind) or "dropped_by_operator" in rec)
        if not (looks or re.fullmatch(r"(?:\d+-)?design-summary\.json", path.rpartition("/")[2])):
            continue
        try:
            rows = json.loads(raw.decode("utf-8"), object_pairs_hook=once)["dropped_by_operator"] if named else None
        except (ValueError, KeyError, RecursionError):
            rows = None
        if not isinstance(rows, list) or len(rows) > MAX_ROWS or not all(
                isinstance(d, dict) and isinstance(d.get("finding"), str) and d["finding"].strip() for d in rows):
            raise DossierError(f"{path}: its name or content says it is the design gate's summary, but the findings the operator "
                               f"dropped cannot be read as {SUMMARY_FORMAT}")
        found = found or []
        for d in rows:
            whole = json.dumps([d.get(k) for k in DROP_FIELDS], sort_keys=True)
            if whole not in seen:
                seen.add(whole)
                found.append({**{k: _text(d.get(k), 1000) for k in DROP_FIELDS}, "path": path})
    return found


def _pair_runs(designs: list[tuple[str, dict[str, Any]]]) -> None:
    """Hold all recorded runs of one test against each other, in whatever order and under whatever rule they came. A
    red run shows the test failing first only when it is older and of other code. A green one counts only for the test
    file of the red run, and what one green run says of a changed test or command holds for the others."""
    tests: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for _, run in designs:
        for r in run["rules"]:
            tests.setdefault(_rule_test(r), {"red": [], "green": []})[run["run"]].append(r)
    for runs in tests.values():
        reds, greens = runs["red"], runs["green"]
        unknown = any(not r["test_sha256"] for r in reds)
        for green in greens:
            for red in reds:
                if red["result"] == "failed" and green["fingerprint"] and green["fingerprint"] == red["fingerprint"]:
                    red["red_was"], green["contradicted"] = "on the same code", True
            if reds and (unknown or any(r["test_sha256"] != green["test_sha256"] for r in reds)):
                green["test_changed_after_red"] = True
        marks = [k for k in ("test_changed_after_red", "command_changed_after_red") if any(g[k] for g in greens)]
        for green in greens:
            green.update(dict.fromkeys(marks, True))
            counts = green["outcome"] == "passed" or green.pop("unreviewed", False)
            if counts and (green["test_changed_after_red"] or green["command_changed_after_red"] or green.get("contradicted")):
                green["outcome"] = None
                if green["test_sha256"] and not unknown and not green["command_changed_after_red"] and not green.get("contradicted"):
                    green["unreviewed"] = True
        for red in reds:
            if greens and "red_was" not in red and not (red["started_at"] and any(
                    red["started_at"] < (g["started_at"] or "") for g in greens)):
                red["red_was"] = "not before"


def _one_code(codes: list[dict[str, Any]], commit: str | None) -> list[str]:
    """Without the build's fingerprint: a note on what the records that count were held to. Refused when they ran on
    different code: with changes that were not committed, two runs can name one commit and differ."""
    named = {c["fingerprint"] or c["commit"] for c in codes}
    if len(named) > 1:
        raise DossierError("the recorded checks and design rules ran on different code" + (
            f", although they name commit {commit}: give the released code's fingerprint (--fingerprint)" if commit else
            "; give the build's commit (--commit)"))
    if commit:
        return ["The recorded checks and design rules are held to the commit they name; changes that were not committed then "
                "do not show"]
    where = codes[0]["commit"] or codes[0]["fingerprint"] or "code they do not name"
    return [f"The build's commit was not given; the recorded checks and design rules ran on {where}"]


def _signoff(state: dict[str, Any]) -> dict[str, Any]:
    gates = state.get("verification_status")
    rows = []
    if isinstance(gates, dict):
        rows = [{"gate": _text(k, 80), "verdict": _text(gates[k], 200)} for k in sorted(gates) if isinstance(k, str)]
    rc = state.get("release_candidate")
    release = None
    if isinstance(rc, dict):
        missing = rc.get("missing") if isinstance(rc.get("missing"), list) else []
        release = {"status": _text(rc.get("status"), 40), "candidate_tag": _text(rc.get("candidate_tag"), 80),
                   "missing": [_text(m, 120) for m in missing[:20]]}
    return {"gates": rows, "release_candidate": release}


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _hook_decision_of(output_raw: bytes, exit_code: Any) -> str | None:
    """What a Claude Code hook's own output says, read as the recorder reads it: 'block' for exit 2, 'deny' for a
    PreToolUse deny, 'block' for a {"decision": "block"}, else None."""
    if exit_code == 2:
        return "block"
    stdout = output_raw.split(_STDERR_MARK, 1)[0]
    try:
        data = json.loads(stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
        return "deny"
    return "block" if data.get("decision") == "block" else None


def check_entry(path: str, raw: bytes, output_path: str | None, output_raw: bytes | None,
                of_build: Callable[[dict[str, Any]], bool] | None = None) -> dict[str, Any]:
    """The dossier's row for one recorded check run, with its output or (None) the record alone. Raises
    DossierError when the record cannot be cited."""
    rec = _json_or_none(raw)
    if not isinstance(rec, dict) or rec.get("format") != RUN_RECORD_FORMAT:
        raise DossierError(f"{path}: not a {RUN_RECORD_FORMAT} record")
    name, kind, out_name = rec.get("check"), rec.get("kind"), rec.get("output_file")
    if not (isinstance(name, str) and _CHECK_NAME_RE.fullmatch(name)):
        raise DossierError(f"{path}: the record names no check (check)")
    if kind not in ("command", "hook"):
        raise DossierError(f"{path}: the record's kind is not command or hook")
    m = re.match(rf"^{re.escape(CHECKS_DIR)}/\d{{2,}}-", path)
    if not (m and isinstance(out_name, str) and _OUTPUT_NAME_RE.fullmatch(out_name)
            and output_path in (None, m.group(0) + _safe_name(out_name))):
        raise DossierError(f"{path}: its output is not the file the record names (output_file)")
    argv, exit_code, timed_out = rec.get("argv"), rec.get("exit_code"), rec.get("timed_out")
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
        raise DossierError(f"{path}: the record names no command (argv)")
    if not (exit_code is None or (isinstance(exit_code, int) and not isinstance(exit_code, bool))) or \
            not isinstance(timed_out, bool) or not isinstance(rec.get("code_changed_during_run"), bool):
        raise DossierError(f"{path}: the record's exit_code or timed_out is not a recorded value")
    size = rec.get("output_bytes")
    if output_raw is None:
        if kind == "hook":
            raise DossierError(f"{path}: a hook record needs its output, which shows what the hook decided")
        if not (isinstance(rec.get("output_sha256"), str) and _SHA256_RE.fullmatch(rec["output_sha256"])):
            raise DossierError(f"{path}: the record gives no SHA-256 of its output")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise DossierError(f"{path}: the record gives no size of its output")
    elif rec.get("output_sha256") != _sha(output_raw) or not isinstance(size, int) or isinstance(size, bool) \
            or size != len(output_raw):
        raise DossierError(f"{path}: its output {output_path} does not have the SHA-256 and size the record gives")
    decision = rec.get("hook_decision")
    truncated = output_raw is not None and output_raw.endswith(b"[record-run: output truncated at 64 MiB]\n")
    if kind == "hook":
        if "hook_decision" not in rec or decision not in (None, "deny", "block"):
            raise DossierError(f"{path}: a hook record without a hook_decision of null, deny or block")
        # a refusal whose output was cut is still a refusal; a cut output never makes a pass
        if decision != _hook_decision_of(output_raw, exit_code) and not (truncated and decision is not None):
            raise DossierError(f"{path}: the record's hook_decision is not what the hook's recorded output says")
    elif decision is not None:
        raise DossierError(f"{path}: a command record with a hook_decision")
    passed = rec.get("verdict") == "passed" and exit_code == 0 and timed_out is False and decision is None \
        and rec.get("code_changed_during_run") is False and not (kind == "hook" and truncated)
    # a hook whose output was cut cannot show it allowed: its decision is unknown, so it is not a pass
    code = rec.get("code") if isinstance(rec.get("code"), dict) else {}
    other = {} if of_build is None else {"other_code": not of_build(code)}  # a pass of other code is none of this build
    passed = passed and not other.get("other_code")
    return {
        **other,
        "path": path,
        "sha256": _sha(raw),
        "output_path": output_path,
        "output_sha256": rec["output_sha256"],
        "check": name,
        "kind": kind,
        "declared": rec.get("declared") is True,
        "command": _text(shlex.join(argv), 200),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "hook_decision": _text(decision, 20),
        "verdict": "passed" if passed else "refused",
        "finished_at": _text(rec.get("finished_at"), 40),
        "commit": _text(code.get("commit"), 64),
        "fingerprint": _text(code.get("fingerprint"), 80),
    }


def _has_proposed(reqs: Any) -> bool:
    return isinstance(reqs, list) and any(isinstance(r, dict) and isinstance(r.get("legal_refs"), list)
                                          and isinstance(r.get("legal_refs_proposed"), list) and bool(L.proposed(r))
                                          for r in reqs)


def law_section(path: str, raw: bytes, *, state: dict[str, Any], reqs: list[Any], rows: list[dict[str, Any]],
                ties: dict[tuple[str, str], str], commit: str | None, controls_raw: bytes | None,
                edition: int = EDITION) -> dict[str, Any]:
    """One law's entries against this build. Raises DossierError for a bad law file or a reference to no entry."""
    m = re.fullmatch(rf"{LAWS_DIR}/\d{{2,}}-(.+)\.json", path)
    if not m:
        raise DossierError(f"{path} is not a law's place in a dossier")
    listed = [r for r in reqs if isinstance(r, dict)]
    try:
        law = L.parse_law(raw, m.group(1), installed_file=False)
        # `build` checked the rest; a reader may not have those laws. Before edition 4 nothing read the marks
        L.check_refs(listed, [law], only=law.id, marks=edition > 3)
    except L.LawError as exc:
        raise DossierError(str(exc)) from None

    def tie(tests: list[dict[str, Any]]) -> str:
        """How a proven requirement's tests are tied to the release."""
        order, best = list(L.TIES), {}
        for t in tests:  # for each test the strongest tie among the runs it passed in; of those, the weakest
            key = (t["run"].startswith(DESIGN_DIR + "/"), t["test"])  # a rule's test is not a JUnit test of its name
            if t["outcome"] == "passed":
                n = order.index(ties.get((t["run"], t["test"]), "run"))
                best[key] = min(n, best.get(key, n))
        return "none" if commit is None else order[max(best.values())]

    cited = []
    with_id = [r for r in listed if isinstance(r.get("id"), str) and r["id"]]
    for req, row in zip(with_id, rows, strict=True):
        if not req.get("legal_refs"):
            continue
        shown = {"id": row["id"], "verdict": row["verdict"], **({"proposed": L.proposed(req)} if edition > 3 else {})}
        if row["verdict"] == "proven":
            shown["commit"] = tie(row["tests"])
        cited.append((req["legal_refs"], shown, shown.get("commit") in ("run", "code", "stated")))
    try:  # by the folder's own definitions: a later bpc may have other controls
        named = {c for e in law.entries for c in e.controls}
        defs = tuple(BuildControl(c["id"], "", "", c["check"], ()) for c in json.loads(controls_raw or b"")["controls"]
                     if c["id"] in named)
        controls = {r.control.id: r.status for r in evaluate(Evidence(Path(), state, {"requirements": reqs}, None),
                                                             defs)} if defs else {}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise DossierError(f"{CONTROLS_COPY} does not define the build's controls ({type(exc).__name__})") from None
    return {"path": path, "sha256": _sha(raw), **L.judge(law, cited, controls)}


def _ids(reqs: list[Any]) -> list[str]:
    """The id each row of the matrix has, in the tracker's order; an entry without an id has no row."""
    return [_text(r["id"], 80) or "" for r in reqs if isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"]]


def _repeated(reqs: Any) -> dict[str, int]:
    return {rid: n for rid, n in Counter(_ids(reqs) if isinstance(reqs, list) else []).items() if n > 1}


def _design_runs(designs: list[tuple[str, bytes]], commit: str | None, fingerprint: str | None,
                 edition: int) -> list[tuple[str, dict[str, Any]]]:
    runs = [(path, parse_design(raw, path, commit, fingerprint, edition)) for path, raw in designs]
    if edition > 2:
        _pair_runs(runs)
    return runs


def _open_rules(model: dict[str, Any], evidence: dict[str, Any]) -> list[tuple[str, str]]:
    """The design rules with no passing run that counts, by the names in the records: the model shows them shortened."""
    runs = _design_runs(evidence.get("designs", ()), evidence["commit"], evidence.get("fingerprint"), _edition(model))
    passed = {_rule_test(r) for _, run in runs if run["run"] == "green" for r in run["rules"] if r["outcome"] == "passed"}
    return [(path, r["id"]) for path, run in runs for r in run["rules"] if _rule_test(r) not in passed]


def _outcome(model: dict[str, Any], evidence: dict[str, Any]) -> Any:
    """What a dossier says apart from the names of tests and files: edition 6 is for a dossier in which this differs."""
    return ([(r["id"], r["verdict"]) for r in model["requirements"]], model.get("laws"), _open_rules(model, evidence),
            [[{k: v for k, v in r.items() if k not in ("file", "test")} for r in run["rules"]] for run in model.get("design", [])])


def assemble(*, edition: int | None = None, **evidence: Any) -> dict[str, Any]:
    """The dossier model, a pure function of the evidence. The generator and the verifier both call it; only the
    verifier names an edition, the one the dossier was made with."""
    if edition is not None:
        return _model(**evidence, edition=edition)
    earlier, newest = _around_6(evidence)
    return earlier if _outcome(earlier, evidence) == _outcome(newest, evidence) else newest


def _around_6(evidence: dict[str, Any], edition: int | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The model by the edition this evidence would have without edition 6, and by edition 6. Edition 3 did not read
    legal_refs_proposed, so its dossiers may hold anything there, and it is left out for them."""
    brd = evidence["brd"]
    reqs = brd.get("requirements") if isinstance(brd, dict) else brd
    if isinstance(reqs, list) and (edition == 3 or not _has_proposed(reqs)):
        reqs = [{k: v for k, v in r.items() if k != "legal_refs_proposed"} if isinstance(r, dict) else r for r in reqs]
        evidence = {**evidence, "brd": {**brd, "requirements": reqs} if isinstance(brd, dict) else reqs}
    before = 5 if _repeated(reqs) else 4 if evidence.get("laws") and _has_proposed(reqs) else 3
    return _model(**evidence, edition=before), _model(**evidence, edition=6)


def _model(*, state: Any, brd: Any, state_raw: bytes, brd_raw: bytes, runs: list[tuple[str, bytes]],
           scans: list[tuple[str, bytes]], attachments: list[tuple[str, bytes]], created_at: str,
           commit: str | None, public_key: bytes | None, edition: int,
           checks: list[tuple[str, bytes, str | None, bytes | None]] = (),
           designs: list[tuple[str, bytes]] = (), fingerprint: str | None = None,
           laws: list[tuple[str, bytes]] = (), controls_raw: bytes | None = None) -> dict[str, Any]:
    if not isinstance(state, dict):
        raise DossierError(f"{STATE_FILE} is not a JSON object")
    reqs = brd.get("requirements") if isinstance(brd, dict) else brd if isinstance(brd, list) else None
    if not isinstance(reqs, list):
        raise DossierError(f"{BRD_FILE} has no requirements list")
    if edition > 2 and len(reqs) > MAX_ROWS:
        raise DossierError(f"{BRD_FILE} has more than {MAX_ROWS} requirements")
    notes = []
    skipped = [n for n, r in enumerate(reqs) if not (isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"])]
    if skipped:
        notes.append(f"{BRD_FILE}: {len(skipped)} entries have no id and are not in the matrix")
    parsed = [(path, parse_junit(raw, path, commit, edition)) for path, raw in runs]
    tests_by_run = [(path, p["tests"]) for path, p in parsed]
    others = [(path, dict.fromkeys(p["other"], "other_commit")) for path, p in parsed if p["other"]]
    notes += [f"{path}: {len(tests)} tests ran on another commit than this build's, so their results do not count"
              for path, tests in others]
    design_runs = _design_runs(designs, commit, fingerprint, edition)
    tracker_ids = tuple(_ids(reqs))
    if edition > 2 and commit:
        notes += [f"{path}: names no commit for {p['unnamed']} of its tests; that they ran on this build's commit is the "
                  "word of whoever made this dossier" for path, p in parsed if p["unnamed"]]
    if edition > 2:
        notes += [f"{path}: the rule {r['id']} names {q}, which is not in the tracker" for path, run in design_runs
                  for r in run["rules"] for q in r["requirements"] if q not in tracker_ids]
        notes += [f"{path}: rules changed or removed after their first run: {', '.join(run['revised'])}"
                  for path, run in design_runs if run["revised"]]
        alike: dict[str, list[str]] = {}
        for rid in dict.fromkeys(tracker_ids):
            alike.setdefault(re.sub(r"[^A-Za-z0-9]", "_", rid), []).append(rid)
        notes += [f"{BRD_FILE}: a test name cannot tell {' and '.join(ids)} apart, so it names none of them"
                  for ids in alike.values() if len(ids) > 1]
    marked = [r for _, run in design_runs for r in run["rules"] if run["run"] == "green" and r["test_changed_after_red"]] if edition > 2 else []
    changed_tests = {path: _changed_in_junit(tests, marked, edition) for path, tests in tests_by_run} if marked else {}
    if edition > 5:  # a pass in a class that is not clear proves nothing, by its file or by its title; a changed test stays, to be shown
        for i, (path, tests) in enumerate(tests_by_run):
            vague = {tid for tid, outcome in tests.items() if outcome == "passed" and _unclear(tid.split("::", 1)[0])
                     and tid not in changed_tests.get(path, {})}
            if vague:
                notes.append(f"{path}: {len(vague)} passed tests name a path that would have to be resolved (//, /./, .. or a "
                             "backslash) as their class, so they prove nothing")
                tests_by_run[i] = path, {tid: outcome for tid, outcome in tests.items() if tid not in vague}
    rows = [_requirement_row(r, tests_by_run, tracker_ids, edition, design_runs, others, changed_tests) for n, r in enumerate(reqs) if n not in skipped]
    if not rows:
        raise DossierError(f"{BRD_FILE} lists no requirements")
    if edition > 4:
        repeated = _repeated(reqs)
        notes += [f"{BRD_FILE}: {n} requirements have the id {rid}, so no test can show which of them it checks, and "
                  "none of them counts as proven" for rid, n in repeated.items()]
        for row in rows:
            if row["id"] in repeated and row["verdict"] in ("proven", "unreviewed"):
                row["verdict"] = "no_passing_run"
    run_records = []
    for (path, raw), (_, p) in zip(runs, parsed):
        counts = {o: 0 for o in ("passed", "failed", "error", "skipped")}
        for outcome in p["tests"].values():
            counts[outcome] += 1
        if edition > 2:
            counts["other_commit"] = len(p["other"])
        run_records.append({"path": path, "sha256": _sha(raw), "timestamp": p["timestamp"], "counts": counts})
    scan_records = []
    for path, raw in scans:
        tool, findings, completed = summarise_scan(raw, path)
        scan_records.append({"path": path, "sha256": _sha(raw), "tool": tool, "findings": findings,
                             "completed": completed})
        _, note = scan_problems(raw, path)
        if note:
            notes.append(note)
    for path, raw in attachments:
        _, note = scan_problems(raw, path)
        if note:
            notes.append(note)
    of_build = (lambda code: _of_build(code, commit, fingerprint)) if edition > 2 else None
    check_rows = [check_entry(p, raw, op, oraw, of_build) for p, raw, op, oraw in checks]
    judged = [*check_rows, *(r for _, run in design_runs if run["run"] == "green" for r in run["rules"])]
    judged = [c for c in judged if not c.get("other_code")]
    if edition > 2 and fingerprint is None and judged:
        notes += _one_code(judged, commit)
    model = {
        "format": FORMAT,
        "created_at": created_at,
        "build": {
            "id": _text(build_id(state), 200),
            "project": _text(state.get("project_name"), 120),
            "initiated_at": _text(state.get("initiated_at"), 60),
            "tier": _text(state.get("tier"), 40),
            "commit": commit,
            **({"fingerprint": fingerprint} if fingerprint else {}),
        },
        "summary": {"requirements": len(rows), **{v: sum(r["verdict"] == v for r in rows) for v in VERDICTS}},
        "requirements": rows,
        "runs": run_records,
        "scans": scan_records,
        "signoff": _signoff(state),
        "attachments": [{"path": path, "sha256": _sha(raw)} for path, raw in attachments],
        "evidence": {"conductor_state": {"path": STATE_COPY, "sha256": _sha(state_raw)},
                     "brd_tracker": {"path": BRD_COPY, "sha256": _sha(brd_raw)}},
        "signer": None if public_key is None else {"kid": kid_for(public_key), "public_key": b64url(public_key)},
        "notes": notes,
    }
    if edition > 1:  # absent from a dossier made before the field existed
        model["edition" if edition > 2 else "matcher"] = edition
    unreviewed = sum(r["verdict"] == "unreviewed" for r in rows)
    if unreviewed:
        model["summary"]["unreviewed"] = unreviewed
    dropped = _dropped(attachments) if edition > 2 else None
    if dropped is not None:
        model["dropped"] = dropped
    if designs:
        model["design"] = [{"path": path, "sha256": _sha(raw), **run} for (path, raw), (_, run) in zip(designs, design_runs)]
    if checks:  # only when given: a dossier made before recorded checks existed has no such field
        model["checks"] = check_rows
    if laws and edition < 3:
        raise DossierError("no bpc of this edition showed laws")
    if laws:  # likewise
        ties = {(p, t): "stated" for p, j in parsed for t in j["unnamed_ids"]}
        ties |= {(p, _rule_test(r, edition)): "code" for p, d in design_runs for r in d["rules"]
                 if not _same_commit(r["commit"] or "", commit or "")}
        model["laws"] = [law_section(p, raw, state=state, reqs=reqs, rows=rows, commit=commit,
                                     ties=ties, controls_raw=controls_raw, edition=edition) for p, raw in laws]
        if len({law["id"] for law in model["laws"]}) != len(laws):
            raise DossierError("a law is there twice")
        model["evidence"]["build_controls"] = {"path": CONTROLS_COPY, "sha256": _sha(controls_raw or b"")}
    if edition > 5:  # last: until here everything compares the whole names
        _show_names(rows, design_runs)
    return model


# ---------- the document ----------

def _cell_1(value: Any) -> str:
    """Untrusted text as plain words in a Markdown table cell: no HTML, no links or images, no cell breaks."""
    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("\\", "\\\\").replace("|", "\\|").replace("[", "\\[").replace("]", "\\]")
    return text.replace("`", "'")


def _cell_3(value: Any) -> str:
    """The same, and no emphasis or strikethrough: a crossed-out demand reads as a demand that was dropped."""
    return re.sub(r"[*_~]", lambda m: "\\" + m[0], _cell_1(None if value is None else _visible(str(value))))


def _code_1(value: Any) -> str:
    """Untrusted text inside a code span, where Markdown and HTML are not interpreted: only the span's own
    delimiter and the table's cell separator need care."""
    text = "" if value is None else " ".join(str(value).split())
    return text.replace("`", "'").replace("|", "\\|")


def _code_3(value: Any) -> str:
    """The same, and no backslash before the one that keeps a pipe in its cell, which would free the pipe again."""
    text = "" if value is None else _visible(" ".join(str(value).split()))
    return _code_1(re.sub(r"\\(?=\\*\|)", "[U+005C]", text))


def _run_result(tests: list[dict[str, Any]]) -> str:
    if not tests:
        return "no test"
    counts = Counter(t["outcome"] for t in tests)
    return ", ".join(f"{counts[o]} {o.replace('_', ' ')}" for o in (*OUTCOMES, "passed_but_test_changed", "other_commit") if counts[o])


def _dropped_result(model: dict[str, Any], _cell: Callable[[Any], str], _code: Callable[[Any], str]) -> list[str]:
    dropped = model.get("dropped")
    if dropped is None:
        return []
    if not dropped:
        return ["The design gate's record names no finding that the operator dropped.", ""]
    said = (lambda value: "not recorded" if value is None or value == "" else _cell(value))
    return [f"**Findings the operator dropped: {len(dropped)}.** A review reported them, and the operator decided that they need "
            "no fix. The question is the build agent's wording, the answer is the operator's as the build recorded it.", "",
            "| Finding | Severity | What the operator was asked | The operator's words | When |", "|---|---|---|---|---|",
            *(f"| `{_code(d['finding'])}` | {said(d['severity'])} | {said(d['question'])} | {said(d['words'])} | {said(d['at'])} |"
              for d in dropped), ""]


def _checks_result(model: dict[str, Any], _cell: Callable[[Any], str]) -> list[str]:
    checks = model.get("checks")
    if not checks:
        return []
    refused = [c for c in checks if c["verdict"] == "refused"]
    names = ", ".join(_cell(c["check"]) for c in refused)
    return [f"**Recorded checks: {len(checks) - len(refused)} passed, {len(refused)} refused"
            f"{' (' + names + ')' if refused else ''}.**", ""]


def _design_table(model: dict[str, Any], _cell: Callable[[Any], str], _code: Callable[[Any], str]) -> list[str]:
    runs = model.get("design") or []
    if not runs:
        return []
    three = _edition(model) > 2
    about = "The red run shows the test failing before the code existed; the green run is the test on the finished code."
    if three:
        about = "The green run is the test on the finished code." + (
            " A red run is the test before the code existed, when it had to fail." if any(r["run"] == "red" for r in runs) else "")
    out = ["", "## Design rules", "", f"Rules set before the code was written, each with one test. {about}", "",
           "| Rule | Kind | What it demands | Requirements | Test | Run | Result | Record |", "|---|---|---|---|---|---|---|---|"]
    for run in runs:
        for r in run["rules"]:
            result = _cell(r["result"].replace("_", " "))
            if run["run"] == "red" and three:
                was = {None: ", as it must", "not before": ", but not before the green run",
                       "on the same code": " on the same code as the green run, so the two contradict each other"}
                result += was[r.get("red_was")] if r["result"] == "failed" else \
                    f": already met before the code by {_cell(r['already_met'])}" if r["already_met"] else ""
            elif run["run"] == "red":
                result = "already met before the code" if r["already_met"] else \
                    f"{result}, as it must" if r["result"] == "failed" else result
            elif run["code_changed_during_run"]:
                result += ", not counted: the run changed the code"
            if r.get("other_code"):
                result += "; ran on other code than this build's, so it does not count"
            if run["run"] == "green" and r.get("ended_badly"):
                code = "no exit code" if r["exit_code"] is None else f"exit code {r['exit_code']}"
                result += f"; so it does not count: its process ended with {code}, which no failed rule explains" \
                    if r["result"] == "passed" else ""
            if r.get("unreviewed"):
                result += "; the test changed after its first run, and no review of that change is recorded, so it " \
                          "does not count as proven"
            elif r["test_changed_after_red"]:
                result += "; the test changed after its first run, so a person must look at it"
            if r.get("command_changed_after_red"):
                result += "; the test's command changed after its first run, so a person must look at it"
            if r.get("contradicted"):
                result += "; its test failed on the same code in the red run, so it does not count"
            out.append(f"| {_cell(r['id'])} | {_cell(r['kind'])} | {_cell(r['rule'])} | "
                       f"{_cell(', '.join(r['requirements']) or '-')} | `{_code(_rule_test(r, _edition(model)))}` | "
                       f"{run['run']} | {result} | `{_code(run['path'])}` |")
    return out


def render_markdown(model: dict[str, Any]) -> str:
    b, s = model["build"], model["summary"]
    signed, edition = model["signer"] is not None, _edition(model)
    _cell, _code = (_cell_1, _code_1) if edition < 3 else (_cell_3, _code_3)
    label = VERDICT_LABEL if edition < 3 else VERDICT_LABEL_3
    out = [f"# {'Proof dossier' if signed else 'UNSIGNED proof dossier'}: {_cell(b['project'] or 'unnamed project')}", ""]
    facts = [f"Build `{_code(b['id'])}`", f"started {_cell(b['initiated_at'] or 'unknown')}",
             f"tier {_cell(b['tier'] or 'unknown')}", f"commit `{_code(b['commit'] or 'not given')}`",
             f"dossier made {_cell(model['created_at'])}"]
    out += [" · ".join(facts), ""]
    out += [
        "## What this document is", "",
        "This dossier joins, for one build, every requirement the build was asked to meet to the tests that check "
        "it, the recorded test run those tests passed or failed in, the security scans, and the sign-offs. Every "
        + ("file it cites is inside this folder, and the whole folder is signed. If one line of any file changes, "
           "the check below fails." + (" The one exception is an output that stayed with the project: its record here "
                                        "gives the output's hash." if edition > 2 else "") if signed else
           "file it cites is inside this folder. NOBODY SIGNED IT: it does not show who made it, and anyone could "
           "have changed it."), "",
        f"**Result: {s['proven']} of {s['requirements']} requirements are proven by a passing test in a recorded "
        f"run. {s['failing']} have a failing test. " + (
            f"{s['unreviewed']} passed, but a test for them changed after its first run and no review of that change is "
            "recorded, so they are not proven: a person must look at the changed test. " if s.get("unreviewed") else "") +
        f"{s['no_passing_run']} {'have no passing test' if edition < 3 else 'are not proven'}"
        f"{' for other reasons' if s.get('unreviewed') else ''}.**", "",
        *(["A test counts for a requirement because its name, its file or a design rule says so. That link is the "
           "builder's claim: nothing here shows that the test really checks what the requirement asks, so read the "
           "tests of the requirements that matter most to you.", ""] if edition > 2 else []),
        *_dropped_result(model, _cell, _code),
        *_checks_result(model, _cell),
        "## How to check it", "",
        *(["Install `bpc` from bulletproof-compliance and run:", "",
           "    bpc dossier verify <this folder> --unsigned", "",
           "It checks only that the document follows from the evidence in the folder."] if not signed else [
        "Get the signer's public key from someone you trust, not from this folder. Install `bpc` from "
        "bulletproof-compliance and run:", "",
        "    bpc dossier verify <this folder> --anchor <public key>", "",
        f"It prints VERIFIED or FAILED and needs no network. This dossier was signed by key "
        f"`{_code(model['signer']['kid'])}`. A signature shows who made the dossier and that nothing changed since; "
        "it does not show that the recorded run happened as recorded."
        + (" The run's own file is in `evidence/runs/` to compare with your CI's copy." if edition < 3 or model["runs"] else "")]), "",
        "## The matrix", "",
        "One row per requirement: the tests that check it and what the recorded run says about them. The scans "
        "and the sign-off cover the whole build; they follow the matrix.", "",
        "| Requirement | What it asks | Tracker says | Tests | Recorded run | Verdict |",
        "|---|---|---|---|---|---|",
    ]
    for r in model["requirements"]:
        out.append(f"| {_cell(r['id'])} | {_cell(r['description'])} | {_cell(r['tracker_status'] or '-')} | "
                   f"{len(r['tests'])} | {_run_result(r['tests'])} | {label[r['verdict']]} |")
    passed = "every test for it passed in a recorded run that counts" if edition > 2 else \
        "at least one test for it passed, none failed"
    out += ["", f"Proven: {passed}, and every test file the tracker lists "
            "for it shows in the recorded runs. Failing: a test for it failed or errored. "
            + (f"{label['unreviewed']}: every test for it passed, but one or more changed after the first run. "
               if s.get("unreviewed") else "") +
            f"{label['no_passing_run']}: otherwise."
            + (" A run that names another commit than this build's, or a record of other code, does not count." if edition > 2 else ""), ""]
    if model["build"].get("fingerprint"):
        out += [f"Recorded checks and design rules count here when they ran on code with the fingerprint "
                f"`{_code(model['build']['fingerprint'])}`, whatever commit they name: the fingerprint stays the same when "
                "only the build's own bookkeeping is committed. That it is the fingerprint of this build's commit is not shown "
                "here: the fingerprint is the word of whoever made this dossier.", ""]
    if edition < 3 or model["runs"]:
        out += ["## Recorded runs", "", "| Run file | When | Passed | Failed | Errors | Skipped | "
            + ("On another commit | " if edition > 2 else "") + "SHA-256 |", "|---|---|---|---|---|---|---|" + "---|" * (edition > 2)]
    for run in model["runs"]:
        c = run["counts"]
        out.append(f"| `{_code(run['path'])}` | {_cell(run['timestamp'] or 'not recorded')} | {c['passed']} | "
                   f"{c['failed']} | {c['error']} | {c['skipped']} | "
                   + (f"{c['other_commit']} | " if edition > 2 else "") + f"`{run['sha256']}` |")
    out += _design_table(model, _cell, _code)
    if model.get("checks"):
        out += ["", "## Recorded checks", "",
                "Each row is one recorded run: of a check the project declared (kind \"declared command\"), of "
                "another command (\"command\"), or of a guard hook given the change it was asked to allow "
                "(\"hook\"). Refused means it did not pass: it exited non-zero, timed out, changed the code while "
                "it ran, or the guard denied or blocked the change. The record and its own output are in "
                "`evidence/checks/`." + (" An output marked \"not copied\" stayed with the project; the record gives "
                                         "its hash." if any(c["output_path"] is None for c in model["checks"]) else ""), "",
                "| Check | Command | Kind | Exit code | Verdict | Record | Output SHA-256 |",
                "|---|---|---|---|---|---|---|"]
        for c in model["checks"]:
            exit_text = "timed out" if c["timed_out"] else "not recorded" if c["exit_code"] is None \
                else c["exit_code"]
            kind_text = "declared command" if c["kind"] == "command" and c.get("declared") else c["kind"]
            if c["hook_decision"]:
                exit_text = f"{exit_text}, hook decision {_cell(c['hook_decision'])}"
            out.append(f"| {_cell(c['check'])} | `{_code(c['command'])}` | {_cell(kind_text)} | {exit_text} | "
                       f"{c['verdict'].capitalize()}{' (ran on other code than this build)' if c.get('other_code') else ''} | `{_code(c['path'])}` | `{c['output_sha256']}`"
                       f"{' (not copied)' if c['output_path'] is None else ''} |")
    out += ["", "## Scans", ""]
    if model["scans"]:
        out += ["| Scan file | Tool | Findings | SHA-256 |", "|---|---|---|---|"]
        for scan in model["scans"]:
            findings = "not counted" if scan["findings"] is None else scan["findings"]
            if scan["completed"] is False:
                findings = f"{findings} (the scan reported that it did not run cleanly)"
            out.append(f"| `{_code(scan['path'])}` | {_cell(scan['tool'] or 'not recognised')} | {findings} | "
                       f"`{scan['sha256']}` |")
    else:
        out.append("No scan output was given for this build.")
    for law in model.get("laws", []):
        out += ["", f"## {_cell(law['title'])}", "", *L.markdown(law, _cell, label)]
    out += ["", "## Sign-off", "",
            "No person's sign-off is recorded in this build's evidence. The gates below are the verdicts the build "
            "agent recorded.", ""]
    gates = model["signoff"]["gates"]
    if gates:
        out += ["| Gate | Verdict |", "|---|---|"]
        out += [f"| {_cell(g['gate'])} | {_cell(g['verdict'])} |" for g in gates]
    else:
        out.append("The build recorded no gate verdicts.")
    rc = model["signoff"]["release_candidate"]
    if rc is not None:
        missing = ", ".join(_cell(m) for m in rc["missing"]) or "nothing"
        out += ["", f"Release candidate {_cell(rc['candidate_tag'] or '(no tag)')}: {_cell(rc['status'])}; "
                f"missing: {missing}."]
    out += ["", "## Other evidence", ""]
    ev = model["evidence"]
    out.append(f"- `{ev['brd_tracker']['path']}`: the requirements as the build tracked them "
               f"(`{ev['brd_tracker']['sha256']}`)")
    out.append(f"- `{ev['conductor_state']['path']}`: the build's own state and gate records "
               f"(`{ev['conductor_state']['sha256']}`)")
    out += [f"- `{_code(a['path'])}` (`{a['sha256']}`)" for a in model["attachments"]]
    out += ["", "## Requirement detail", ""]
    for r in model["requirements"]:
        out += [f"### {_cell(r['id'])}: {label[r['verdict']]}", ""]
        if r["unseen_test_files"]:
            out += [f"- The tracker lists `{_code(f)}` for it, but the recorded runs show no test from that file "
                    f"that ran (only Python {'and JavaScript ' if edition > 1 else ''}test files are matched "
                    "to runs), so this requirement is not counted as proven." for f in r["unseen_test_files"]]
            out.append("")
        if r.get("unsettled_rule_tests"):
            changed = {t["test"] for t in r["tests"] if t["outcome"] == "passed_but_test_changed"}
            out += [f"- `{_code(t)}`: a design rule's test " + (
                "that passed, but changed after its first run; no review of that change is recorded" if t in changed else
                "with no passing run that counts") + ", so this requirement is not proven." for t in r["unsettled_rule_tests"]] + [""]
        if not r["tests"]:
            out += ["No test in a recorded run checks this requirement.", ""]
            continue
        basis = {"named": "names it", "test_file": "is in a file the tracker lists for it",
                 "rule": "checks a design rule for it"}
        out += [f"- `{_code(t['test'])}`: {t['outcome'].replace('_', ' ')} (the test {basis[t['basis']]}), in `{_code(t['run'])}`"
                for t in r["tests"]]
        out.append("")
    if model["notes"]:
        out += ["## Notes", ""] + [f"- {_cell(n)}" for n in model["notes"]] + [""]
    return "\n".join(out).rstrip("\n") + "\n"


def model_json(model: dict[str, Any]) -> bytes:
    return (json.dumps(model, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# ---------- manifest and signature ----------

def _walk(root: Path) -> tuple[list[str], list[tuple[str, str]], list[str], set[str]]:
    """(regular files, problems as (code, path), ignored names, directories) under root, relative, never
    following a link. A directory that cannot be read is a problem, never silently skipped."""
    files, problems, ignored, dirs = [], [], [], set()

    def unreadable(exc: OSError) -> None:
        where = Path(exc.filename) if exc.filename else root
        rel = where.relative_to(root).as_posix() if where != root else "."
        problems.append(("unreadable", rel))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=unreadable):
        base = Path(dirpath)
        if base != root:
            dirs.add(base.relative_to(root).as_posix())
        for d in list(dirnames):
            if (base / d).is_symlink():
                problems.append(("symlink", (base / d).relative_to(root).as_posix()))
                dirnames.remove(d)
        for name in filenames:
            p = base / name
            rel = p.relative_to(root).as_posix()
            try:
                st = p.lstat()
            except OSError:  # a directory that can be listed but not searched
                problems.append(("unreadable", rel))
                continue
            if stat.S_ISLNK(st.st_mode):
                problems.append(("symlink", rel))
            elif not stat.S_ISREG(st.st_mode):
                problems.append(("not_regular", rel))
            elif name in IGNORED_NAMES:
                ignored.append(rel)
            elif rel != SIG_FILE:
                files.append(rel)
    return sorted(files), problems, ignored, dirs


def manifest_of(root: Path | str, *, created_at: str, build_id: str) -> dict[str, Any]:
    """The manifest of every file in a dossier folder except the signature, sorted by path."""
    root = Path(root)
    files, problems, _, _ = _walk(root)
    if problems:
        raise DossierError(f"{root}: {problems[0][1]} is a {problems[0][0].replace('_', ' ')}")
    entries = []
    for rel in files:
        raw = _read_input(root / rel, "dossier file", _limit_for(rel))
        entries.append({"path": rel, "sha256": _sha(raw), "size": len(raw)})
    return {"format": FORMAT, "created_at": created_at, "build_id": build_id, "files": entries}


def write_signature(root: Path | str, manifest: dict[str, Any], signer: Signer) -> None:
    envelope = dsse_sign([signer], PAYLOAD_TYPE, canonical_bytes(manifest))
    (Path(root) / SIG_FILE).write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ---------- build ----------

def build_dossier(build_dir: Path | str, out: Path | str, signer: Signer | None, *, runs: list[Path | str],
                  scans: list[Path | str] = (), attachments: list[Path | str] = (), created_at: str | None = None,
                  commit: str | None = None, build: str | None = None,
                  checks: list[Path | str] = (), check_records: list[Path | str] = (),
                  designs: list[Path | str] = (), fingerprint: str | None = None,
                  laws: list[str] = ()) -> dict[str, Any]:
    """Write a dossier for the conductor build in build_dir to the new directory out, signed unless signer is
    None. Returns the model."""
    build_dir, out = Path(build_dir), Path(out)
    created_at = check_ts(created_at or utc_now(), "created_at")
    if commit is not None and not _COMMIT_RE.fullmatch(commit):
        raise DossierError(f"commit {commit!r} is not a lower-case hex git commit id (7 to 64 characters)")
    if fingerprint is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", fingerprint):
        raise DossierError("the code fingerprint is not sha256: and 64 lower-case hex characters")
    laws = list(dict.fromkeys(laws))
    if (len(runs) + len(scans) + len(attachments) + 2 * len(checks) + len(check_records) + len(designs) + len(laws)
            + 4 + bool(laws) > MAX_FILES):
        raise DossierError(f"a dossier holds at most {MAX_FILES} files")
    given = [Path(p) for p in (*runs, *scans, *attachments, *checks, *check_records, *designs)]
    if sum(p.stat().st_size for p in given if p.is_file()) > MAX_TOTAL_BYTES:  # before reading any of it
        raise DossierError(f"the evidence is over {MAX_TOTAL_BYTES // 1024 // 1024} MiB")
    design_files = [(f"{DESIGN_DIR}/{n:02d}-{_safe_name(Path(p).name)}", _read_input(Path(p), "design run"))
                    for n, p in enumerate(designs, 1)]
    if not (runs or checks or check_records or any(parse_design(raw, p)["run"] == "green" for p, raw in design_files)):
        raise DossierError("a dossier needs at least one recorded test run (--run JUNIT.xml, --design or --check)")
    if os.path.lexists(out):
        raise DossierError(f"{out} already exists; give a new directory for the dossier")
    try:
        load_evidence(build_dir, build)  # the same checks and messages as `bpc report`
        state_raw = _read_bytes(build_dir, STATE_FILE)
        brd_raw = _read_bytes(build_dir, BRD_FILE)
    except BuildEvidenceError as exc:
        raise DossierError(str(exc)) from None
    if brd_raw is None:
        raise DossierError(f"{build_dir / BRD_FILE} is missing: the dossier needs the build's requirements")
    state, brd = _json_or_none(state_raw), _json_or_none(brd_raw)
    if brd is None:
        raise DossierError(f"{BRD_FILE} is not valid JSON")
    if not isinstance(state, dict):
        raise DossierError(f"{STATE_FILE} is not a JSON object")
    listed = brd.get("requirements") if isinstance(brd, dict) else brd
    try:  # against every installed law, asked for or not, as `bpc report` does
        L.check_refs([r for r in listed if isinstance(r, dict)] if isinstance(listed, list) else [],
                     L.installed().values())
    except L.LawError as exc:
        raise DossierError(str(exc)) from None
    if build and build_id(state) != build:  # judged on the bytes that are signed, not an earlier read
        raise DossierError(f"{STATE_FILE} in {build_dir} changed while it was read: it is no longer build {build}")

    def collect(paths: list[Path | str], folder: str, what: str) -> list[tuple[str, bytes]]:
        return [(f"{folder}/{n:02d}-{_safe_name(Path(p).name)}", _read_input(Path(p), what))
                for n, p in enumerate(paths, 1)]

    run_files = collect(list(runs), RUNS_DIR, "recorded run")
    scan_files = collect(list(scans), SCANS_DIR, "scan")
    attach_files = collect(list(attachments), ATTACH_DIR, "attachment")
    law_files = []
    for n, law_id in enumerate(laws, 1):
        law_raw = law_file(law_id)
        if law_raw is None:
            raise DossierError(f"{law_id} is not a law a dossier can show; choose from {', '.join(L.installed())}")
        law_files.append((f"{LAWS_DIR}/{n:02d}-{law_id}.json", law_raw))
    controls_raw = BUILD_CONTROLS.read_bytes() if laws else None
    check_files = []
    for n, p in enumerate(checks, 1):
        real = Path(os.path.realpath(p))  # resolved once: the record and its output are read from one folder
        raw = _read_input(real, "recorded check")
        rec = _json_or_none(raw)
        name = rec.get("output_file") if isinstance(rec, dict) else None
        if not (isinstance(name, str) and _OUTPUT_NAME_RE.fullmatch(name)) or name == Path(p).name:
            raise DossierError(f"recorded check {p}: output_file must name a file beside the record")
        rel = f"{CHECKS_DIR}/{n:02d}-{_safe_name(Path(p).name)}"
        out_rel = f"{CHECKS_DIR}/{n:02d}-{_safe_name(name)}"
        if out_rel.casefold() == rel.casefold():  # one file on a case-insensitive file system
            raise DossierError(f"recorded check {p}: its record and its output would have the same name")
        output_raw = _read_input(real.parent / name, "recorded check output", MAX_CHECK_OUTPUT_BYTES)
        check_files.append((rel, raw, out_rel, output_raw))
        if sum(len(r) + len(o) for _, r, _, o in check_files) > MAX_TOTAL_BYTES:  # before reading any more
            raise DossierError(f"the evidence is over {MAX_TOTAL_BYTES // 1024 // 1024} MiB")
    for n, p in enumerate(check_records, len(checks) + 1):
        check_files.append((f"{CHECKS_DIR}/{n:02d}-{_safe_name(Path(p).name)}", _read_input(Path(p), "check record"),
                            None, None))
    for path, raw in run_files:
        refusal = run_problem(raw, path)
        if refusal:
            raise DossierError(refusal)
    for (path, raw), given in zip(scan_files + attach_files, [*scans, *attachments]):
        refusal = shared_refusal(raw, path, Path(given).name, scan=path.startswith(SCANS_DIR + "/"))
        if refusal:
            raise DossierError(refusal)
    total = len(state_raw) + len(brd_raw) + \
        sum(len(r) for _, r in run_files + scan_files + attach_files + design_files + law_files) + \
        sum(len(r) + len(o or b"") for _, r, _, o in check_files)
    if total > MAX_TOTAL_BYTES:
        raise DossierError(f"the evidence is over {MAX_TOTAL_BYTES // 1024 // 1024} MiB")
    model = assemble(state=state, brd=brd, state_raw=state_raw, brd_raw=brd_raw, runs=run_files, scans=scan_files,
                     attachments=attach_files, created_at=created_at, commit=commit,
                     public_key=signer.public_key if signer else None, checks=check_files, designs=design_files,
                     fingerprint=fingerprint, laws=law_files, controls_raw=controls_raw)
    try:
        canonical_bytes(model)
    except CanonicalError as exc:
        raise DossierError(f"the evidence holds a value the dossier cannot sign: {exc}") from None

    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(out, 0o700)  # exclusive: never writes into, or replaces, a directory someone else made
    except FileExistsError:
        raise DossierError(f"{out} already exists; give a new directory for the dossier") from None
    try:
        files = [(STATE_COPY, state_raw), (BRD_COPY, brd_raw), *run_files, *scan_files, *attach_files, *design_files,
                 *law_files, *([(CONTROLS_COPY, controls_raw)] if controls_raw else []),
                 *[(r, raw) for r, raw, _, _ in check_files], *[(o, oraw) for _, _, o, oraw in check_files if o],
                 (MODEL_FILE, model_json(model)), (DOC_FILE, render_markdown(model).encode("utf-8"))]
        for rel, raw in files:
            target = out / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o644)
        if signer:
            write_signature(out, manifest_of(out, created_at=created_at, build_id=model["build"]["id"]), signer)
            (out / SIG_FILE).chmod(0o644)
        for dirpath, _, _ in os.walk(out):
            Path(dirpath).chmod(0o755)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)  # only ever the directory this call created
        raise
    return model


# ---------- verify ----------

@dataclass
class Finding:
    code: str
    message: str
    path: str | None = None

    def __str__(self) -> str:
        return f"{self.code}: {self.path + ': ' if self.path else ''}{self.message}"


@dataclass
class Report:
    errors: list[Finding] = field(default_factory=list)
    warnings: list[Finding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    signed: bool = False  # the signature held under the pinned key; ok without it says only: consistent

    @property
    def ok(self) -> bool:
        return not self.errors

    def fail(self, code: str, message: str, path: str | None = None) -> Report:
        self.errors.append(Finding(code, message, path))
        return self


def _check_manifest(manifest: Any) -> str | None:
    if not isinstance(manifest, dict) or set(manifest) != {"format", "created_at", "build_id", "files"}:
        return "the manifest does not have exactly the fields format, created_at, build_id and files"
    if manifest["format"] != FORMAT:
        return f"the manifest's format is {_text(manifest['format'], 60)!r}, not {FORMAT}"
    try:
        check_ts(manifest["created_at"], "created_at", stored=True)
    except ValueError as exc:
        return str(exc)
    if not isinstance(manifest["build_id"], str) or not 0 < len(manifest["build_id"]) <= 200:
        return "the manifest's build_id is not a short string"
    files = manifest["files"]
    if not isinstance(files, list) or len(files) > MAX_FILES:
        return f"the manifest's files is not a list of at most {MAX_FILES} entries"
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "size"}:
            return "a manifest entry does not have exactly the fields path, sha256 and size"
        path = entry["path"]
        if not isinstance(path, str) or not _PATH_RE.fullmatch(path) or path == SIG_FILE:
            return f"manifest entry {_text(path, 120)!r} is not a plain relative path inside the dossier"
        if not isinstance(entry["sha256"], str) or not _SHA256_RE.fullmatch(entry["sha256"]):
            return f"manifest entry {path} has no lower-case hex SHA-256"
        size = entry["size"]
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= _limit_for(path):
            return f"manifest entry {path} has a size outside 0..{_limit_for(path)}"
    return None


def _cited_paths(model: dict[str, Any]) -> list[str]:
    ev = model.get("evidence") if isinstance(model.get("evidence"), dict) else {}
    out = [v.get("path") for v in ev.values() if isinstance(v, dict)]
    for key in ("runs", "scans", "attachments", "checks", "design", "laws"):
        items = model.get(key) if isinstance(model.get(key), list) else []
        out += [i.get("path") for i in items if isinstance(i, dict)]
    checks = model.get("checks") if isinstance(model.get("checks"), list) else []
    out += [i.get("output_path") for i in checks if isinstance(i, dict)]
    return [p for p in out if isinstance(p, str)]


def _paths_under(model: dict[str, Any], key: str, folder: str) -> list[str] | None:
    items = model.get(key)
    if not isinstance(items, list):
        return None
    paths = [i.get("path") if isinstance(i, dict) else None for i in items]
    for n, p in enumerate(paths, 1):
        if not isinstance(p, str) or not p.startswith(f"{folder}/{n:02d}-"):
            return None
    return paths


def _check_paths(model: dict[str, Any]) -> list[tuple[str, str]] | None:
    if "checks" not in model:
        return []
    items = model["checks"]
    if not isinstance(items, list) or not items:
        return None
    out = []
    for n, i in enumerate(items, 1):
        p, op = (i.get("path"), i.get("output_path")) if isinstance(i, dict) else (None, None)
        prefix = f"{CHECKS_DIR}/{n:02d}-"
        named = [p] if op is None else [p, op]
        if not (p != op and all(isinstance(x, str) and x.startswith(prefix) and x[len(prefix):]
                                and "/" not in x[len(prefix):] for x in named)):
            return None
        out.append((p, op))
    return out


def _first_difference(claimed: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    diffs = []
    rows_c = claimed.get("requirements") if isinstance(claimed.get("requirements"), list) else []
    rows_e = expected["requirements"]
    ids_c = [r.get("id") if isinstance(r, dict) else None for r in rows_c]
    ids_e = [r["id"] for r in rows_e]
    if ids_c != ids_e:
        diffs.append("the requirement rows are not the tracker's requirements in the tracker's order")
    else:
        for rc, re_ in zip(rows_c, rows_e):
            if rc != re_:
                what = [k for k in re_ if rc.get(k) != re_[k]] or ["fields"]
                diffs.append(f"row {re_['id']}: {', '.join(what)} do not follow from the evidence "
                             f"(claimed verdict {_text(rc.get('verdict'), 20)}, evidence gives {re_['verdict']})")
    for key in expected:
        if key != "requirements" and claimed.get(key) != expected[key]:
            diffs.append(f"{key} does not follow from the evidence")
    extra = sorted(set(claimed) - set(expected))
    if extra:
        diffs.append(f"unexpected fields: {', '.join(_text(k, 40) for k in extra)}")
    return diffs


def _unsigned_manifest(root: Path) -> tuple[dict[str, Any] | None, str]:
    """(what a signed manifest would say of the folder as it is now, "") for an unsigned dossier, or (None, why)."""
    if os.path.lexists(root / SIG_FILE):
        return None, f"it has a {SIG_FILE}: check it with the signer's public key (--anchor)"
    try:
        model = _json_or_none(_read_input(root / MODEL_FILE, "dossier file"))
        build = model.get("build") if isinstance(model, dict) else None
        if sum((root / rel).stat().st_size for rel in _walk(root)[0]) > MAX_TOTAL_BYTES:
            return None, f"it is over {MAX_TOTAL_BYTES // 1024 // 1024} MiB"
        if not isinstance(build, dict) or model.get("signer") is not None:
            return None, f"{MODEL_FILE} is not the model of an unsigned dossier"
        return manifest_of(root, created_at=model.get("created_at"), build_id=build.get("id")), ""
    except (DossierError, OSError) as exc:
        return None, str(exc)


def verify_dossier(root: Path | str, *, anchor_public_key: bytes | None, require_complete: bool = False,
                   unsigned: bool = False) -> Report:
    """Check a dossier folder offline against a pinned Ed25519 public key. See the module docstring. With `unsigned`
    and no key the folder must be an unsigned dossier: `ok` then says only that it is consistent, `signed` is False."""
    root = Path(root)
    report = Report()
    if unsigned != (anchor_public_key is None):  # a key that could not be read must not turn into "unsigned"
        return report.fail("no_key", "give the signer's public key, or ask for an unsigned dossier (unsigned=True)")
    if root.is_symlink() or not root.is_dir():
        return report.fail("not_a_dossier", f"{root} is not a directory")
    if unsigned:
        manifest, why = _unsigned_manifest(root)
        if manifest is None:
            return report.fail("not_unsigned", why)
        return _verify_content(root, manifest, None, None, require_complete, report)
    sig_path = root / SIG_FILE
    if not sig_path.is_file() or sig_path.is_symlink():
        return report.fail("no_signature", f"{SIG_FILE} is missing", SIG_FILE)

    # 1. the signature, by the pinned key only
    try:
        sig_raw = _read_input(sig_path, "signature")
        if len(sig_raw) > MAX_SIG_BYTES:
            raise DossierError("too large")
        envelope = json.loads(sig_raw.decode("utf-8"))
        ring = Keyring()
        ring.add_anchor(anchor_public_key, not_before=EPOCH)
        payload_type, payload = dsse_verify(envelope, ring, at=utc_now())
    except (DossierError, DsseError, KeyringError, UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        return report.fail("bad_signature", f"not signed by the pinned key ({_text(str(exc), 200)})", SIG_FILE)
    if payload_type != PAYLOAD_TYPE:
        return report.fail("bad_signature", f"the signed payload is {_text(payload_type, 80)}, not a proof dossier",
                           SIG_FILE)
    report.signed = True

    return _verify_content(root, _json_or_none(payload), payload, anchor_public_key, require_complete, report)


def _verify_content(root: Path, manifest: Any, payload: bytes | None, anchor_public_key: bytes | None,
                    require_complete: bool, report: Report) -> Report:
    # 2. the manifest, strictly; of an unsigned folder it is made on the spot, from the model
    source = SIG_FILE if payload is not None else MODEL_FILE
    problem = _check_manifest(manifest)
    if problem:
        return report.fail("bad_manifest", problem, source)
    try:
        canonical = canonical_bytes(manifest)
    except CanonicalError as exc:
        return report.fail("bad_manifest", f"the manifest cannot be canonically encoded: {exc}", source)
    if payload is not None and payload != canonical:  # one signed form only: no duplicate keys, spacing or number spellings
        return report.fail("bad_manifest", "the signed manifest is not in canonical JSON form", source)
    listed = [e["path"] for e in manifest["files"]]
    if listed != sorted(set(listed)):
        return report.fail("manifest_order", "the manifest's entries are not in canonical (sorted, unique) order",
                           source)
    report.stats.update({"files": len(listed), "build": manifest["build_id"]})

    # 3. the folder holds exactly the listed files, byte for byte
    present, problems, ignored, dirs = _walk(root)
    for code, rel in problems:
        report.fail(code, "this cannot be read, so it cannot be checked" if code == "unreadable"
                    else "links and special files are not allowed in a dossier", rel)
    implied = {"/".join(p.split("/")[:i]) for p in listed for i in range(1, p.count("/") + 1)}
    for rel in sorted(dirs - implied):
        report.fail("unlisted_dir", "this directory is not implied by any file in the signed manifest", rel)
    report.warnings += [Finding("ignored_file", "not part of the dossier; ignored", rel) for rel in ignored]
    bad = {rel for _, rel in problems}
    for rel in sorted(set(present) - set(listed)):
        report.fail("unlisted_file", "this file is not in the signed manifest", rel)
    contents: dict[str, bytes] = {}
    for entry in manifest["files"]:
        rel = entry["path"]
        if rel in bad:
            continue
        if rel not in present:
            report.fail("missing_file", "listed in the signed manifest but not in the folder", rel)
            continue
        try:
            raw = _read_input(root / rel, "dossier file", _limit_for(rel))
        except DossierError as exc:
            report.fail("unreadable", str(exc), rel)
            continue
        if len(raw) != entry["size"] or _sha(raw) != entry["sha256"]:
            report.fail("hash_mismatch", "this file changed after the dossier was signed", rel)
            continue
        contents[rel] = raw
    if report.errors:
        return report

    # 4. the document is what the model renders to, and the model is what the evidence yields
    for required in (MODEL_FILE, DOC_FILE):
        if required not in contents:
            return report.fail("model_invalid", "the dossier has no such file", required)
    model = _json_or_none(contents[MODEL_FILE])
    if not isinstance(model, dict) or model.get("format") != FORMAT or not isinstance(model.get("build"), dict):
        return report.fail("model_invalid", f"not a {FORMAT} model", MODEL_FILE)
    edition = _edition(model)
    if not isinstance(edition, int) or isinstance(edition, bool) or edition < 1:
        return report.fail("model_mismatch", "the model's edition is not a number from 1", MODEL_FILE)
    if edition > EDITION:  # before anything that only this edition's model has to look like
        return report.fail("newer_edition", f"made by a newer bpc (edition {edition}, this one knows up to {EDITION}); "
                           "nothing says it was changed, but update bpc to check it", MODEL_FILE)

    cited = _cited_paths(model)
    run_paths = _paths_under(model, "runs", RUNS_DIR)
    scan_paths = _paths_under(model, "scans", SCANS_DIR)
    attach_paths = _paths_under(model, "attachments", ATTACH_DIR)
    check_paths = _check_paths(model)
    design_paths = _paths_under(model, "design", DESIGN_DIR) if "design" in model else []
    law_paths = _paths_under(model, "laws", LAWS_DIR) if "laws" in model else []
    if None in (run_paths, scan_paths, attach_paths, check_paths, design_paths, law_paths) \
            or not all(p in contents for p in cited):
        return report.fail("model_mismatch", "the model cites evidence that is not in the dossier", MODEL_FILE)
    uncited = sorted(set(contents) - set(cited) - {MODEL_FILE, DOC_FILE})
    if uncited:
        return report.fail("model_mismatch", f"evidence in the dossier that the model does not cite: "
                           f"{', '.join(uncited[:5])}", MODEL_FILE)
    if STATE_COPY not in contents or BRD_COPY not in contents:
        return report.fail("model_mismatch", "the build's state and requirements are not both in the dossier",
                           MODEL_FILE)
    if edition < 3:
        if anchor_public_key is None:
            return report.fail("model_mismatch", "no bpc of this edition made unsigned dossiers", MODEL_FILE)
        report.warnings.append(Finding("older_edition", f"made with the rules of edition {edition}: one passing test was "
                                       "enough for a requirement, even when another was skipped, and results of "
                                       "another commit counted", MODEL_FILE))
    if edition > 2:
        brd = _json_or_none(contents[BRD_COPY])
        listed = brd.get("requirements") if isinstance(brd, dict) else brd
        shows, repeated = bool(law_paths) and _has_proposed(listed), _repeated(listed)
        if edition == 5 and not repeated:
            return report.fail("model_mismatch", "edition 5 is only for a dossier whose requirements share an id, and "
                               "in this one none do", MODEL_FILE)
        if edition < 5 and repeated:
            report.warnings.append(Finding("repeated_ids", f"{sum(repeated.values())} requirements share an id with another, "
                                           "so one test can count for several of them", BRD_COPY))
        if edition == 4 and not shows:
            return report.fail("model_mismatch", "edition 4 is only for a dossier that shows references an agent "
                               "proposed, and this one has none", MODEL_FILE)
        if edition == 3 and shows:
            report.warnings.append(Finding("proposed_references", "an agent chose references to a law that no person "
                                           "has confirmed, and this dossier's tables do not say so", BRD_COPY))
    commit = model["build"].get("commit")
    if commit is not None and not (isinstance(commit, str) and _COMMIT_RE.fullmatch(commit)):
        return report.fail("model_mismatch", "the model's commit is not a git commit id", MODEL_FILE)
    fingerprint = model["build"].get("fingerprint")
    if fingerprint is not None and not isinstance(fingerprint, str):
        return report.fail("model_mismatch", "the model's code fingerprint is not text", MODEL_FILE)
    evidence = dict(
        state=_json_or_none(contents[STATE_COPY]), brd=_json_or_none(contents[BRD_COPY]),
        state_raw=contents[STATE_COPY], brd_raw=contents[BRD_COPY],
        runs=[(p, contents[p]) for p in run_paths], scans=[(p, contents[p]) for p in scan_paths],
        attachments=[(p, contents[p]) for p in attach_paths],
        created_at=manifest["created_at"], commit=commit, public_key=anchor_public_key,
        checks=[(p, contents[p], op, contents[op] if op else None) for p, op in check_paths],
        designs=[(p, contents[p]) for p in design_paths], fingerprint=fingerprint, laws=[(p, contents[p]) for p in law_paths],
        controls_raw=contents.get(CONTROLS_COPY))
    try:
        expected = assemble(**evidence, edition=edition)
        if edition > 2:
            earlier, newest = _around_6(evidence, edition)
            differs = _outcome(earlier, evidence) != _outcome(newest, evidence)
            if edition == 6 and not differs:
                return report.fail("model_mismatch", "edition 6 is only for a dossier in which comparing the whole names of tests "
                                   "and files changes the outcome, and in this one it does not", MODEL_FILE)
            if edition < 6 and differs:
                report.warnings.append(Finding("compared_names", "a test or file has a long name or one with another spelling, such "
                                               "as a leading ./, and this edition did not compare it in full: a change or a "
                                               "failure of that test may not have counted, or a pass that proves nothing may have", MODEL_FILE))
    except DossierError as exc:
        return report.fail("model_mismatch", f"the evidence cannot be read again: {exc}", MODEL_FILE)
    # Compared as bytes, not as parsed values: JSON equality would let true stand for 1 and a duplicate key
    # hide its first value.
    if model_json(expected) != contents[MODEL_FILE]:
        diffs = _first_difference(model, expected) or [f"{MODEL_FILE} is not byte for byte what the evidence yields"]
        for diff in diffs:
            report.fail("model_mismatch", diff, MODEL_FILE)
        return report
    if expected["build"]["id"] != manifest["build_id"]:
        return report.fail("model_mismatch", "the manifest names another build", SIG_FILE)
    if render_markdown(expected).encode("utf-8") != contents[DOC_FILE]:
        return report.fail("document_mismatch", f"{DOC_FILE} is not what {MODEL_FILE} renders to", DOC_FILE)

    s = expected["summary"]
    report.stats.update({"project": expected["build"]["project"], "requirements": s["requirements"],
                         "proven": s["proven"], "failing": s["failing"], "no_passing_run": s["no_passing_run"]})
    if s.get("unreviewed"):
        report.stats["unreviewed"] = s["unreviewed"]
    if expected.get("checks"):
        report.stats.update({"checks": len(expected["checks"]),
                             "checks_refused": sum(c["verdict"] == "refused" for c in expected["checks"])})
    if "laws" in expected and BUILD_CONTROLS.read_bytes() != contents[CONTROLS_COPY]:
        report.warnings.append(Finding("controls_differ", "these build controls are not the ones this bpc ships; the "
                                       "states of the laws follow the copy", CONTROLS_COPY))
    for law in expected.get("laws", []):
        report.stats.setdefault("laws", {})[law["id"]] = {
            k: law[k] for k in ("text_version", "counts", "shown_by", "proposed") if k in law}
        if law_file(law["id"]) != contents[law["path"]]:
            mine = L.installed().get(law["id"])
            here = {e.id: e for e in mine.entries} if mine else {}
            copy = {e.id: e for e in L.parse_law(contents[law["path"]], law["id"], installed_file=False).entries}
            other = [e for e in [*copy, *(here.keys() - copy)] if copy.get(e) != here.get(e)]
            why = ("this bpc does not ship this law" if not mine else
                   f"not the one this bpc ships; differing entries: {len(other)} ({', '.join(sorted(other)[:5])})" if other else
                   f"not the one this bpc ships; no entry differs, only the file's own data (here: {mine.text_version}, "
                   f"checked on {mine.checked})")
            report.warnings.append(Finding("law_differs", f"this copy ({law['text_version']}): {why}; the states follow "
                                           "the copy", law["path"]))
    if require_complete:
        brd = _json_or_none(contents[BRD_COPY])
        listed = brd["requirements"] if isinstance(brd, dict) else brd
        nameless = len(listed) - len(_ids(listed))
        if nameless:
            report.fail("incomplete", f"{nameless} tracker {'entry has' if nameless == 1 else 'entries have'} no id, so "
                        "nothing shows whether what they ask is met", BRD_COPY)
        for rid, n in _repeated(listed).items():
            report.fail("incomplete", f"{n} requirements share the id {rid}, so no test shows which of them is met", BRD_COPY)
        for row in expected["requirements"]:
            if row["verdict"] != "proven":
                report.fail("incomplete", f"verdict {row['verdict']}", row["id"])
        for path, rid in _open_rules(expected, evidence) if edition > 2 else ():
            report.fail("incomplete", f"design rule {rid} has no passing run that counts", path)
        for c in expected.get("checks", []):
            if c["verdict"] != "passed":
                report.fail("incomplete", f"recorded check {c['check']} refused", c["path"])
    return report


# ---------- command line ----------

def _anchor(value: str) -> bytes | None:
    raw = value
    if not _KEY_RE.fullmatch(value) and Path(value).is_file():
        raw = Path(value).read_text(encoding="utf-8").strip()
    try:
        key = b64url_decode(raw)
    except (ValueError, binascii.Error):
        return None
    return key if len(key) == 32 else None


def cmd_keygen(args: argparse.Namespace) -> int:
    path = Path(args.keyfile)
    if os.path.lexists(path):
        print(f"bpc: {path} already exists; a key is never overwritten", file=sys.stderr)
        return 2
    try:
        signer = FileSigner.load_or_create(path)
    except KeyringError as exc:
        print(f"bpc: {exc}", file=sys.stderr)
        return 1
    print(f"public key: {b64url(signer.public_key)}")
    print(f"key id: {signer.kid}")
    print(f"Keep {path} private. Give readers the public key through a channel they trust.", file=sys.stderr)
    return 0


def _not_proven(s: dict[str, Any]) -> str:
    if not s.get("unreviewed"):
        return f"{s['no_passing_run']} not proven"
    return (f"{s['unreviewed']} passed with a changed test whose review is not recorded, "
            f"{s['no_passing_run']} not proven for other reasons")


def _print_laws(laws: dict[str, dict[str, Any]], out: Any) -> None:
    for law_id, info in laws.items():
        print(_visible(f"{law_id} ({info['text_version']}): {L.summary(info)}. Not a legal opinion; {DOC_FILE} says for "
                       "each entry what the evidence cannot show and what stays a duty."), file=out)


def cmd_build(args: argparse.Namespace) -> int:
    try:
        signer = None if args.unsigned else FileSigner.load(args.key)
    except KeyringError as exc:
        print(f"bpc: cannot use the signing key: {exc}", file=sys.stderr)
        return 1
    try:
        model = build_dossier(args.path, args.out, signer, runs=args.run, scans=args.scan, attachments=args.attach,
                              commit=args.commit, build=args.build, checks=args.check, check_records=args.check_record,
                              designs=args.design, fingerprint=args.fingerprint, laws=args.framework)
    except DossierError as exc:
        print(_visible(f"bpc: {exc}"), file=sys.stderr)
        return 1
    s = model["summary"]
    print(_visible(f"Wrote {args.out}: build {model['build']['id']}, {s['requirements']} requirements: {s['proven']} proven, "
          f"{s['failing']} failing, {_not_proven(s)}"
          + (f"; {len(model['checks'])} recorded checks, {sum(c['verdict'] == 'refused' for c in model['checks'])} "
             f"refused" if model.get("checks") else "") + (f"; signed by key {signer.kid}" if signer else "; UNSIGNED")), file=sys.stderr)
    _print_laws({law["id"]: law for law in model.get("laws", [])}, sys.stderr)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    key = None if args.unsigned else _anchor(args.anchor)
    if key is None and not args.unsigned:
        print("bpc: --anchor must be a base64url Ed25519 public key or a file holding one", file=sys.stderr)
        return 2
    report = verify_dossier(args.dossier, anchor_public_key=key, require_complete=args.require_complete, unsigned=args.unsigned)
    # Without a signature nothing is verified: a script that reads the exit code or "ok" must not take it for that.
    code = (3 if args.unsigned else 0) if report.ok else 1
    if args.json:
        print(json.dumps({"ok": code == 0, "signed": report.signed, "consistent": report.ok, "errors": [vars(f) for f in report.errors],
                          "warnings": [vars(f) for f in report.warnings], "stats": report.stats}, indent=2))
        return code
    for f in report.errors:
        print(_visible(f"ERROR   {f}"))
    for f in report.warnings:
        print(_visible(f"WARNING {f}"))
    s = report.stats
    if "requirements" in s:
        detail = (f"dossier for build {s['build']} (project {s['project']}), {s['files']} files, "
                  f"{s['requirements']} requirements: {s['proven']} proven, {s['failing']} failing, "
                  f"{_not_proven(s)}")
        if "checks" in s:
            detail += f"; {s['checks']} recorded checks, {s['checks_refused']} refused"
    else:
        detail = f"{len(report.errors)} errors"
    good = "UNSIGNED, but consistent with its own evidence" if args.unsigned else "VERIFIED"
    print(_visible(f"{good if report.ok else 'FAILED'}: {detail}"))
    _print_laws(s.get("laws", {}), sys.stdout)
    return code


def add_dossier_command(sub: argparse._SubParsersAction) -> None:
    d = sub.add_parser("dossier", help="signed proof dossier for one build: requirement -> test -> run -> scan -> "
                                       "sign-off, and its offline verifier")
    dsub = d.add_subparsers(dest="dossier_command", required=True)
    k = dsub.add_parser("keygen", help="create an Ed25519 signing key (PEM, 0600) and print its public key")
    k.add_argument("keyfile")
    k.set_defaults(func=cmd_keygen)
    b = dsub.add_parser("build", help="write a dossier, signed or --unsigned, for the conductor build in --path")
    b.add_argument("--path", default=".", help="project directory holding conductor-state.json (default: here)")
    b.add_argument("--build", help="build id to insist on (the conductor's audit session id)")
    how = b.add_mutually_exclusive_group(required=True)
    how.add_argument("--key", help="Ed25519 private key (PEM, readable by its owner only)")
    how.add_argument("--unsigned", action="store_true", help="make a dossier nobody signed, marked UNSIGNED")
    b.add_argument("--out", required=True, help="new directory to write the dossier to")
    b.add_argument("--run", action="append", default=[], metavar="JUNIT", help="recorded test run, JUnit XML "
                   "(repeatable; at least one, or a green --design run, or a check)")
    b.add_argument("--design", action="append", default=[], metavar="RECORD",
                   help="design rules with their tests' red or green run, a bulletproof.design-run.v1 record from "
                        "conductor-kernel's record-run.py (repeatable)")
    b.add_argument("--check", action="append", default=[], metavar="RECORD",
                   help="recorded check run, a bulletproof.recorded-run.v1 record from conductor-kernel's "
                        "scripts/record-run.py; its output file is read from beside it (repeatable)")
    b.add_argument("--check-record", action="append", default=[], metavar="RECORD",
                   help="like --check for a command's record, without its output, which stays out of the dossier; a hook's "
                        "record needs its output (repeatable)")
    b.add_argument("--scan", action="append", default=[], metavar="FILE", help="scan output (repeatable)")
    b.add_argument("--attach", action="append", default=[], metavar="FILE",
                   help="other evidence to cite, e.g. the threat model (repeatable)")
    b.add_argument("--framework", action="append", default=[], metavar="LAW",
                   help="also show what the evidence says about this law, e.g. gdpr-2016-679 (repeatable)")
    b.add_argument("--commit", help="the git commit the build and the run are of")
    b.add_argument("--fingerprint", help="the released code's fingerprint, worked out from the release itself as "
                                         "conductor-dev's build-dossier.py does, not copied from a record: recorded checks "
                                         "and design runs then count by it, not by the commit they name")
    b.set_defaults(func=cmd_build)
    v = dsub.add_parser("verify", help="verify a dossier offline against a pinned public key")
    v.add_argument("dossier", help="dossier directory")
    trust = v.add_mutually_exclusive_group(required=True)
    trust.add_argument("--anchor", help="the signer's public key (base64url), or a file holding it")
    trust.add_argument("--unsigned", action="store_true",
                       help="check an unsigned dossier against its own evidence only; exit 3 when consistent, never 0")
    v.add_argument("--require-complete", action="store_true", help="also fail unless every requirement is proven, every tracker entry has an id "
                   "of its own, every design rule has a passing run that counts and no recorded check was refused")
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.set_defaults(func=cmd_verify)
