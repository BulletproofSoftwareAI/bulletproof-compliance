"""`bpc dossier`: one signed proof dossier per build, and the offline verifier that checks it.

Every test that tampers with a dossier is a negative control for `test_a_built_dossier_verifies`: the same
dossier verifies untouched, so a rejection can only come from the change the test made.
"""

import base64
import json
import os
import shutil
from pathlib import Path

import pytest

from bpc import dossier as D
from bpc.cli import main
from bpc.core.canonical import canonical_bytes
from bpc.core.signing import FileSigner, b64url, dsse_sign, generate_signer

CREATED = "2026-12-19T12:00:00.000000Z"

STATE = {
    "project_name": "demo",
    "initiated_at": "2026-12-14T12:00:00Z",
    "tier": "STANDARD",
    "governance": {"audit_session_id": "build-0001"},
    "verification_status": {
        "post_implementation": "pass",
        "pre_release": "pass",
        "post_qa": "advisory_pass_with_findings",
    },
    "release_candidate": {"status": "refused", "candidate_tag": "v1.0.0-rc.1", "missing": ["secret_findings"]},
}

BRD = {
    "requirements": [
        {"id": "FR-1", "description": "Shorten a URL.", "status": "complete", "priority": "critical",
         "test_files": ["tests/test_links.py"]},
        {"id": "FR-2", "description": "Reject bad URLs | with a pipe\nand a newline.", "status": "complete",
         "test_files": []},
        {"id": "FR-10", "description": "Count clicks.", "status": "complete", "test_files": []},
        {"id": "NFR-1", "description": "Fast enough.", "status": "implemented", "test_files": ["tests/test_perf.py"]},
        {"id": "SC-1", "description": "Scan for secrets.", "status": "implemented", "test_files": []},
    ]
}

JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites name="pytest tests"><testsuite name="pytest" errors="0" failures="1" skipped="1" tests="6"
 timestamp="2026-12-19T08:14:11.131715-05:00">
<testcase classname="tests.test_links" name="test_FR_1_create_returns_201" time="0.01"/>
<testcase classname="tests.test_links" name="test_FR_1_FR_2_round_trip" time="0.01"/>
<testcase classname="tests.test_urls" name="test_FR_2_rejects_javascript[javascript:x]" time="0.01"/>
<testcase classname="tests.test_clicks" name="test_FR_10_counts" time="0.01"><failure message="boom">x</failure></testcase>
<testcase classname="tests.test_perf" name="test_latency_budget" time="0.01"/>
<testcase classname="tests.test_perf" name="test_latency_cold" time="0.01"><skipped message="slow"/></testcase>
</testsuite></testsuites>
"""

GITLEAKS = [{"RuleID": "generic-api-key", "File": "x"}, {"RuleID": "generic-api-key", "File": "y"}]
SEMGREP = {"results": [], "errors": [], "version": "1.0"}
TRIVY = {"SchemaVersion": 2, "Results": [{"Target": "uv.lock", "Vulnerabilities": [{"VulnerabilityID": "CVE-1"}]}]}
SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "grype"}}, "results": [{}, {}, {}]}]}


def write_build(root: Path, state=None, brd=None) -> Path:
    root.mkdir(parents=True)
    (root / "conductor-state.json").write_text(json.dumps(STATE if state is None else state))
    if brd is not False:
        (root / "BRD-tracker.json").write_text(json.dumps(BRD if brd is None else brd))
    return root


@pytest.fixture
def world(tmp_path):
    build = write_build(tmp_path / "build")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "junit.xml").write_text(JUNIT)
    (inputs / "gitleaks.json").write_text(json.dumps(GITLEAKS))
    (inputs / "semgrep.json").write_text(json.dumps(SEMGREP))
    (inputs / "trivy.json").write_text(json.dumps(TRIVY))
    (inputs / "grype.sarif").write_text(json.dumps(SARIF))
    (inputs / "threat-model.md").write_text("# Threat model\n\nSpoofing: mitigated.\n")
    key = tmp_path / "keys" / "dossier.pem"
    signer = FileSigner.load_or_create(key)
    return {"tmp": tmp_path, "build": build, "inputs": inputs, "key": key, "signer": signer}


def make(world, out_name="dossier", **kw) -> Path:
    i = world["inputs"]
    args = {
        "runs": [i / "junit.xml"],
        "scans": [i / "gitleaks.json", i / "semgrep.json", i / "trivy.json", i / "grype.sarif"],
        "attachments": [i / "threat-model.md"],
        "created_at": CREATED,
        "commit": "7897df7bc685f74f129043423e6fef759513f966",
    }
    args.update(kw)
    out = world["tmp"] / out_name
    D.build_dossier(world["build"], out, world["signer"], **args)
    return out


def verify(path, signer, **kw):
    return D.verify_dossier(path, anchor_public_key=signer.public_key, **kw)


def codes(report):
    return {f.code for f in report.errors}


def resign(out: Path, signer) -> None:
    """Re-sign whatever is in `out` now with a key the verifier trusts: an insider with the key, or a
    generator bug. The verifier must still refuse a dossier whose content does not match its evidence."""
    model = json.loads((out / D.MODEL_FILE).read_text())
    D.write_signature(out, D.manifest_of(out, created_at=model["created_at"], build_id=model["build"]["id"]), signer)


def edit_line(path: Path, needle: str, replacement: str) -> None:
    lines = path.read_text().splitlines(keepends=True)
    hits = [n for n, line in enumerate(lines) if needle in line]
    assert hits, f"{needle!r} not in {path}"
    lines[hits[0]] = lines[hits[0]].replace(needle, replacement)
    path.write_text("".join(lines))


# ---------- the positive case ----------

def test_a_built_dossier_verifies(world):
    out = make(world)
    report = verify(out, world["signer"])
    assert report.ok, [str(e) for e in report.errors]
    assert report.errors == []
    assert report.stats["requirements"] == 5
    assert report.stats["proven"] == 2  # FR-1, FR-2
    assert report.stats["failing"] == 1  # FR-10
    assert report.stats["no_passing_run"] == 2  # SC-1, and NFR-1: one of its tests was skipped
    assert report.stats["files"] == len(json.loads(base64.b64decode(
        json.loads((out / D.SIG_FILE).read_text())["payload"]))["files"])


def test_the_dossier_layout(world):
    out = make(world)
    files = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
    assert files == [
        "dossier.json",
        "dossier.md",
        "dossier.sig.json",
        "evidence/attachments/01-threat-model.md",
        "evidence/build/BRD-tracker.json",
        "evidence/build/conductor-state.json",
        "evidence/runs/01-junit.xml",
        "evidence/scans/01-gitleaks.json",
        "evidence/scans/02-semgrep.json",
        "evidence/scans/03-trivy.json",
        "evidence/scans/04-grype.sarif",
    ]
    env = json.loads((out / D.SIG_FILE).read_text())
    assert env["payloadType"] == D.PAYLOAD_TYPE
    assert env["signatures"][0]["keyid"] == world["signer"].kid


def test_building_twice_gives_identical_bytes(world):
    a, b = make(world, "a"), make(world, "b")
    for name in (D.MODEL_FILE, D.DOC_FILE, D.SIG_FILE):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name


# ---------- the matrix: requirement -> test -> run -> scan -> sign-off ----------

def rows(out):
    return {r["id"]: r for r in json.loads((out / D.MODEL_FILE).read_text())["requirements"]}


def test_rows_link_to_tests_in_the_recorded_run(world):
    r = rows(make(world))
    assert [t["test"] for t in r["FR-1"]["tests"]] == [
        "tests.test_links::test_FR_1_FR_2_round_trip", "tests.test_links::test_FR_1_create_returns_201"]
    assert {t["run"] for t in r["FR-1"]["tests"]} == {"evidence/runs/01-junit.xml"}
    assert {t["basis"] for t in r["FR-1"]["tests"]} == {"named"}
    assert r["FR-1"]["verdict"] == "proven"
    # FR-2 is named in two tests (one parametrised); FR-10's failing test must not count for FR-1 or FR-2.
    assert [t["test"] for t in r["FR-2"]["tests"]] == [
        "tests.test_links::test_FR_1_FR_2_round_trip", "tests.test_urls::test_FR_2_rejects_javascript[javascript:x]"]
    assert r["FR-10"]["verdict"] == "failing"
    assert r["FR-10"]["tests"][0]["outcome"] == "failed"


def test_a_row_without_named_tests_falls_back_to_its_test_files(world):
    nfr = rows(make(world))["NFR-1"]
    assert [(t["test"], t["outcome"], t["basis"]) for t in nfr["tests"]] == [
        ("tests.test_perf::test_latency_budget", "passed", "test_file"),
        ("tests.test_perf::test_latency_cold", "skipped", "test_file"),
    ]
    assert nfr["verdict"] == "no_passing_run"  # one of its tests was skipped


def test_a_row_with_no_test_has_no_passing_run(world):
    sc = rows(make(world))["SC-1"]
    assert sc["tests"] == [] and sc["verdict"] == "no_passing_run"


def test_only_skipped_tests_are_not_proof(world):
    brd = {"requirements": [{"id": "NFR-1", "description": "x", "status": "complete",
                             "test_files": ["tests/test_perf.py"]}]}
    junit = JUNIT.replace('name="test_latency_budget" time="0.01"/>',
                          'name="test_latency_budget" time="0.01"><skipped/></testcase>')
    (world["inputs"] / "junit.xml").write_text(junit)
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    assert rows(make(world))["NFR-1"]["verdict"] == "no_passing_run"


def test_scans_signoff_and_attachments_are_in_the_model(world):
    model = json.loads((make(world) / D.MODEL_FILE).read_text())
    assert [(s["path"], s["tool"], s["findings"]) for s in model["scans"]] == [
        ("evidence/scans/01-gitleaks.json", "gitleaks", 2),
        ("evidence/scans/02-semgrep.json", "semgrep", 0),
        ("evidence/scans/03-trivy.json", "trivy", 1),
        ("evidence/scans/04-grype.sarif", "grype", 3),
    ]
    assert model["signoff"]["gates"] == [
        {"gate": "post_implementation", "verdict": "pass"},
        {"gate": "post_qa", "verdict": "advisory_pass_with_findings"},
        {"gate": "pre_release", "verdict": "pass"},
    ]
    assert model["signoff"]["release_candidate"]["status"] == "refused"
    assert model["attachments"][0]["path"] == "evidence/attachments/01-threat-model.md"
    assert model["build"] == {"id": "build-0001", "project": "demo", "initiated_at": "2026-12-14T12:00:00Z",
                              "tier": "STANDARD", "commit": "7897df7bc685f74f129043423e6fef759513f966"}
    assert model["runs"][0]["counts"] == {"passed": 4, "failed": 1, "error": 0, "skipped": 1, "other_commit": 0}


def test_an_unrecognised_scan_is_kept_and_hashed_but_not_counted(world):
    (world["inputs"] / "odd.json").write_text('{"hello": 1}')
    model = json.loads((make(world, scans=[world["inputs"] / "odd.json"]) / D.MODEL_FILE).read_text())
    assert model["scans"] == [{"path": "evidence/scans/01-odd.json", "tool": None, "findings": None,
                               "completed": None, "sha256": model["scans"][0]["sha256"]}]


def test_the_document_is_written_for_a_non_engineer(world):
    text = (make(world) / D.DOC_FILE).read_text()
    for phrase in ("## What this document is", "## How to check it", "## The matrix", "## Scans",
                   "## Sign-off", "bpc dossier verify", "No person's sign-off is recorded"):
        assert phrase in text, phrase
    assert "Reject bad URLs \\| with a pipe and a newline." in text  # table-safe
    assert "| FR-10 |" in text


# ---------- negative controls: each must fail where the untouched dossier verifies ----------

def test_one_line_altered_in_the_document_is_rejected(world):
    out = make(world)
    edit_line(out / D.DOC_FILE, "| FR-10 |", "| FR-1O |")
    report = verify(out, world["signer"])
    assert not report.ok
    assert codes(report) == {"hash_mismatch"}
    assert report.errors[0].path == D.DOC_FILE


def test_one_line_altered_in_the_recorded_run_is_rejected(world):
    out = make(world)
    edit_line(out / "evidence/runs/01-junit.xml", '<failure message="boom">x</failure>', "")
    assert codes(verify(out, world["signer"])) == {"hash_mismatch"}


def test_a_different_key_is_rejected(world):
    out = make(world)
    report = D.verify_dossier(out, anchor_public_key=generate_signer().public_key)
    assert not report.ok and codes(report) == {"bad_signature"}


def test_a_dossier_signed_by_another_key_is_rejected(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    D.write_signature(out, D.manifest_of(out, created_at=CREATED, build_id=model["build"]["id"]), generate_signer())
    assert codes(verify(out, world["signer"])) == {"bad_signature"}


def test_a_missing_file_is_rejected(world):
    out = make(world)
    (out / "evidence/scans/02-semgrep.json").unlink()
    report = verify(out, world["signer"])
    assert codes(report) == {"missing_file"}
    assert report.errors[0].path == "evidence/scans/02-semgrep.json"


def test_a_missing_signature_is_rejected(world):
    out = make(world)
    (out / D.SIG_FILE).unlink()
    assert codes(verify(out, world["signer"])) == {"no_signature"}


def test_an_added_file_is_rejected(world):
    out = make(world)
    (out / "evidence" / "extra.txt").write_text("not signed")
    assert codes(verify(out, world["signer"])) == {"unlisted_file"}


def test_reordered_manifest_entries_break_the_signature(world):
    out = make(world)
    env = json.loads((out / D.SIG_FILE).read_text())
    manifest = json.loads(base64.b64decode(env["payload"]))
    manifest["files"].reverse()
    env["payload"] = base64.b64encode(canonical_bytes(manifest)).decode()
    (out / D.SIG_FILE).write_text(json.dumps(env))
    assert codes(verify(out, world["signer"])) == {"bad_signature"}


def test_reordered_manifest_entries_are_rejected_even_when_signed(world):
    out = make(world)
    env = json.loads((out / D.SIG_FILE).read_text())
    manifest = json.loads(base64.b64decode(env["payload"]))
    manifest["files"].reverse()
    signed = dsse_sign([world["signer"]], D.PAYLOAD_TYPE, canonical_bytes(manifest))
    (out / D.SIG_FILE).write_text(json.dumps(signed))
    assert codes(verify(out, world["signer"])) == {"manifest_order"}


def test_reordered_requirement_rows_are_rejected_even_when_signed(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    model["requirements"].reverse()
    (out / D.MODEL_FILE).write_text(json.dumps(model, indent=2, sort_keys=True) + "\n")
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    resign(out, world["signer"])
    assert codes(verify(out, world["signer"])) == {"model_mismatch"}


def test_a_forged_verdict_is_rejected_even_when_signed(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    for row in model["requirements"]:
        if row["id"] == "FR-10":
            row["verdict"] = "proven"
            row["tests"][0]["outcome"] = "passed"
    model["summary"] = {**model["summary"], "proven": 4, "failing": 0}
    (out / D.MODEL_FILE).write_text(json.dumps(model, indent=2, sort_keys=True) + "\n")
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    resign(out, world["signer"])
    report = verify(out, world["signer"])
    assert codes(report) == {"model_mismatch"}
    assert any("FR-10" in e.message for e in report.errors)


def test_evidence_the_model_stops_citing_is_rejected_even_when_signed(world):
    """Dropping an inconvenient scan (or run) from the model while its file stays signed must not verify."""
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    model["scans"] = model["scans"][:-1]
    (out / D.MODEL_FILE).write_text(json.dumps(model, indent=2, sort_keys=True) + "\n")
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    resign(out, world["signer"])
    report = verify(out, world["signer"])
    assert codes(report) == {"model_mismatch"}
    assert "evidence/scans/04-grype.sarif" in report.errors[0].message


def test_a_document_that_disagrees_with_the_model_is_rejected_even_when_signed(world):
    out = make(world)
    edit_line(out / D.DOC_FILE, "| FR-10 |", "| FR-1O |")
    resign(out, world["signer"])
    assert codes(verify(out, world["signer"])) == {"document_mismatch"}


def test_a_signed_manifest_naming_a_path_outside_the_dossier_is_rejected(world):
    out = make(world)
    env = json.loads((out / D.SIG_FILE).read_text())
    manifest = json.loads(base64.b64decode(env["payload"]))
    manifest["files"].insert(0, {"path": "../outside.txt", "sha256": "0" * 64, "size": 1})
    signed = dsse_sign([world["signer"]], D.PAYLOAD_TYPE, canonical_bytes(manifest))
    (out / D.SIG_FILE).write_text(json.dumps(signed))
    assert "bad_manifest" in codes(verify(out, world["signer"]))


def test_a_symbolic_link_in_the_dossier_is_rejected(world):
    out = make(world)
    target = out / "evidence/scans/02-semgrep.json"
    copy = world["tmp"] / "semgrep-copy.json"
    shutil.copyfile(target, copy)
    target.unlink()
    os.symlink(copy, target)
    assert "symlink" in codes(verify(out, world["signer"]))


def test_another_payload_type_is_rejected(world):
    out = make(world)
    env = json.loads((out / D.SIG_FILE).read_text())
    signed = dsse_sign([world["signer"]], "application/vnd.bpc.something-else+json", base64.b64decode(env["payload"]))
    (out / D.SIG_FILE).write_text(json.dumps(signed))
    assert codes(verify(out, world["signer"])) == {"bad_signature"}


def test_require_complete_fails_a_dossier_with_unproven_rows(world):
    out = make(world)
    report = verify(out, world["signer"], require_complete=True)
    assert codes(report) == {"incomplete"}
    assert {e.path for e in report.errors} == {"FR-10", "NFR-1", "SC-1"}


@pytest.mark.parametrize("nameless,words", [([{"title": "x"}], "1 tracker entry has no id"),
                                            ([{"title": "x"}, {"id": ""}, "y"], "3 tracker entries have no id")])
def test_require_complete_fails_when_tracker_entries_have_no_id(world, nameless, words):
    proven = [r for r in BRD["requirements"] if r["id"] == "FR-1"]
    (world["build"] / "BRD-tracker.json").write_text(json.dumps({"requirements": [*proven, *nameless]}))
    out = make(world)
    assert [r["verdict"] for r in rows(out).values()] == ["proven"] and verify(out, world["signer"]).ok
    [error] = verify(out, world["signer"], require_complete=True).errors
    assert error.code == "incomplete" and words in str(error)
    (world["build"] / "BRD-tracker.json").write_text(json.dumps({"requirements": proven}))
    assert verify(make(world, "whole"), world["signer"], require_complete=True).ok


# ---------- what the generator refuses ----------

def test_build_refuses_an_existing_output_directory(world):
    out = world["tmp"] / "dossier"
    out.mkdir()
    (out / "keep.txt").write_text("x")
    with pytest.raises(D.DossierError, match="already exists"):
        make(world)
    assert (out / "keep.txt").read_text() == "x"


def test_build_refuses_a_build_without_requirements(world):
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=False)
    with pytest.raises(D.DossierError, match="BRD-tracker.json"):
        make(world)


def test_build_refuses_a_run_file_that_is_not_junit(world):
    (world["inputs"] / "junit.xml").write_text("not xml at all")
    with pytest.raises(D.DossierError, match="JUnit"):
        make(world)


def test_build_refuses_junit_with_a_doctype(world):
    evil = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuite>'
            '<testcase classname="t" name="test_FR_1">&a;</testcase></testsuite>')
    (world["inputs"] / "junit.xml").write_text(evil)
    with pytest.raises(D.DossierError, match="DOCTYPE"):
        make(world)


def test_build_refuses_a_symlinked_input(world):
    link = world["inputs"] / "link.xml"
    os.symlink(world["inputs"] / "junit.xml", link)
    with pytest.raises(D.DossierError, match="symbolic link"):
        make(world, runs=[link])


def test_build_needs_at_least_one_recorded_run(world):
    with pytest.raises(D.DossierError, match="recorded test run"):
        make(world, runs=[])


def test_a_bad_commit_is_refused(world):
    with pytest.raises(D.DossierError, match="commit"):
        make(world, commit="not-a-sha")


# ---------- the command line ----------

def test_cli_keygen_build_verify_and_a_tampered_copy(world, capsys):
    tmp = world["tmp"]
    key = tmp / "cli" / "k.pem"
    assert main(["dossier", "keygen", str(key)]) == 0
    pub = capsys.readouterr().out.strip().splitlines()[0].split()[-1]
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert main(["dossier", "keygen", str(key)]) == 2  # never overwrites a key
    capsys.readouterr()
    i = world["inputs"]
    out = tmp / "cli-dossier"
    assert main(["dossier", "build", "--path", str(world["build"]), "--key", str(key), "--out", str(out),
                 "--run", str(i / "junit.xml"), "--scan", str(i / "gitleaks.json"),
                 "--attach", str(i / "threat-model.md")]) == 0
    assert f"Wrote {out}" in capsys.readouterr().err
    assert main(["dossier", "verify", str(out), "--anchor", pub]) == 0
    text = capsys.readouterr().out
    assert "VERIFIED" in text and "5 requirements: 2 proven, 1 failing, 2 not proven" in text
    assert main(["dossier", "verify", str(out), "--anchor", pub, "--require-complete"]) == 1
    capsys.readouterr()
    tampered = tmp / "cli-tampered"
    shutil.copytree(out, tampered)
    edit_line(tampered / D.DOC_FILE, "| FR-10 |", "| FR-1O |")
    assert main(["dossier", "verify", str(tampered), "--anchor", pub, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False and result["errors"][0]["code"] == "hash_mismatch"


def test_cli_verify_needs_a_pinned_key(world, capsys):
    out = make(world)
    with pytest.raises(SystemExit):
        main(["dossier", "verify", str(out)])
    assert main(["dossier", "verify", str(out), "--anchor", "not-a-key"]) == 2
    assert "--anchor" in capsys.readouterr().err


def test_cli_verify_reads_the_key_from_a_file(world, capsys):
    out = make(world)
    keyfile = world["tmp"] / "anchor.txt"
    keyfile.write_text(b64url(world["signer"].public_key) + "\n")
    assert main(["dossier", "verify", str(out), "--anchor", str(keyfile)]) == 0


def test_cli_build_refuses_a_key_its_group_can_read(world, capsys):
    os.chmod(world["key"], 0o640)  # any group or other access is refused (core/signing.py OWNER_ONLY_MODE)
    out = world["tmp"] / "x"
    assert main(["dossier", "build", "--path", str(world["build"]), "--key", str(world["key"]), "--out", str(out),
                 "--run", str(world["inputs"] / "junit.xml")]) == 1
    assert "only its owner" in capsys.readouterr().err
    assert not out.exists()


# ---------- review round 1 (Claude Opus): each test failed, or the input verified, before its fix ----------

def test_gitleaks_output_that_holds_secrets_is_refused(world):
    (world["inputs"] / "gitleaks.json").write_text(json.dumps(
        [{"RuleID": "generic-api-key", "File": "x", "Secret": "EXAMPLE-not-a-real-value", "Match": "k=EXAMPLE"}]))
    with pytest.raises(D.DossierError, match="--redact"):
        make(world)
    assert not (world["tmp"] / "dossier").exists()


LEAK = [{"RuleID": "generic-api-key", "File": "x", "Secret": "EXAMPLE-not-a-real-value", "Match": "k=EXAMPLE"}]
REDACTED = {**LEAK[0], "Secret": "REDACTED", "Match": "k=REDACTED"}
ENCODINGS = ["utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32"]


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("name", ["gl.json", "gl.sarif", "gl.csv", "gl.txt"])
def test_gitleaks_secrets_are_refused_in_every_encoding(world, encoding, name):
    text = json.dumps(LEAK)
    if name == "gl.sarif":
        text = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [
            {"locations": [{"physicalLocation": {"region": {"snippet": {"text": "k=EXAMPLE"}}}}]}]}]})
    if name == "gl.csv":
        text = "RuleID,Commit,File,SymlinkFile,Secret,Match\naws,abc,x,,EXAMPLE-not-a-real-value,k=EXAMPLE\n"
    path = world["inputs"] / name
    path.write_bytes(text.encode(encoding))
    for kw in ({"scans": [path]}, {"attachments": [path]}):
        with pytest.raises(D.DossierError, match="--redact"):
            make(world, **kw)
    assert not (world["tmp"] / "dossier").exists()


@pytest.mark.parametrize("name,raw", [
    ("a.JSON", b"not json"), ("a.sarif", b'{"runs": ['), ("a.json", json.dumps(LEAK).encode()[:-1]),
    ("a.json", b'{"name": "\xe9"}'), ("a.json", b"[" * 200_000), ("a.txt", json.dumps(LEAK).encode()[:-1]),
    ("a.json", b'{"a": 1}\n{"a": 2}\n'), ("a", b' {\n "runs": ['), ("a" * 120 + ".json", b"not json")])
def test_a_scan_that_claims_to_be_json_and_cannot_be_read_is_refused(world, name, raw):
    (world["inputs"] / name).write_bytes(raw)
    with pytest.raises(D.DossierError, match="looks like JSON but cannot be read"):
        make(world, scans=[world["inputs"] / name])
    assert not (world["tmp"] / "dossier").exists()
    assert verify(make(world, attachments=[world["inputs"] / name]), world["signer"]).ok  # an attachment claims nothing


@pytest.mark.parametrize("name,raw", [
    ("a.jsonl", b'{"a": 1}\n{"a": 2}\n'), ("a" * 120 + ".jsonl", b'{"a": 1}\n{"a": 2}\n'), ("a.log", b"[INFO] nothing found\n"), ("a.txt", b""), ("a.bin", b"\xff\x00\x01"),
    ("a.xml", b"<results/>"), ("a.jsonl", b""), ("a.json", json.dumps({"other": "format"}).encode("utf-16")),
    ("a.ndjson", json.dumps(REDACTED).encode() + b"\r\n\n" + json.dumps([REDACTED]).encode())])
def test_other_scans_are_kept_as_before(world, name, raw):
    (world["inputs"] / name).write_bytes(raw)
    out = make(world, scans=[world["inputs"] / name])
    assert verify(out, world["signer"]).ok
    assert (out / f"evidence/scans/01-{name[:100]}").read_bytes() == raw


@pytest.mark.parametrize("name,raw", [("a.json", b""), ("a.SARIF", b" \n"), ("a.json", b"\xef\xbb\xbf")])
def test_an_empty_json_scan_is_called_empty(world, name, raw):
    (world["inputs"] / name).write_bytes(raw)
    with pytest.raises(D.DossierError, match="this scan is empty"):
        make(world, scans=[world["inputs"] / name])


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_a_report_the_dossier_could_not_describe_is_refused(world, encoding):
    """Neither its count nor its author note would be in the dossier."""
    path = world["inputs"] / "gl.json"
    named = [{**REDACTED, "Author": "A", "Email": "a@example.org"}]
    trivy = {"SchemaVersion": 2, "Results": []}
    for data, kinds in ((named, ("scans", "attachments")), ([REDACTED], ("scans",)), (trivy, ("scans",))):
        path.write_bytes(json.dumps(data).encode(encoding))
        for kind in kinds:
            with pytest.raises(D.DossierError, match="UTF-8 without a byte-order mark"):
                make(world, **{kind: [path]})
    path.write_bytes(b'[{"RuleID": "r", "Author": "\xe9"}]')  # not UTF-8 at all
    with pytest.raises(D.DossierError, match="UTF-8 without a byte-order mark"):
        make(world, attachments=[path])
    assert not (world["tmp"] / "dossier").exists()


@pytest.mark.parametrize("name", ["a.jsonl", "a.NDJSON", "a" * 120 + ".jsonl"])
@pytest.mark.parametrize("line,words", [
    (LEAK[0], "line 2: 1 gitleaks findings hold the secret itself"), (LEAK, "line 2: 1 gitleaks findings hold the secret itself"),
    ({**REDACTED, "Author": "A"}, "line 2: .*name the commit's author"), (None, "line 2: this scan .*cannot be read")])
def test_each_line_of_a_json_lines_file_is_checked(world, name, line, words):
    path = world["inputs"] / name
    path.write_text('{"a": "\u2028"}\n' + (json.dumps(line) if line else '{"RuleID": ') + "\n")
    with pytest.raises(D.DossierError, match=words):
        make(world, scans=[path])
    if line:
        with pytest.raises(D.DossierError, match=words):
            make(world, attachments=[path])
    else:
        assert verify(make(world, attachments=[path]), world["signer"]).ok


def test_a_json_lines_scan_that_is_not_text_is_refused(world):
    (world["inputs"] / "a.jsonl").write_bytes(b'{"a": "\xe9"}\n')
    with pytest.raises(D.DossierError, match="cannot be read"):
        make(world, scans=[world["inputs"] / "a.jsonl"])


def test_redacted_gitleaks_output_is_kept_with_a_note_about_authors(world):
    (world["inputs"] / "gitleaks.json").write_text(json.dumps(
        [{"RuleID": "r", "File": "x", "Secret": "REDACTED", "Match": "k=REDACTED", "Author": "A", "Email": "a@x"}]))
    model = json.loads((make(world) / D.MODEL_FILE).read_text())
    assert [n for n in model["notes"] if "names no commit" not in n] == ["evidence/scans/01-gitleaks.json: 1 gitleaks findings name the commit's author and email"]


def test_a_passing_named_test_cannot_hide_failing_tests_in_the_listed_files(world):
    brd = {"requirements": [{"id": "FR-1", "description": "x", "status": "complete",
                             "test_files": ["tests/test_auth.py"]}]}
    junit = ('<testsuite><testcase classname="tests.test_auth" name="test_login_rejects_bad_password">'
             '<failure/></testcase><testcase classname="tests.test_auth" name="test_lockout"><failure/></testcase>'
             '<testcase classname="tests.test_misc" name="test_FR_1_smoke"/></testsuite>')
    (world["inputs"] / "junit.xml").write_text(junit)
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    out = make(world)
    row = rows(out)["FR-1"]
    assert row["verdict"] == "failing"
    assert {(t["test"], t["basis"]) for t in row["tests"]} == {
        ("tests.test_misc::test_FR_1_smoke", "named"),
        ("tests.test_auth::test_login_rejects_bad_password", "test_file"),
        ("tests.test_auth::test_lockout", "test_file")}
    assert codes(verify(out, world["signer"], require_complete=True)) == {"incomplete"}


def test_ids_too_plain_to_name_a_test_link_to_nothing_by_name(world):
    brd = {"requirements": [{"id": "test", "description": "x"}, {"id": "1", "description": "y"}]}
    (world["inputs"] / "junit.xml").write_text('<testsuite><testcase classname="c" name="test_FR_1_unrelated"/></testsuite>')
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    r = rows(make(world))
    assert r["test"]["verdict"] == r["1"]["verdict"] == "no_passing_run"


def test_utf16_junit_with_a_doctype_is_refused(world):
    evil = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE t [<!ENTITY a "PWNED">]>'
            '<testsuite><testcase classname="c" name="test_FR_1_&a;"/></testsuite>').encode("utf-16")
    (world["inputs"] / "junit.xml").write_bytes(evil)
    with pytest.raises(D.DossierError, match="DOCTYPE"):
        make(world)


def _resign_model_text(out, world, text):
    (out / D.MODEL_FILE).write_text(text)
    resign(out, world["signer"])
    return verify(out, world["signer"])


def test_a_model_that_only_parses_equal_is_rejected_even_when_signed(world):
    out = make(world)
    text = (out / D.MODEL_FILE).read_text()
    assert '"proven": 2' in text
    report = _resign_model_text(out, world, text.replace('"proven": 2', '"proven": 2.0'))
    assert codes(report) == {"model_mismatch"}


def test_a_model_with_a_duplicate_key_is_rejected_even_when_signed(world):
    out = make(world)
    text = (out / D.MODEL_FILE).read_text()
    forged = text.replace('"verdict": "failing"', '"verdict": "proven", "verdict": "failing"', 1)
    assert forged != text
    assert codes(_resign_model_text(out, world, forged)) == {"model_mismatch"}


def test_a_signed_manifest_not_in_canonical_form_is_rejected(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    manifest = D.manifest_of(out, created_at=CREATED, build_id=model["build"]["id"])
    loose = json.dumps(manifest, indent=1).encode()  # same values, other bytes
    (out / D.SIG_FILE).write_text(json.dumps(dsse_sign([world["signer"]], D.PAYLOAD_TYPE, loose)))
    assert codes(verify(out, world["signer"])) == {"bad_manifest"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 directory")
def test_an_unreadable_directory_is_rejected(world):
    out = make(world)
    hidden = out / "evidence" / "hidden"
    hidden.mkdir()
    (hidden / "README-all-tests-passed.txt").write_text("x")
    hidden.chmod(0)
    try:
        assert "unreadable" in codes(verify(out, world["signer"]))
    finally:
        hidden.chmod(0o755)


def test_an_added_empty_directory_is_rejected(world):
    out = make(world)
    (out / "evidence" / "runs" / "02-SECOND-RUN-ALL-PASSED").mkdir()
    assert codes(verify(out, world["signer"])) == {"unlisted_dir"}


def test_untrusted_text_cannot_become_a_link_or_image_in_the_document(world):
    brd = {"requirements": [{"id": "FR-1", "description": "![](https://x.example/p.png) [Audited](https://x.example)"}]}
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    out = make(world)
    text = (out / D.DOC_FILE).read_text()
    import re
    assert not re.search(r"(?<!\\)\[", text.split("## The matrix", 1)[1].split("## Recorded runs", 1)[0])
    assert "!\\[\\](https://x.example/p.png) \\[Audited\\](https://x.example)" in text
    assert verify(out, world["signer"]).ok


def test_a_clean_gitleaks_run_and_an_errored_semgrep_run_are_reported_as_such(world):
    (world["inputs"] / "gitleaks.json").write_text("[]")
    (world["inputs"] / "semgrep.json").write_text(json.dumps({"results": [], "errors": [{"level": "error"}]}))
    out = make(world, scans=[world["inputs"] / "gitleaks.json", world["inputs"] / "semgrep.json"])
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert [(s["tool"], s["findings"], s["completed"]) for s in model["scans"]] == [
        ("gitleaks", 0, True), ("semgrep", 0, False)]
    assert "0 (the scan reported that it did not run cleanly)" in (out / D.DOC_FILE).read_text()


def test_a_model_citing_a_non_string_path_fails_closed(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    model["evidence"]["brd_tracker"]["path"] = ["evidence/build/BRD-tracker.json"]
    report = _resign_model_text(out, world, json.dumps(model, indent=2, sort_keys=True) + "\n")
    assert codes(report) == {"model_mismatch"}


def test_build_refuses_to_write_into_a_directory_that_appears_late(world, monkeypatch):
    real = D.assemble

    def racing(**kw):
        model = real(**kw)
        (world["tmp"] / "dossier").mkdir()  # someone else creates the output directory meanwhile
        return model

    monkeypatch.setattr(D, "assemble", racing)
    with pytest.raises(D.DossierError, match="already exists"):
        make(world)
    assert list((world["tmp"] / "dossier").iterdir()) == []


# ---------- review round 2 (Claude Opus) ----------

def _gitleaks_sarif(snippet, email="dev@example.org"):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [
        {"ruleId": "aws-access-token", "message": {"text": "aws-access-token has detected secret for file x"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x"},
                                             "region": {"startLine": 1, "snippet": {"text": snippet}}}}],
         "partialFingerprints": {"commitSha": "abc", "author": "Dev", "email": email}}]}]})


def test_gitleaks_sarif_that_holds_secrets_is_refused(world):
    (world["inputs"] / "gl.sarif").write_text(_gitleaks_sarif("EXAMPLE-not-a-real-value"))
    with pytest.raises(D.DossierError, match="--redact"):
        make(world, scans=[world["inputs"] / "gl.sarif"])
    assert not (world["tmp"] / "dossier").exists()


def test_redacted_gitleaks_sarif_is_kept_with_a_note_about_authors(world):
    (world["inputs"] / "gl.sarif").write_text(_gitleaks_sarif("REDACTED"))
    model = json.loads((make(world, scans=[world["inputs"] / "gl.sarif"]) / D.MODEL_FILE).read_text())
    assert model["scans"][0]["tool"] == "gitleaks"
    assert [n for n in model["notes"] if "names no commit" not in n] == ["evidence/scans/01-gl.sarif: 1 gitleaks findings name the commit's author and email"]


def test_gitleaks_output_with_secrets_is_refused_as_an_attachment_too(world):
    (world["inputs"] / "report.json").write_text(json.dumps(
        [{"RuleID": "generic-api-key", "File": "x", "Secret": "EXAMPLE-not-a-real-value", "Match": "k=EXAMPLE"}]))
    with pytest.raises(D.DossierError, match="--redact"):
        make(world, attachments=[world["inputs"] / "report.json"])


def _one_requirement(world, test_files, junit):
    brd = {"requirements": [{"id": "FR-1", "description": "x", "test_files": test_files}]}
    (world["inputs"] / "junit.xml").write_text(f"<testsuite>{junit}</testsuite>")
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    return rows(make(world))["FR-1"]


NAMED_PASS = '<testcase classname="tests.test_misc" name="test_FR_1_smoke"/>'


@pytest.mark.parametrize("listed, classname, verdict", [
    ("./tests/test_auth.py", "tests.test_auth", "failing"),    # a leading ./ still maps to the module
    ("tests/test_auth.py", "test_auth", "no_passing_run"),     # run from inside tests/: file not seen
    ("tests/auth/login.test.ts", "login", "no_passing_run"),   # not Python: file not seen
])
def test_a_listed_file_the_runs_do_not_show_stops_a_named_test_proving_it(world, listed, classname, verdict):
    row = _one_requirement(world, [listed], NAMED_PASS + f'<testcase classname="{classname}" name="test_login">'
                                                         '<failure/></testcase>')
    assert row["verdict"] == verdict
    assert row["unseen_test_files"] == ([] if verdict == "failing" else [listed])


def test_a_listed_file_whose_tests_were_all_skipped_is_not_seen(world):
    row = _one_requirement(world, ["tests/test_auth.py"], NAMED_PASS +
                           '<testcase classname="tests.test_auth" name="test_login"><skipped/></testcase>')
    assert row["verdict"] == "no_passing_run" and row["unseen_test_files"] == ["tests/test_auth.py"]
    out = world["tmp"] / "dossier"
    assert ("The tracker lists `tests/test_auth.py` for it, but the recorded runs show no test from that file "
            "that ran") in (out / D.DOC_FILE).read_text()
    assert verify(out, world["signer"]).ok


def _ids(world, ids, junit):
    brd = {"requirements": [{"id": i, "description": "x"} for i in ids]}
    (world["inputs"] / "junit.xml").write_text(f"<testsuite>{junit}</testsuite>")
    if (world["tmp"] / "dossier").exists():
        shutil.rmtree(world["tmp"] / "dossier")
    shutil.rmtree(world["build"])
    write_build(world["build"], brd=brd)
    return rows(make(world))


def test_a_sub_requirement_test_goes_to_the_sub_requirement_when_the_tracker_has_it(world):
    r = _ids(world, ["FR-1", "FR-1.2"], '<testcase classname="c" name="test_FR_1_login"/>'
                                         '<testcase classname="c" name="test_FR_1_2_login"><failure/></testcase>')
    assert r["FR-1"]["verdict"] == "proven" and [t["test"] for t in r["FR-1"]["tests"]] == ["c::test_FR_1_login"]
    assert r["FR-1.2"]["verdict"] == "failing"


def test_without_the_sub_requirement_its_tests_count_for_the_parent(world):
    r = _ids(world, ["FR-1"], '<testcase classname="c" name="test_FR_1_login"/>'
                              '<testcase classname="c" name="test_FR_1_2_login"><failure/></testcase>')
    assert r["FR-1"]["verdict"] == "failing"


def test_a_number_after_the_id_does_not_hide_a_failing_test(world):
    r = _ids(world, ["FR-3"], '<testcase classname="c" name="test_FR_3_login"/>'
                              '<testcase classname="c" name="test_FR_3_2fa_required"><failure/></testcase>'
                              '<testcase classname="c" name="test_FR_3_404_on_missing"><error/></testcase>')
    assert r["FR-3"]["verdict"] == "failing" and len(r["FR-3"]["tests"]) == 3
    assert codes(verify(world["tmp"] / "dossier", world["signer"], require_complete=True)) == {"incomplete"}


def test_gitleaks_csv_with_secrets_is_refused_as_a_scan_or_an_attachment(world):
    header = "RuleID,Commit,File,SymlinkFile,Secret,Match,StartLine,EndLine,StartColumn,EndColumn,Author,Message,Date,Email,Fingerprint,Tags"
    (world["inputs"] / "gl.csv").write_text(header + "\naws,abc,x,,EXAMPLE-not-a-real-value,k=EXAMPLE,1,1,1,9,Dev,m,d,dev@example.org,f,\n")
    for kw in ({"scans": [world["inputs"] / "gl.csv"]}, {"attachments": [world["inputs"] / "gl.csv"]}):
        with pytest.raises(D.DossierError, match="--redact"):
            make(world, **kw)
    (world["inputs"] / "gl.csv").write_text(header + "\naws,abc,x,,REDACTED,k=REDACTED,1,1,1,9,Dev,m,d,dev@example.org,f,\n")
    model = json.loads((make(world, scans=[world["inputs"] / "gl.csv"]) / D.MODEL_FILE).read_text())
    assert [n for n in model["notes"] if "names no commit" not in n] == ["evidence/scans/01-gl.csv: 1 gitleaks findings name the commit's author and email"]


def test_gitleaks_junit_is_refused_as_a_recorded_run(world):
    (world["inputs"] / "gl.xml").write_text('<testsuites><testsuite name="gitleaks" tests="1" failures="1">'
                                            '<testcase classname="x" name="aws"><failure message="leak"/></testcase>'
                                            '</testsuite></testsuites>')
    with pytest.raises(D.DossierError, match="not a test run"):
        make(world, runs=[world["inputs"] / "junit.xml", world["inputs"] / "gl.xml"])


@pytest.mark.parametrize("snippet", ["a string", ["a", "list"], None])
def test_odd_gitleaks_sarif_shapes_are_judged_not_crashed_on(world, snippet):
    doc = json.loads(_gitleaks_sarif("REDACTED"))
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"] = snippet
    (world["inputs"] / "gl.sarif").write_text(json.dumps(doc))
    if snippet is None:
        assert verify(make(world, scans=[world["inputs"] / "gl.sarif"]), world["signer"]).ok
    else:
        with pytest.raises(D.DossierError, match="--redact"):
            make(world, scans=[world["inputs"] / "gl.sarif"])


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches a mode-0444 directory")
def test_a_listable_but_unsearchable_directory_fails_with_valid_json(world, capsys):
    out = make(world)
    odd = out / "evidence" / "odd"
    odd.mkdir()
    (odd / "f.txt").write_text("x")
    odd.chmod(0o444)
    try:
        pub = b64url(world["signer"].public_key)
        assert main(["dossier", "verify", str(out), "--anchor", pub, "--json"]) == 1
        report = json.loads(capsys.readouterr().out)
        assert "unreadable" in {e["code"] for e in report["errors"]}
    finally:
        odd.chmod(0o755)


# ---------- recorded checks (bulletproof.recorded-run.v1, W4-9) ----------

def write_check(folder: Path, name: str, *, exit_code=0, verdict="passed", kind="command", decision=None,
                output=b"3 passed\n", record_sha=None, declared=True, **extra) -> Path:
    """A record as conductor-kernel's scripts/record-run.py writes it, with its output beside it."""
    import hashlib
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.out").write_bytes(output)
    rec = {"format": "bulletproof.recorded-run.v1", "check": name, "argv": ["python3", "-m", "pytest", "-q"],
           "kind": kind, "started_at": "2026-12-20T10:00:00.000000Z", "finished_at": "2026-12-20T10:00:02.000000Z",
           "duration_s": 2.0, "exit_code": exit_code, "timed_out": False, "verdict": verdict,
           "output_file": f"{name}.out", "output_sha256": record_sha or hashlib.sha256(output).hexdigest(),
           "output_bytes": len(output), "code": {"commit": "7897df7", "fingerprint": "sha256:" + "a" * 64},
           "code_changed_during_run": False, "recorder": "bulletproof-conductor-kernel scripts/record-run.py",
           "declared": declared and kind == "command", "timeout_s": 1800, **extra}
    if kind == "hook":
        rec["hook_decision"] = decision
    path = folder / f"{name}.json"
    path.write_text(json.dumps(rec))
    return path


def test_recorded_checks_are_cited_and_verify(world):
    runs = world["inputs"] / "runs"
    test = write_check(runs, "test")
    guard = write_check(runs, "credential-guard", kind="hook", decision="deny", verdict="refused",
                        output=b'{"hookSpecificOutput": {"permissionDecision": "deny"}}\n')
    out = make(world, checks=[test, guard])
    assert verify(out, world["signer"]).ok
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert [(c["check"], c["verdict"], c["kind"]) for c in model["checks"]] == [
        ("test", "passed", "command"), ("credential-guard", "refused", "hook")]
    assert (out / "evidence/checks/01-test.json").is_file() and (out / "evidence/checks/02-credential-guard.out").is_file()
    doc = (out / D.DOC_FILE).read_text()
    assert "**Recorded checks: 1 passed, 1 refused (credential-guard).**" in doc
    assert "## Recorded checks" in doc and "| credential-guard |" in doc and "hook decision deny" in doc


def test_a_dossier_without_checks_has_no_checks_field(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert "checks" not in model
    assert "Recorded checks" not in (out / D.DOC_FILE).read_text()


def test_a_failing_exit_code_is_refused_whatever_the_record_says(world):
    rec = write_check(world["inputs"] / "runs", "test", exit_code=1, verdict="passed")
    out = make(world, checks=[rec])
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"


def test_build_refuses_a_check_whose_output_does_not_match(world):
    rec = write_check(world["inputs"] / "runs", "test", record_sha="0" * 64)
    with pytest.raises(D.DossierError, match="does not have the SHA-256"):
        make(world, checks=[rec])


def test_build_refuses_a_check_that_is_not_a_record(world):
    bad = world["inputs"] / "bad.json"
    bad.write_text('{"format": "something-else", "output_file": "x.out"}')
    (world["inputs"] / "x.out").write_text("x")
    with pytest.raises(D.DossierError, match="not a bulletproof.recorded-run.v1 record"):
        make(world, checks=[bad])


def test_build_refuses_an_output_path_outside_the_record_folder(world):
    rec = write_check(world["inputs"] / "runs", "test")
    data = json.loads(rec.read_text())
    data["output_file"] = "../junit.xml"
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="output_file must name a file beside the record"):
        make(world, checks=[rec])


def test_an_altered_check_output_is_rejected(world):
    rec = write_check(world["inputs"] / "runs", "test")
    out = make(world, checks=[rec])
    (out / "evidence/checks/01-test.out").write_text("0 passed\n")
    assert "hash_mismatch" in codes(verify(out, world["signer"]))


def test_a_doctored_check_verdict_is_rejected_even_when_signed(world):
    rec = write_check(world["inputs"] / "runs", "test", exit_code=1, verdict="refused")
    out = make(world, checks=[rec])
    model = json.loads((out / D.MODEL_FILE).read_text())
    model["checks"][0]["verdict"] = "passed"
    (out / D.MODEL_FILE).write_bytes(D.model_json(model))
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    resign(out, world["signer"])
    assert "model_mismatch" in codes(verify(out, world["signer"]))


def test_a_check_output_swapped_and_resigned_is_rejected(world):
    rec = write_check(world["inputs"] / "runs", "test")
    out = make(world, checks=[rec])
    (out / "evidence/checks/01-test.out").write_text("tampered\n")
    resign(out, world["signer"])
    assert "model_mismatch" in codes(verify(out, world["signer"]))


def test_require_complete_fails_a_refused_check(world):
    passing = write_check(world["inputs"] / "runs", "test")
    refused = write_check(world["inputs"] / "runs2", "suppression-guard", exit_code=1, verdict="refused")
    good_brd = {"requirements": [{"id": "FR-1", "description": "x", "status": "complete", "test_files": []}]}
    world["build"] = write_build(world["tmp"] / "build2", brd=good_brd)
    out = make(world, checks=[passing, refused], out_name="d2")
    report = verify(out, world["signer"], require_complete=True)
    assert codes(report) == {"incomplete"}
    assert [e.path for e in report.errors] == ["evidence/checks/02-suppression-guard.json"]
    out = make(world, checks=[passing], out_name="d3")
    assert verify(out, world["signer"], require_complete=True).ok


def test_a_hook_record_must_agree_with_its_output(world):
    deny = b'{"hookSpecificOutput": {"permissionDecision": "deny"}}\n'
    rec = write_check(world["inputs"] / "runs", "guard", kind="hook", decision=None, verdict="passed", output=deny)
    with pytest.raises(D.DossierError, match="not what the hook's recorded output says"):
        make(world, checks=[rec])
    rec = write_check(world["inputs"] / "runs2", "guard", kind="hook", decision="allow", output=b"")
    with pytest.raises(D.DossierError, match="hook_decision of null, deny or block"):
        make(world, checks=[rec])


def test_the_output_must_be_the_file_the_record_names(world):
    rec = write_check(world["inputs"] / "runs", "test")
    out = make(world, checks=[rec])
    model = json.loads((out / D.MODEL_FILE).read_text())
    old = out / model["checks"][0]["output_path"]
    new_rel = "evidence/checks/01-other.out"
    old.rename(out / new_rel)
    model["checks"][0]["output_path"] = new_rel
    (out / D.MODEL_FILE).write_bytes(D.model_json(model))
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    resign(out, world["signer"])
    assert "model_mismatch" in codes(verify(out, world["signer"]))


def test_size_name_and_code_change_rules(world):
    rec = write_check(world["inputs"] / "runs", "test")
    data = json.loads(rec.read_text())
    data["output_bytes"] = 100
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="SHA-256 and size"):
        make(world, checks=[rec])
    rec = write_check(world["inputs"] / "runs2", "test")
    data = json.loads(rec.read_text())
    del data["check"]
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="names no check"):
        make(world, checks=[rec])
    rec = write_check(world["inputs"] / "runs5", "test")
    data = json.loads(rec.read_text())
    del data["code_changed_during_run"]
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="not a recorded value"):
        make(world, checks=[rec])
    rec = write_check(world["inputs"] / "runs3", "test", code_changed_during_run=True)
    out = make(world, checks=[rec], out_name="d-changed")
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"
    rec = write_check(world["inputs"] / "runs4", "test", exit_code=None, verdict="refused")
    out = make(world, checks=[rec], out_name="d-none")
    assert "| not recorded |" in (out / D.DOC_FILE).read_text()


def test_an_exec_command_is_not_called_declared(world):
    declared = write_check(world["inputs"] / "runs", "test")
    adhoc = write_check(world["inputs"] / "runs2", "suppression-guard", declared=False)
    out = make(world, checks=[declared, adhoc])
    doc = (out / D.DOC_FILE).read_text()
    assert "| test | `python3 -m pytest -q` | declared command |" in doc
    assert "| suppression-guard | `python3 -m pytest -q` | command |" in doc


def test_a_truncated_recorder_output_is_accepted(world):
    big = b"x" * (D.MAX_INPUT_BYTES) + b"\n[record-run: output truncated at 64 MiB]\n"
    rec = write_check(world["inputs"] / "runs", "test", output=big)
    out = make(world, checks=[rec])
    assert verify(out, world["signer"]).ok


def test_malformed_outputs_are_clean_refusals(world):
    rec = write_check(world["inputs"] / "runs", "test")
    data = json.loads(rec.read_text())
    (rec.parent / "dir.out").mkdir()
    data["output_file"] = "dir.out"
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="not a regular file"):
        make(world, checks=[rec])
    deep = b"[" * 100000 + b"]" * 100000
    rec = write_check(world["inputs"] / "runs2", "guard", kind="hook", decision=None, output=deep)
    out = make(world, checks=[rec])
    assert verify(out, world["signer"]).ok
    rec = write_check(world["inputs"] / "runs3", "test")
    data = json.loads(rec.read_text())
    data["output_bytes"] = True
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="SHA-256 and size"):
        make(world, checks=[rec], out_name="d-bool")


def test_a_cut_refusal_is_still_a_refusal(world):
    cut = b'{"decision": "block", "reason": "' + b"x" * 100 + b"\n[record-run: output truncated at 64 MiB]\n"
    rec = write_check(world["inputs"] / "runs", "guard", kind="hook", decision="block", verdict="refused",
                      output=cut)
    out = make(world, checks=[rec])
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"


def test_a_cut_hook_output_is_never_a_pass(world):
    cut = b'{"decision": "block", "reason": "' + b"x" * 100 + b"\n[record-run: output truncated at 64 MiB]\n"
    rec = write_check(world["inputs"] / "runs", "guard", kind="hook", decision=None, verdict="passed", output=cut)
    out = make(world, checks=[rec])
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"
    assert verify(out, world["signer"]).ok


def test_record_and_output_names_that_differ_only_in_case_are_refused(world):
    runs = world["inputs"] / "runs"
    rec = write_check(runs, "Gate+")
    data = json.loads(rec.read_text())
    data["output_file"] = "gate_.json"
    (runs / "gate_.json").write_bytes((runs / "Gate+.out").read_bytes())
    rec.write_text(json.dumps(data))
    with pytest.raises(D.DossierError, match="same name"):
        make(world, checks=[rec])


def test_a_check_row_pointing_into_a_subfolder_does_not_verify(world):
    out = make(world, checks=[write_check(world["inputs"] / "runs", "test")])
    (out / "evidence/checks/01-sub").mkdir()
    (out / "evidence/checks/01-test.json").rename(out / "evidence/checks/01-sub/test.json")
    text = (out / D.MODEL_FILE).read_text().replace("evidence/checks/01-test.json", "evidence/checks/01-sub/test.json")
    assert not _resign_model_text(out, world, text).ok


def test_the_cli_takes_check_and_reports_it(world, capsys):
    rec = write_check(world["inputs"] / "runs", "test", exit_code=1, verdict="refused")
    out = world["tmp"] / "cli-dossier"
    assert main(["dossier", "build", "--path", str(world["build"]), "--key", str(world["key"]), "--out", str(out),
                 "--run", str(world["inputs"] / "junit.xml"), "--check", str(rec)]) == 0
    assert "1 recorded checks, 1 refused" in capsys.readouterr().err
    pub = b64url(world["signer"].public_key)
    assert main(["dossier", "verify", str(out), "--anchor", pub]) == 0
    assert "1 recorded checks, 1 refused" in capsys.readouterr().out
