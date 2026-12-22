"""Evidence beyond pytest's JUnit file: JavaScript runs, design rules, check records without their output, and a
dossier made without a key. Each refusal has the accepted case beside it as its control."""

import json

import pytest
from .test_dossier import CREATED, STATE, codes, make, resign, verify, world, write_build  # noqa: F401

from bpc import dossier as D
from bpc.cli import main

COMMIT = "7897df7bc685f74f129043423e6fef759513f966"
FP = "sha256:" + "a" * 64


def rule(**kw):
    return {"kind": "security", "rule": "an empty name is refused", "requirements": ["FR-1"], "findings": [],
            "file": "tests/test_links.py", "test": "test_refuses_empty", "test_sha256": "b" * 64, "result": "passed",
            "already_met": None, "test_changed_after_red": False, "argv": ["pytest"], "exit_code": 0,
            "started_at": "2026-12-22T01:02:03.000004Z", "duration_s": 0.4, "output_file": "design-0123456789abcdef.out",
            "output_sha256": "c" * 64, "code": {"commit": COMMIT, "fingerprint": FP}, **kw}


def design(tmp, run="green", changed=False, **rules):
    path = tmp / f"design-{run}.json"
    path.write_text(json.dumps({"format": "bulletproof.design-run.v1", "run": run, "recorder": "record-run.py",
                                "code_changed_during_run": changed, "rules": rules}))
    return path


def rows(out):
    return {r["id"]: r for r in json.loads((out / D.MODEL_FILE).read_text())["requirements"]}


def junit(world, *cases):
    p = world["inputs"] / "js.xml"
    p.write_text("<testsuites><testsuite name='js'>" + "".join(
        f"<testcase classname='{c}' name='{n}'>{body}</testcase>" for c, n, body in cases) + "</testsuite></testsuites>")
    return p


def tracker(world, *reqs):
    (world["build"] / D.BRD_FILE).write_text(json.dumps({"requirements": list(reqs)}))


# ---------- JavaScript runs ----------

@pytest.mark.parametrize("name", ["FR-2: rejects bad urls", "links &gt; FR-2 rejects", "[FR-2] rejects", "rejects (FR_2)"])
def test_a_javascript_test_title_that_names_the_requirement_proves_it(world, name):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("links", name, ""))])
    assert rows(out)["FR-2"]["verdict"] == "proven"
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("name", ["FR-20 counts", "XFR-2 counts", "FR 2 counts", "fr-2 counts", "FR-2.1 counts"])
def test_a_title_that_names_another_id_does_not(world, name):
    tracker(world, {"id": "FR-2"}, {"id": "FR-2.1"})
    assert rows(make(world, runs=[junit(world, ("links", name, ""))]))["FR-2"]["verdict"] == "no_passing_run"


def test_a_pytest_parameter_value_names_nothing(world):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("tests.t", "test_shows_text[FR-2]", ""))])
    assert rows(out)["FR-2"]["verdict"] == "no_passing_run"


def test_a_listed_javascript_file_is_matched_by_its_path(world):
    tracker(world, {"id": "FR-2", "test_files": ["./tests/links.test.ts"]},
            {"id": "FR-3", "test_files": ["tests/other.test.ts"]})
    ok = junit(world, ("tests/links.test.ts", "rejects", ""), ("tests/more-links.test.ts", "x", "<failure/>"))
    got = rows(make(world, runs=[ok]))
    assert got["FR-2"]["verdict"] == "proven" and got["FR-3"]["verdict"] == "no_passing_run"
    bad = junit(world, ("tests/links.test.ts", "rejects", "<failure/>"))
    assert rows(make(world, "two", runs=[bad]))["FR-2"]["verdict"] == "failing"


def test_a_dossier_made_before_the_wider_matching_still_verifies(world):
    out = make(world)
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert model["matcher"] == 2
    old = D.assemble(state=STATE, brd=json.loads((out / D.BRD_COPY).read_text()),
                     state_raw=(out / D.STATE_COPY).read_bytes(), brd_raw=(out / D.BRD_COPY).read_bytes(),
                     runs=[(r["path"], (out / r["path"]).read_bytes()) for r in model["runs"]],
                     scans=[(r["path"], (out / r["path"]).read_bytes()) for r in model["scans"]],
                     attachments=[(r["path"], (out / r["path"]).read_bytes()) for r in model["attachments"]],
                     created_at=CREATED, commit=COMMIT, public_key=world["signer"].public_key, matcher=1)
    assert "matcher" not in old
    (out / D.MODEL_FILE).write_bytes(D.model_json(old))
    (out / D.DOC_FILE).write_text(D.render_markdown(old))
    resign(out, world["signer"])
    assert verify(out, world["signer"]).ok
    (out / D.MODEL_FILE).write_bytes(D.model_json({**old, "matcher": 3}))
    resign(out, world["signer"])
    assert "model_mismatch" in codes(verify(out, world["signer"]))


# ---------- every linked test, on this commit ----------

def suites(world, *parts):
    """One JUnit file with one suite per (commit it names or None, test name, body)."""
    p = world["inputs"] / "suites.xml"
    p.write_text("<testsuites>" + "".join(
        "<testsuite>" + (f"<properties><property name='commit' value='{c}'/></properties>" if c else "")
        + f"<testcase classname='t' name='{n}'>{body}</testcase></testsuite>" for c, n, body in parts) + "</testsuites>")
    return p


OTHER = "0" * 40


@pytest.mark.parametrize("parts,verdict", [
    ([(None, "test_FR_2_a", ""), (None, "test_FR_2_b", "")], "proven"),
    ([(None, "test_FR_2_a", ""), (None, "test_FR_2_b", "<skipped/>")], "no_passing_run"),
    ([(COMMIT, "test_FR_2_a", ""), (COMMIT[:12], "test_FR_2_b", "")], "proven"),
    ([(OTHER, "test_FR_2_a", "")], "no_passing_run"),
    ([(COMMIT, "test_FR_2_a", ""), (OTHER, "test_FR_2_b", "")], "no_passing_run"),
    ([(OTHER, "test_FR_2_a", ""), (None, "test_FR_2_b", "")], "no_passing_run"),
    ([(OTHER, "test_FR_2_a", "<failure/>"), (COMMIT, "test_FR_2_a", "")], "proven"),
    ([(OTHER, "test_FR_2_a", ""), (COMMIT, "test_FR_2_a", "<failure/>")], "failing"),
])
def test_every_linked_test_must_pass_on_the_build_s_commit(world, parts, verdict):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[suites(world, *parts)])
    assert rows(out)["FR-2"]["verdict"] == verdict
    assert verify(out, world["signer"]).ok
    doc = (out / D.DOC_FILE).read_text()
    assert ("on another commit than this build's" in doc) == any(c == OTHER for c, *_ in parts)


def test_a_test_skipped_in_one_run_and_passed_in_another_is_proven(world):
    tracker(world, {"id": "FR-2"})
    first = junit(world, ("t", "test_FR_2_a", "<skipped/>"))
    out = make(world, runs=[first, suites(world, (None, "test_FR_2_a", ""))])
    assert rows(out)["FR-2"]["verdict"] == "proven"


@pytest.mark.parametrize("xml", [
    "<testsuites><properties><property name='commit' value='{o}'/></properties><testsuite>{c}</testsuite></testsuites>",
    "<testsuite><testsuite><properties><property name='commit' value='{o}'/></properties>{c}</testsuite></testsuite>",
    "<testsuite><testcase classname='t' name='test_FR_2_a'><properties><property name='commit' value='{o}'/></properties>"
    "</testcase></testsuite>"])
def test_a_commit_named_above_or_on_a_test_counts_for_it(world, xml):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "nested.xml"
    p.write_text(xml.format(o=OTHER, c="<testcase classname='t' name='test_FR_2_a'/>"))
    assert rows(make(world, runs=[p]))["FR-2"]["verdict"] == "no_passing_run"


def test_deeply_nested_suites_are_read(world):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "deep.xml"
    p.write_text("<testsuite>" * 3000 + "<testcase classname='t' name='test_FR_2_a'/>" + "</testsuite>" * 3000)
    assert rows(make(world, runs=[p]))["FR-2"]["verdict"] == "proven"


# ---------- design rules ----------

def test_a_green_rule_proves_its_requirement_without_junit_and_red_is_shown(world):
    tracker(world, {"id": "FR-1", "test_files": ["tests/test_links.py"]}, {"id": "FR-2"})
    tmp = world["inputs"]
    out = make(world, runs=[], designs=[design(tmp, "red", **{"SEC-1": rule(result="failed", exit_code=1)}),
                                        design(tmp, **{"SEC-1": rule()})])
    got = rows(out)
    assert got["FR-1"]["verdict"] == "proven" and got["FR-2"]["verdict"] == "no_passing_run"
    assert got["FR-1"]["tests"] == [{"run": "evidence/design/02-design-green.json", "outcome": "passed",
                                     "test": "tests/test_links.py::test_refuses_empty", "basis": "rule"}]
    doc = (out / D.DOC_FILE).read_text()
    assert "| SEC-1 | security | an empty name is refused | FR-1 |" in doc and "failed, as it must" in doc
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("result,verdict", [("failed", "failing"), ("timeout", "failing"), ("skipped", "no_passing_run"),
                                            ("missing", "no_passing_run"), ("not_started", "no_passing_run")])
def test_a_rule_that_did_not_pass_keeps_its_requirement_unproven_whatever_else_passed(world, result, verdict):
    tracker(world, {"id": "FR-1"})
    both = {"SEC-1": rule(), "SEC-2": rule(test="test_other", result=result)}
    out = make(world, designs=[design(world["inputs"], **both)])
    assert rows(out)["FR-1"]["verdict"] == verdict


def test_a_green_run_that_changed_the_code_proves_nothing(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], changed=True, **{"SEC-1": rule()})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"


def test_a_test_changed_after_its_red_run_is_named(world):
    out = make(world, designs=[design(world["inputs"], **{"SEC-1": rule(test_changed_after_red=True)})])
    assert "the test changed after its first run" in (out / D.DOC_FILE).read_text()


@pytest.mark.parametrize("change", [{"result": "ok"}, {"requirements": "FR-1"}, {"test": 3}, {"test_changed_after_red": 0}])
def test_a_malformed_rule_is_refused(world, change):
    with pytest.raises(D.DossierError, match="SEC-1"):
        make(world, designs=[design(world["inputs"], **{"SEC-1": rule(**change)})])


def test_a_file_that_is_not_a_design_run_is_refused(world):
    with pytest.raises(D.DossierError, match="design-run"):
        make(world, designs=[world["inputs"] / "semgrep.json"])


# ---------- a check record without its output ----------

def record(world, **kw):
    rec = {"format": D.RUN_RECORD_FORMAT, "check": "lint", "argv": ["ruff"], "kind": "command", "exit_code": 0,
           "timed_out": False, "verdict": "passed", "output_file": "lint.out", "output_sha256": "d" * 64,
           "output_bytes": 9, "code": {"commit": COMMIT, "fingerprint": FP}, "code_changed_during_run": False,
           "declared": True, **kw}
    p = world["inputs"] / "lint.json"
    p.write_text(json.dumps(rec))
    return p


def test_a_check_record_without_its_output_is_cited_and_says_so(world):
    out = make(world, runs=[], check_records=[record(world)])
    check = json.loads((out / D.MODEL_FILE).read_text())["checks"][0]
    assert check["verdict"] == "passed" and check["output_path"] is None and check["output_sha256"] == "d" * 64
    assert "not copied" in (out / D.DOC_FILE).read_text()
    assert [p.name for p in (out / D.CHECKS_DIR).iterdir()] == ["01-lint.json"]
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("change", [{"kind": "hook", "hook_decision": None}, {"output_sha256": "x"}])
def test_a_record_that_needs_its_output_or_has_no_hash_is_refused(world, change):
    with pytest.raises(D.DossierError):
        make(world, check_records=[record(world, **change)])


def test_nothing_that_ran_is_still_refused(world):
    with pytest.raises(D.DossierError, match="at least one recorded test run"):
        make(world, runs=[])
    with pytest.raises(D.DossierError, match="at least one recorded test run"):
        make(world, runs=[], designs=[design(world["inputs"], "red", **{"SEC-1": rule(result="failed")})])


# ---------- unsigned ----------

def unsigned(world, name="plain"):
    out = world["tmp"] / name
    assert main(["dossier", "build", "--unsigned", "--path", str(world["build"]), "--out", str(out),
                 "--run", str(world["inputs"] / "junit.xml")]) == 0
    return out


def test_an_unsigned_dossier_says_so_first_and_never_counts_as_verified(world, capsys):
    out = unsigned(world)
    assert "UNSIGNED" in capsys.readouterr().err
    assert "UNSIGNED" in (out / D.DOC_FILE).read_text().splitlines()[0]
    assert "whole folder is signed" not in (out / D.DOC_FILE).read_text()
    assert not (out / D.SIG_FILE).exists()
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 0
    text = capsys.readouterr().out
    assert "UNSIGNED" in text and "VERIFIED" not in text
    assert codes(verify(out, world["signer"])) == {"no_signature"}


@pytest.mark.parametrize("target,old,new", [
    (D.DOC_FILE, "| FR-10 |", "| FR-1O |"), (D.MODEL_FILE, '"failing": 1', '"failing": 0'),
    ("evidence/runs/01-junit.xml", '<failure message="boom">x</failure>', "")])
def test_an_edited_unsigned_dossier_is_refused(world, target, old, new):
    out = unsigned(world)
    text = (out / target).read_text()
    assert old in text
    (out / target).write_text(text.replace(old, new))
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 1


def test_an_added_file_in_an_unsigned_dossier_is_refused(world):
    out = unsigned(world)
    (out / "extra.txt").write_text("x")
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 1


def test_a_signed_dossier_cannot_be_passed_off_as_unsigned(world):
    out = make(world)
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 1
    (out / D.SIG_FILE).unlink()
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 1


def test_a_key_and_unsigned_exclude_each_other(world):
    for argv in (["build", "--unsigned", "--key", "k", "--out", "o"], ["build", "--out", "o"],
                 ["verify", "d", "--unsigned", "--anchor", "a"], ["verify", "d"]):
        with pytest.raises(SystemExit):
            main(["dossier", *argv])
