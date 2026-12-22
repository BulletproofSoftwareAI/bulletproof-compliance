"""Evidence beyond pytest's JUnit file: JavaScript runs, design rules, check records without their output, and a
dossier made without a key. Each refusal has the accepted case beside it as its control."""

import json
import shutil
from pathlib import Path

import pytest
from .test_dossier import codes, make, resign, verify, world  # noqa: F401

from bpc import dossier as D
from bpc.cli import main
from bpc.core.signing import b64url_decode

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


# ---------- dossiers of earlier editions ----------

GOLDEN = Path(__file__).parent / "golden"  # each made by the bpc it is named after, with a key thrown away since
MADE_BY = {"0.2.0": 1, "4f3f2e2": 1, "50491d7": 2, "edition-3": 3}


def golden(name, tmp):
    """(a copy of the stored dossier, the public key it was signed with)."""
    out = tmp / name
    shutil.copytree(GOLDEN / name, out)
    return out, b64url_decode((GOLDEN / "public-key.txt").read_text().strip())


@pytest.mark.parametrize("name", MADE_BY)
def test_a_dossier_of_every_edition_verifies(tmp_path, name):
    out, key = golden(name, tmp_path)
    report = D.verify_dossier(out, anchor_public_key=key)
    assert report.ok, [str(e) for e in report.errors]
    assert D._edition(json.loads((out / D.MODEL_FILE).read_text())) == MADE_BY[name]
    assert {f.code for f in report.warnings} == ({"older_edition"} if MADE_BY[name] < 3 else set())
    edited = (out / D.DOC_FILE).read_text()
    (out / D.DOC_FILE).write_text(edited.replace("Proven |", "Failing |", 1))
    assert codes(D.verify_dossier(out, anchor_public_key=key)) == {"hash_mismatch"}


def test_every_edition_has_a_stored_dossier():
    assert set(MADE_BY.values()) == set(range(1, D.EDITION + 1))


def test_one_more_sentence_in_a_later_edition_leaves_earlier_dossiers_verifiable(tmp_path, monkeypatch):
    today = D.render_markdown
    monkeypatch.setattr(D, "EDITION", 4)
    monkeypatch.setattr(D, "render_markdown", lambda m: today(m) + ("One more sentence.\n" if D._edition(m) > 3 else ""))
    for name in MADE_BY:
        out, key = golden(name, tmp_path)
        assert D.verify_dossier(out, anchor_public_key=key).ok, name


def test_one_more_sentence_without_a_new_edition_is_noticed_here(tmp_path, monkeypatch):
    today = D.render_markdown
    monkeypatch.setattr(D, "render_markdown", lambda m: today(m) + "One more sentence.\n")
    out, key = golden("edition-3", tmp_path)
    assert codes(D.verify_dossier(out, anchor_public_key=key)) == {"document_mismatch"}


def set_model(out, signer, **fields):
    model = {**json.loads((out / D.MODEL_FILE).read_text()), **fields}
    (out / D.MODEL_FILE).write_bytes(D.model_json(model))
    if signer:
        resign(out, signer)


@pytest.mark.parametrize("edition,code", [(4, "newer_edition"), (0, "model_mismatch"), (True, "model_mismatch"),
                                          ("3", "model_mismatch"), (2, "model_mismatch"), (1, "model_mismatch")])
def test_an_edition_that_did_not_make_this_dossier_is_refused(world, edition, code):
    out = make(world)
    set_model(out, world["signer"], edition=edition)
    assert code in codes(verify(out, world["signer"]))


def test_a_text_that_contradicts_the_data_is_refused_whatever_edition_it_claims(world):
    out = make(world)
    text = (out / D.DOC_FILE).read_text()
    (out / D.DOC_FILE).write_text(text.replace("| Failing |", "| Proven |"))
    resign(out, world["signer"])
    assert codes(verify(out, world["signer"])) == {"document_mismatch"}


def test_the_document_says_that_a_link_is_the_builder_s_claim(world):
    assert "That link is the builder's claim" in (make(world) / D.DOC_FILE).read_text()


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


def test_suites_that_name_commits_need_the_build_s_commit(world):
    with pytest.raises(D.DossierError, match="--commit"):
        make(world, runs=[suites(world, (COMMIT, "test_FR_2_a", ""), (OTHER, "test_FR_2_b", ""))], commit=None)


def test_tests_of_another_commit_are_counted_apart(world):
    out = make(world, runs=[suites(world, (OTHER, "test_FR_2_a", ""))])
    counts = json.loads((out / D.MODEL_FILE).read_text())["runs"][0]["counts"]
    assert counts == {"passed": 0, "failed": 0, "error": 0, "skipped": 0, "other_commit": 1}


def test_two_long_names_with_the_same_start_stay_two_tests(world):
    tracker(world, {"id": "FR-2"})
    name = "test_FR_2_" + "x" * 600
    out = make(world, runs=[suites(world, (None, name + "a", ""), (None, name + "b", "<skipped/>"))])
    assert rows(out)["FR-2"]["verdict"] == "no_passing_run" and len(rows(out)["FR-2"]["tests"]) == 2


@pytest.mark.parametrize("cls,verdict", [("tests/api.test.ts", "proven"), ("./tests/api.test.ts", "proven"),
                                         ("tests/api.test.ts.bak", "no_passing_run")])
def test_a_javascript_file_is_matched_whole(world, cls, verdict):
    tracker(world, {"id": "FR-2", "test_files": ["tests/api.test.ts"]})
    assert rows(make(world, runs=[junit(world, (cls, "works", ""))]))["FR-2"]["verdict"] == verdict


def test_a_demand_cannot_be_shown_crossed_out(world):
    tracker(world, {"id": "FR-1", "description": "~~Require a login~~ *now* _please_"})
    assert "| \\~\\~Require a login\\~\\~ \\*now\\* \\_please\\_ |" in (make(world) / D.DOC_FILE).read_text()


@pytest.mark.parametrize("ids,cases,verdicts", [
    (("FR-2", "FR-2.1"), (("FR-2: ok", ""), ("FR-2, FR-2.1: both", "<failure/>")), ("failing", "failing")),
    (("FR-2", "FR-2.1"), (("FR-2.1: ok", ""),), ("no_passing_run", "proven")),
    (("FR-1", "API-FR-1"), (("API-FR-1: ok", ""),), ("no_passing_run", "proven")),
    (("FR-1", "API-FR-1"), (("test_API_FR_1_ok", ""),), ("no_passing_run", "proven")),
    (("FR-1", "API-FR-1"), (("test_FR_1_and_API_FR_1", ""),), ("proven", "proven")),
])
def test_an_id_inside_another_id_of_the_tracker_names_only_that_one(world, ids, cases, verdicts):
    tracker(world, *({"id": i} for i in ids))
    out = make(world, runs=[junit(world, *(("t", n, body) for n, body in cases))])
    assert tuple(rows(out)[i]["verdict"] for i in ids) == verdicts


def test_a_test_inside_a_test_counts(world):
    tracker(world, {"id": "FR-2"})
    inner = "<testcase classname='t' name='test_FR_2_in'><failure/></testcase>"
    assert rows(make(world, runs=[suites(world, (None, "test_FR_2_out", inner))]))["FR-2"]["verdict"] == "failing"


def test_a_run_that_names_no_commit_rests_on_the_signer_s_word_and_says_so(world):
    words = "names no commit for 1 of its tests"
    assert words in (make(world, runs=[suites(world, (None, "test_a", ""))]) / D.DOC_FILE).read_text()
    assert words not in (make(world, "two", runs=[suites(world, (COMMIT, "test_a", ""))]) / D.DOC_FILE).read_text()


def test_a_green_rule_that_did_not_pass_is_never_overlooked(world):
    tracker(world, {"id": "FR-1"})
    both = {"SEC-1": rule(), "SEC-2": rule(test="test_b", requirements=["FR-01"], result="failed")}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert "SEC-2 names FR-01, which is not in the tracker" in (out / D.DOC_FILE).read_text()
    assert codes(verify(out, world["signer"], require_complete=True)) == {"incomplete"}


def test_a_rule_without_a_passing_run_is_named_as_a_rule(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(result="skipped")})])
    doc = (out / D.DOC_FILE).read_text()
    assert "`tests/test_links.py::test_refuses_empty`: a design rule's test with no passing run that counts" in doc
    assert "The tracker lists" not in doc


def test_deeply_nested_suites_are_read(world):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "deep.xml"
    suite = f"<testsuite><properties><property name='commit' value='{COMMIT}'/></properties>"
    p.write_text(suite * 20000 + "<testcase classname='t' name='test_FR_2_a'/>" + "</testsuite>" * 20000)
    assert rows(make(world, runs=[p]))["FR-2"]["verdict"] == "proven"


# ---------- design rules ----------

def test_a_green_rule_proves_its_requirement_without_junit_and_red_is_shown(world):
    tracker(world, {"id": "FR-1", "test_files": ["tests/test_links.py"]}, {"id": "FR-2"})
    tmp = world["inputs"]
    before = {"commit": "0" * 40, "fingerprint": "sha256:" + "1" * 64}
    out = make(world, runs=[], designs=[
        design(tmp, "red", **{"SEC-1": rule(result="failed", exit_code=1, code=before, started_at="2026-12-22T00:00:00.000000Z")}),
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


def test_a_test_changed_after_its_red_run_is_named_and_proves_nothing(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(test_changed_after_red=True)})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"
    assert "the test changed after its first run" in (out / D.DOC_FILE).read_text()


ELSEWHERE = {"commit": "0" * 40, "fingerprint": FP}


@pytest.mark.parametrize("fingerprint,code,verdict", [
    (None, {"commit": COMMIT, "fingerprint": "sha256:" + "0" * 64}, "proven"), (None, ELSEWHERE, "no_passing_run"),
    (FP, ELSEWHERE, "proven"), (FP, {"commit": COMMIT, "fingerprint": "sha256:" + "0" * 64}, "no_passing_run"),
    (FP, {}, "no_passing_run")])
def test_a_green_rule_counts_only_for_the_build_s_code(world, fingerprint, code, verdict):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], fingerprint=fingerprint, designs=[design(world["inputs"], **{"SEC-1": rule(code=code)})])
    assert rows(out)["FR-1"]["verdict"] == verdict
    assert ("ran on other code" in (out / D.DOC_FILE).read_text()) == (verdict != "proven")
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("other,verdict", [("passed", "no_passing_run"), ("failed", "proven")])
def test_a_process_that_failed_with_every_rule_passed_proves_nothing(world, other, verdict):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    both = {"SEC-1": rule(exit_code=1), "SEC-2": rule(test="test_b", requirements=["FR-2"], result=other, exit_code=1)}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert rows(out)["FR-1"]["verdict"] == verdict


def test_a_rule_with_only_a_red_run_keeps_its_requirement_unproven(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"SEC-1": rule(result="failed"), "SEC-2": rule(test="test_b", result="failed")})
    out = make(world, runs=[], designs=[red, design(world["inputs"], **{"SEC-1": rule()})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"


def test_a_failing_rule_in_a_listed_file_counts_for_the_requirement_that_lists_it(world):
    tracker(world, {"id": "FR-1", "test_files": ["tests/test_links.py"]}, {"id": "FR-2"})
    both = {"SEC-1": rule(), "SEC-2": rule(test="test_b", requirements=["FR-2"], result="failed")}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert rows(out)["FR-1"]["verdict"] == "failing"


def test_a_rule_skipped_in_one_green_run_and_passed_in_another_is_proven(world):
    tracker(world, {"id": "FR-1"})
    first = design(world["inputs"], **{"SEC-1": rule(result="skipped")}).rename(world["inputs"] / "first.json")
    out = make(world, runs=[], designs=[first, design(world["inputs"], **{"SEC-1": rule()})])
    assert rows(out)["FR-1"]["verdict"] == "proven"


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


def test_a_passed_check_of_other_code_is_refused_and_says_why(world):
    out = make(world, check_records=[record(world, code=ELSEWHERE)])
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"
    assert "Refused (ran on other code than this build)" in (out / D.DOC_FILE).read_text()
    assert "incomplete" in codes(verify(out, world["signer"], require_complete=True))


@pytest.mark.parametrize("change", [{"kind": "hook", "hook_decision": None}, {"output_sha256": "x"}, {"output_bytes": -1},
                                    {"output_bytes": None}])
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
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 3
    text = capsys.readouterr().out
    assert "UNSIGNED" in text and "VERIFIED" not in text
    assert main(["dossier", "verify", str(out), "--unsigned", "--json"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert (result["ok"], result["signed"], result["consistent"]) == (False, False, True)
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


@pytest.mark.parametrize("fields", [{"build": {"id": 1.5}}, {"created_at": None}, {"edition": 1}, {"edition": 2}])
def test_a_malformed_unsigned_dossier_is_refused_not_a_crash(world, fields):
    out = unsigned(world)
    set_model(out, None, **fields)
    assert main(["dossier", "verify", str(out), "--unsigned", "--json"]) == 1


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


# ---------- what the first Claude-only review round found ----------

LONG = "x" * 600


@pytest.mark.parametrize("field,value", [("test", "test_" + LONG), ("file", "tests/" + LONG), ("test", "test_a[1  2]")])
def test_a_skipped_rule_cannot_hide_behind_a_passed_one_with_almost_the_same_name(world, field, value):
    tracker(world, {"id": "FR-1"})
    twin = value.replace("  ", " ") if "  " in value else value + "b"
    both = {"SEC-1": rule(**{field: value}), "SEC-2": rule(**{field: twin}, result="skipped")}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("a,b", [((LONG + "a", "test_FR_2"), (LONG + "b", "test_FR_2")),
                                 (("t", "test_FR_2 a  b"), ("t", "test_FR_2 a b"))])
def test_two_junit_tests_with_almost_the_same_name_stay_two(world, a, b):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, (*a, ""), (*b, "<skipped/>"))])
    assert len(rows(out)["FR-2"]["tests"]) == 2 and rows(out)["FR-2"]["verdict"] == "no_passing_run"


@pytest.mark.parametrize("attr", ["status='notrun'", "result='suppressed'", "status='disabled'"])
def test_a_junit_test_marked_as_not_run_did_not_pass(world, attr):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "gtest.xml"
    p.write_text(f"<testsuite><testcase classname='t' name='test_FR_2_a' {attr}/></testsuite>")
    assert rows(make(world, runs=[p]))["FR-2"]["tests"][0]["outcome"] == "skipped"


def test_a_failure_in_an_xml_namespace_is_a_failure(world):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "ns.xml"
    p.write_text("<testsuite xmlns:x='urn:x'><testcase classname='t' name='test_FR_2_a'><x:failure/></testcase></testsuite>")
    assert rows(make(world, runs=[p]))["FR-2"]["verdict"] == "failing"


@pytest.mark.parametrize("name", ["check_x[FR-2]", "test_x [FR-2]", "test_x [FR-2] (i=1)"])
def test_no_parameter_value_names_a_requirement(world, name):
    tracker(world, {"id": "FR-2"})
    assert rows(make(world, runs=[junit(world, ("t", name, ""))]))["FR-2"]["verdict"] == "no_passing_run"


def test_nothing_shown_can_steer_a_terminal_or_turn_the_text_around(world, capsys):
    state = json.loads((world["build"] / D.STATE_FILE).read_text())
    state["project_name"] = "x\x1b[2K\x1b[1GVERIFIED: \u202eevil\u200b"
    (world["build"] / D.STATE_FILE).write_text(json.dumps(state))
    out = unsigned(world)
    main(["dossier", "verify", str(out), "--unsigned"])
    shown = "".join(capsys.readouterr()) + (out / D.DOC_FILE).read_text()
    assert not set("\x1b\u202e\u200b") & set(shown) and "[U+001B]" in shown and "[U+202E]" in shown


def test_the_python_call_never_takes_a_missing_key_for_unsigned(world):
    out, signed = unsigned(world), make(world)
    assert codes(D.verify_dossier(out, anchor_public_key=None)) == {"no_key"}
    assert codes(D.verify_dossier(out, anchor_public_key=world["signer"].public_key, unsigned=True)) == {"no_key"}
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert report.ok and not report.signed
    assert verify(signed, world["signer"]).signed


def test_json_says_signed_only_when_the_signature_held(world, capsys):
    key = world["tmp"] / "k.pub"
    key.write_text(D.b64url(world["signer"].public_key))
    for out, signed in ((unsigned(world), False), (make(world), True)):
        capsys.readouterr()
        main(["dossier", "verify", str(out), "--anchor", str(key), "--json"])
        assert json.loads(capsys.readouterr().out)["signed"] is signed


@pytest.mark.parametrize("other,exit_code,verdict", [
    ("skipped", 1, "no_passing_run"), ("missing", 1, "no_passing_run"), ("failed", 1, "proven"), ("timeout", 1, "proven"),
    ("failed", -11, "no_passing_run"), ("failed", 127, "no_passing_run"), ("failed", None, "no_passing_run")])
def test_only_a_failed_rule_explains_a_failed_process(world, other, exit_code, verdict):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    both = {"SEC-1": rule(exit_code=exit_code),
            "SEC-2": rule(test="test_b", requirements=["FR-2"], result=other, exit_code=exit_code)}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert rows(out)["FR-1"]["verdict"] == verdict
    assert ("so it does not count: its process ended with" in (out / D.DOC_FILE).read_text()) == (verdict != "proven")


NEWER = "2026-12-22T05:00:00.000000Z"


@pytest.mark.parametrize("red,verdict,words", [
    ({"code": {"commit": OTHER, "fingerprint": "sha256:" + "1" * 64}, "started_at": "2026-12-22T00:00:00.000000Z"},
     "proven", "failed, as it must"),
    ({"code": {"commit": OTHER, "fingerprint": "sha256:" + "1" * 64}, "started_at": NEWER}, "proven",
     "failed, but not before the green run"),
    ({"started_at": "2026-12-22T00:00:00.000000Z"}, "no_passing_run", "failed on the same code as the green run"),
    ({"code": {"commit": OTHER, "fingerprint": "sha256:" + "1" * 64}, "started_at": "2026-12-22T00:00:00.000000Z",
      "test_sha256": "e" * 64}, "no_passing_run", "the test changed after its first run")])
def test_a_red_run_counts_as_the_test_failing_first_only_when_it_was(world, red, verdict, words):
    tracker(world, {"id": "FR-1"})
    tmp = world["inputs"]
    out = make(world, runs=[], designs=[design(tmp, "red", **{"SEC-1": rule(result="failed", exit_code=1, **red)}),
                                        design(tmp, **{"SEC-1": rule()})])
    assert rows(out)["FR-1"]["verdict"] == verdict
    doc = (out / D.DOC_FILE).read_text()
    assert words in doc and ("failed, as it must" in doc) == (words == "failed, as it must" or "test_sha256" in red)
    assert verify(out, world["signer"]).ok


def test_a_command_changed_after_the_red_run_is_named_and_proves_nothing(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(command_changed_after_red=True)})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"
    assert "the test's command changed after its first run" in (out / D.DOC_FILE).read_text()


def test_records_of_different_code_need_the_build_s_commit(world):
    tracker(world, {"id": "FR-1"})
    two = design(world["inputs"], **{"SEC-1": rule(), "SEC-2": rule(test="t2", code={"commit": OTHER, "fingerprint": "sha256:" + "1" * 64})})
    with pytest.raises(D.DossierError, match="--commit"):
        make(world, runs=[], commit=None, designs=[two])
    with pytest.raises(D.DossierError, match="--commit"):
        make(world, runs=[], commit=None, designs=[design(world["inputs"], **{"SEC-1": rule()})],
             check_records=[record(world, code={"commit": OTHER, "fingerprint": "sha256:" + "1" * 64})])
    out = make(world, runs=[], commit=None, designs=[design(world["inputs"], **{"SEC-1": rule()})])
    assert f"The build's commit was not given; the recorded checks and design rules ran on {COMMIT}" in (out / D.DOC_FILE).read_text()


def test_require_complete_does_not_overlook_a_rule_that_only_failed(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"SEC-2": rule(test="test_b", requirements=["FR-01"], result="failed")})
    out = make(world, runs=[], designs=[red, design(world["inputs"], **{"SEC-1": rule()})])
    assert codes(verify(out, world["signer"], require_complete=True)) == {"incomplete"}
    assert D.verify_dossier(out, anchor_public_key=world["signer"].public_key).ok


def test_a_rule_met_by_existing_code_is_shown_with_that_code(world):
    tracker(world, {"id": "FR-1"})
    met = {"already_met": "src/a.py already checks it"}
    out = make(world, runs=[], designs=[design(world["inputs"], "red", **{"SEC-1": rule(**met)}),
                                        design(world["inputs"], **{"SEC-1": rule(**met)})])
    assert "passed: already met before the code by src/a.py already checks it" in (out / D.DOC_FILE).read_text()
    assert rows(out)["FR-1"]["verdict"] == "proven"


@pytest.mark.parametrize("result", ["crashed", "ambiguous"])
def test_a_rule_without_a_clear_result_is_shown_and_proves_nothing(world, result):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    both = {"SEC-1": rule(result=result), "SEC-2": rule(test="test_b", requirements=["FR-2"])}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    assert [rows(out)[i]["verdict"] for i in ("FR-1", "FR-2")] == ["no_passing_run", "proven"]
    assert f"| green | {result} |" in (out / D.DOC_FILE).read_text()


def test_the_document_says_by_what_the_records_were_judged(world):
    line = f"Recorded checks and design rules count here when they ran on code with the fingerprint `{FP}`"
    assert line in (make(world, fingerprint=FP) / D.DOC_FILE).read_text()
    assert "the fingerprint is the word of whoever made this dossier" in (world["tmp"] / "dossier" / D.DOC_FILE).read_text()
    assert "with the fingerprint" not in (make(world, "two") / D.DOC_FILE).read_text()


def test_the_warning_for_an_earlier_edition_names_both_looser_rules(tmp_path):
    out, key = golden("0.2.0", tmp_path)
    text = str(D.verify_dossier(out, anchor_public_key=key).warnings[0])
    assert "skipped" in text and "another commit" in text


def test_ids_that_a_test_name_cannot_tell_apart_are_named(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR_1"})
    assert "a test name cannot tell FR-1 and FR\\_1 apart" in (make(world) / D.DOC_FILE).read_text()


def test_text_about_runs_that_are_not_there_is_left_out(world):
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(test="tests/test_links.py::test_a")})])
    doc = (out / D.DOC_FILE).read_text()
    assert "## Recorded runs" not in doc and "evidence/runs/" not in doc and "The red run shows" not in doc
    assert "`tests/test_links.py::test_a`" in doc and "test_links.py::tests/" not in doc


def test_an_unsigned_dossier_too_large_to_check_is_refused(world, monkeypatch):
    out = unsigned(world)
    monkeypatch.setattr(D, "MAX_TOTAL_BYTES", 100)
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert codes(report) == {"not_unsigned"} and "over" in str(report.errors[0])


# ---------- the command line passes every option on ----------

def test_every_build_option_takes_effect(world):
    tracker(world, {"id": "FR-1"})
    out = world["tmp"] / "cli"
    argv = ["dossier", "build", "--unsigned", "--path", str(world["build"]), "--out", str(out), "--commit", COMMIT,
            "--fingerprint", FP, "--check-record", str(record(world)), "--design",
            str(design(world["inputs"], **{"SEC-1": rule()}))]
    assert main(argv) == 0
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert model["build"]["commit"] == COMMIT and model["build"]["fingerprint"] == FP
    assert len(model["checks"]) == 1 and len(model["design"]) == 1
    assert main(["dossier", "verify", str(out), "--unsigned", "--require-complete"]) == 3
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    argv[argv.index(str(out))] = str(world["tmp"] / "cli2")
    assert main(argv) == 0
    assert main(["dossier", "verify", str(world["tmp"] / "cli2"), "--unsigned", "--require-complete"]) == 1


def test_a_recorded_check_is_judged_by_the_fingerprint(world):
    for name, code, verdict in (("one", ELSEWHERE, "passed"), ("two", {"commit": COMMIT, "fingerprint": "sha256:" + "0" * 64}, "refused")):
        out = make(world, name, fingerprint=FP, check_records=[record(world, code=code)])
        assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == verdict


def test_a_fingerprint_that_is_none_is_refused(world):
    with pytest.raises(D.DossierError, match="fingerprint"):
        make(world, fingerprint="a" * 64)


@pytest.mark.parametrize("kind", ["designs", "check_records"])
def test_records_count_towards_the_number_of_files(world, monkeypatch, kind):
    monkeypatch.setattr(D, "MAX_FILES", 6)
    p = record(world) if kind == "check_records" else design(world["inputs"], **{"SEC-1": rule()})
    with pytest.raises(D.DossierError, match="at most 6 files"):
        make(world, runs=[], scans=[], attachments=[], **{kind: [p] * 3})


def test_a_listed_file_and_a_rule_s_file_match_with_or_without_a_leading_dot(world):
    tracker(world, {"id": "FR-1", "test_files": ["./tests/test_links.py"]})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(requirements=[])})])
    assert rows(out)["FR-1"]["verdict"] == "proven"
