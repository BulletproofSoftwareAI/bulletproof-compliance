"""Evidence beyond pytest's JUnit file: JavaScript runs, design rules, check records without their output, and a
dossier made without a key. Each refusal has the accepted case beside it as its control."""

import json
import random
import shutil
import time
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
MADE_BY = {"0.2.0": 1, "4f3f2e2": 1, "50491d7": 2, "edition-3": 3, "edition-3-more": 3, "law-proposed-edition-4": 4,
           "edition-3-repeated": 3, "repeated-edition-5": 5, "edition-3-dotted": 3, "dotted-edition-6": 6}
REPEATED = {"edition-3-repeated", "repeated-edition-5"}  # one tracker, by the bpc of 0.4.0 and by the first with edition 5
DOTTED = {"edition-3-dotted", "dotted-edition-6"}  # one build, by the bpc of 0.4.1 and by the first with edition 6


def golden(name, tmp):
    """(a copy of the stored dossier, the public key it was signed with)."""
    out = tmp / name
    shutil.copytree(GOLDEN / name, out)
    key = ("public-key-edition-5.txt" if name in REPEATED else "public-key-edition-6.txt" if name in DOTTED else
           "public-key-edition-4.txt" if name.endswith("edition-4") else "public-key.txt")
    return out, b64url_decode((GOLDEN / key).read_text().strip())


@pytest.mark.parametrize("name", MADE_BY)
def test_a_dossier_of_every_edition_verifies(tmp_path, name):
    out, key = golden(name, tmp_path)
    report = D.verify_dossier(out, anchor_public_key=key)
    assert report.ok, [str(e) for e in report.errors]
    assert D._edition(json.loads((out / D.MODEL_FILE).read_text())) == MADE_BY[name]
    assert {f.code for f in report.warnings} == ({"older_edition"} if MADE_BY[name] < 3 else
                                                  {"repeated_ids"} if name == "edition-3-repeated" else
                                                  {"compared_names"} if name == "edition-3-dotted" else set())
    edited = (out / D.DOC_FILE).read_text()
    if name == "edition-3-more":  # it holds the sentences that only some dossiers have, so that a changed one is noticed
        for words in ("The tracker lists `", "a design rule's test with no passing run", "Recorded checks and design rules count here",
                      "ran on other code", "which no failed rule explains", "tests ran on another commit", "but not before the green run",
                      "on the same code as the green run", "so a person must look at it", "Passed, test changed, review not recorded", "passed, but a test for them changed",
                      "no review of that change is recorded", "Findings the operator dropped: 1", "already met before the code", "names no commit",
                      "hook decision", "(not copied)", "which is not in the tracker", "cannot tell", "after their first run", "[U+202E"):
            assert words in edited, words
    assert "| SC-1 |" in edited
    (out / D.DOC_FILE).write_text(edited.replace("| SC-1 |", "| SC-7 |", 1))
    assert codes(D.verify_dossier(out, anchor_public_key=key)) == {"hash_mismatch"}


def test_the_stored_unsigned_dossier_is_consistent(tmp_path):
    out, _ = golden("edition-3-unsigned", tmp_path)
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert report.ok and not report.signed, [str(e) for e in report.errors]


def test_every_edition_has_a_stored_dossier():
    assert set(MADE_BY.values()) == set(range(1, D.EDITION + 1))


def test_one_more_sentence_in_a_later_edition_leaves_earlier_dossiers_verifiable(tmp_path, monkeypatch):
    today = D.render_markdown
    monkeypatch.setattr(D, "EDITION", 7)
    monkeypatch.setattr(D, "render_markdown", lambda m: today(m) + ("One more sentence.\n" if D._edition(m) > 6 else ""))
    for name in MADE_BY:
        out, key = golden(name, tmp_path)
        assert D.verify_dossier(out, anchor_public_key=key).ok, name


def test_one_more_sentence_without_a_new_edition_is_noticed_here(tmp_path, monkeypatch):
    today = D.render_markdown
    monkeypatch.setattr(D, "render_markdown", lambda m: today(m) + "One more sentence.\n")
    out, key = golden("edition-3", tmp_path)
    assert codes(D.verify_dossier(out, anchor_public_key=key)) == {"document_mismatch"}


def test_requirements_that_share_an_id_get_no_proof(tmp_path):
    """The same tracker made both: two requirements SC-1, one FR-1, an entry without an id."""
    verdicts = {}
    for name in REPEATED:
        model = json.loads((GOLDEN / name / D.MODEL_FILE).read_text())
        verdicts[name] = [(r["id"], r["verdict"], len(r["tests"])) for r in model["requirements"]]
        assert any("2 requirements have the id SC-1" in n for n in model["notes"]) == (name == "repeated-edition-5")
    assert verdicts == {
        "edition-3-repeated": [("SC-1", "proven", 1), ("FR-1", "proven", 1), ("SC-1", "proven", 1)],
        "repeated-edition-5": [("SC-1", "no_passing_run", 1), ("FR-1", "proven", 1), ("SC-1", "no_passing_run", 1)]}


def test_a_changed_test_written_with_a_leading_dot_proves_nothing_more():
    """The same build made both: a changed design rule's test, given as ./tests/test_a.py::…, that JUnit saw pass."""
    verdicts = {name: {r["id"]: r["verdict"] for r in json.loads((GOLDEN / name / D.MODEL_FILE).read_text())["requirements"]}
                for name in DOTTED}
    assert verdicts == {"edition-3-dotted": {"SC-1": "unreviewed", "FR-1": "proven"},
                        "dotted-edition-6": {"SC-1": "unreviewed", "FR-1": "unreviewed"}}


@pytest.mark.parametrize("file", ["tests/t.py", "./tests/t.py", "././tests/t.py"])
@pytest.mark.parametrize("test", ["tests/t.py::test_FR_2_a", "./tests/t.py::test_FR_2_a", "././tests/t.py::test_FR_2_a"])
def test_a_rule_s_file_and_test_may_be_written_with_a_leading_dot(world, file, test):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    changed = rule(file=file, test=test, **MARKED)
    out = make(world, runs=[junit(world, ("tests.t", "test_FR_2_a", ""))], designs=[design(world["inputs"], **{"A": changed})])
    assert {k: r["verdict"] for k, r in rows(out).items()} == {"FR-1": "unreviewed", "FR-2": "unreviewed"}
    model = json.loads((out / D.MODEL_FILE).read_text())
    shown = model["design"][0]["rules"][0]
    if model["edition"] == 6:
        assert (shown["file"], shown["test"]) == ("tests/t.py", "tests/t.py::test_FR_2_a")
    same = test.startswith(file.removeprefix("./") + "::")  # what the editions before 6 took off
    assert model["edition"] == (3 if same else 6) and verify(out, world["signer"]).ok
    if not same:
        set_model(out, world["signer"], edition=3)
        assert "model_mismatch" in codes(verify(out, world["signer"]))


def test_red_and_green_are_one_test_with_and_without_a_leading_dot(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"A": rule(**{**BEFORE, "test": f"./{WHOLE_ID}", "test_sha256": "e" * 64})})
    out = make(world, runs=[], designs=[red, design(world["inputs"], **{"A": rule(test=WHOLE_ID)})])
    assert rows(out)["FR-1"]["verdict"] == "unreviewed" and verify(out, world["signer"]).ok


def test_a_title_that_starts_with_a_dot_is_left_as_it_is(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"A": rule(file="./tests/a.test.ts", test="./utils > parses")})])
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert model["edition"] == 3 and model["design"][0]["rules"][0]["test"] == "./utils > parses"


def edition(out):
    return json.loads((out / D.MODEL_FILE).read_text())["edition"]


@pytest.mark.parametrize("file,listed", [
    ("././tests/t.py", "././tests/t.py"), ("tests/t.py", "././tests/t.py"), ("././tests/t.py", "tests/t.py")])
def test_a_failing_rule_counts_for_its_file_with_and_without_a_leading_dot(world, file, listed):
    """The rule names no requirement; only the file ties it to FR-1, whose other test there passed."""
    tracker(world, {"id": "FR-1", "test_files": [listed]}, {"id": "FR-9"})
    failed = rule(file=file, requirements=["FR-9"], result="failed", exit_code=1)
    out = make(world, runs=[junit(world, ("tests.t", "test_other", ""))], designs=[design(world["inputs"], A=failed)])
    assert rows(out)["FR-1"]["verdict"] == "failing"
    assert verify(out, world["signer"]).ok


ODD = ["tests//{}", "tests/./{}", "tests/x/../{}", "tests\\{}", "../tests/{}"]


@pytest.mark.parametrize("odd", ODD)
@pytest.mark.parametrize("name,cls", [("t.py", "tests.t"), ("a.test.ts", "tests/a.test.ts")])
@pytest.mark.parametrize("where", ["rule", "tracker", "both"])
def test_a_path_that_would_have_to_be_resolved_proves_nothing(world, odd, name, cls, where):
    """No spelling but a leading ./ is read as another: a failed rule there leaves the listed file in doubt."""
    odd, plain = odd.format(name), f"tests/{name}"
    tracker(world, {"id": "FR-1", "test_files": [plain if where == "rule" else odd]}, {"id": "FR-9"})
    failed = rule(file=plain if where == "tracker" else odd, requirements=["FR-9"], result="failed", exit_code=1)
    out = make(world, runs=[junit(world, (cls, "test_other", ""))], designs=[design(world["inputs"], A=failed)])
    assert rows(out)["FR-1"]["verdict"] == ("failing" if where == "both" else "no_passing_run")
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("odd", ODD)
@pytest.mark.parametrize("name,dotted", [("t.py", True), ("a.test.ts", False)])
@pytest.mark.parametrize("junit_too", [False, True])
def test_a_changed_test_in_such_a_path_proves_nothing(world, odd, name, dotted, junit_too):
    odd, title = odd.format(name), "test_FR_2_a" if dotted else "FR-2 adds"
    cls = "tests.t" if dotted else odd if junit_too else f"tests/{name}"
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    out = make(world, runs=[junit(world, (cls, title, ""))], designs=[design(world["inputs"], A=rule(file=odd, test=title, **MARKED))])
    assert rows(out)["FR-2"]["verdict"] == "unreviewed" and verify(out, world["signer"]).ok


@pytest.mark.parametrize("cls", ["./src.t.Group//other", "src.t.Group//other", "src.t./x/./y", "src.t.x/../y", "src.t.x\\y",
                                 ".//src/a.test.ts", "././/src/a.test.ts"])
@pytest.mark.parametrize("by", ["file", "title"])
def test_a_pass_in_a_class_with_such_a_path_proves_nothing(world, cls, by):
    """Neither for a listed file nor for the requirement that its title names. A pass in a clear class still does."""
    listed = "/src/a.test.ts" if cls.endswith(".ts") else "src/t.py"
    clear = "./src.t" if listed.endswith(".py") else listed
    tracker(world, {"id": "FR-1", **({"test_files": [listed]} if by == "file" else {})})
    title = "test_other" if by == "file" else "test_FR_1_a"
    out = make(world, runs=[junit(world, (cls, title, ""))])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run" and verify(out, world["signer"]).ok
    if edition(out) == 6:
        assert "1 passed tests name a path that would have to be resolved" in (out / D.DOC_FILE).read_text()
    out = make(world, "clear", runs=[junit(world, (cls, title, ""), (clear, title, ""))])
    assert rows(out)["FR-1"]["verdict"] == "proven" and verify(out, world["signer"]).ok


def test_a_passing_rule_is_not_credited_to_the_file_its_path_would_resolve_to(world):
    """src/link may be a link, so that src/link/../a.test.ts is another file than src/a.test.ts."""
    tracker(world, {"id": "FR-1", "test_files": ["src/a.test.ts"]}, {"id": "FR-9"})
    passed = rule(file="src/link/../a.test.ts", test="adds", requirements=["FR-9"])
    out = make(world, runs=[], designs=[design(world["inputs"], A=passed)])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run" and edition(out) == 3


@pytest.mark.parametrize("cls,verdict", [
    ("./src/a.test.ts", "failing"), ("././src/a.test.ts", "failing"),
    ("src//a.test.ts", "no_passing_run"), ("src/x/../a.test.ts", "no_passing_run"), ("src\\a.test.ts", "no_passing_run")])
@pytest.mark.parametrize("passed_as", ["junit", "rule"])
def test_a_failing_javascript_file_is_never_overlooked(world, cls, verdict, passed_as):
    tracker(world, {"id": "FR-1", "test_files": ["src/a.test.ts"]}, {"id": "FR-9"})
    cases, designs = [("src/a.test.ts", "adds", "")], []
    if passed_as == "rule":
        cases, designs = [], [design(world["inputs"], A=rule(file="src/a.test.ts", test="adds", requirements=["FR-9"]))]
    out = make(world, runs=[junit(world, *cases, (cls, "subtracts", "<failure/>"))], designs=designs)
    assert rows(out)["FR-1"]["verdict"] == verdict
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("skipped,passed,verdict", [
    ("././src/a.test.ts", "src/a.test.ts", "proven"), ("src/a.test.ts", "././src/a.test.ts", "proven"),
    ("src//a.test.ts", "src/a.test.ts", "no_passing_run")])
def test_a_test_is_one_test_across_runs_with_and_without_a_leading_dot(world, skipped, passed, verdict):
    tracker(world, {"id": "FR-1"})
    runs = []
    for n, (cls, body) in enumerate([(skipped, "<skipped/>"), (passed, "")]):
        runs.append(junit(world, (cls, "FR-1 adds", body)).rename(world["inputs"] / f"run{n}.xml"))
    out = make(world, runs=runs)
    assert rows(out)["FR-1"]["verdict"] == verdict and verify(out, world["signer"]).ok


@pytest.mark.parametrize("listed,cls,verdict", [
    ("src/a.test.ts", "././src/a.test.ts", "proven"), ("e" * 300 + "/a.test.ts", "e" * 300 + "/a.test.ts", "proven"),
    ("src//a.test.ts", "src/a.test.ts", "no_passing_run"), ("src//a.test.ts", "src//a.test.ts", "no_passing_run")])
def test_without_design_rules_a_listed_file_is_compared_by_its_whole_name_too(world, listed, cls, verdict):
    tracker(world, {"id": "FR-1", "test_files": [listed]})
    out = make(world, runs=[junit(world, (cls, "adds", ""))])
    assert rows(out)["FR-1"]["verdict"] == verdict and verify(out, world["signer"]).ok


@pytest.mark.parametrize("file", ["src/unrelated.py", "././src/unrelated.py", "src//unrelated.py", "e" * 300 + "/unrelated.py"])
def test_a_rule_that_changes_no_outcome_needs_no_new_edition(world, file):
    tracker(world, {"id": "FR-1", "test_files": ["././src/t.py"]}, {"id": "FR-9"})
    out = make(world, runs=[junit(world, ("src.t", "test_a", ""))], designs=[design(world["inputs"], A=rule(file=file, requirements=["FR-9"]))])
    assert rows(out)["FR-1"]["verdict"] == "proven" and edition(out) == 3
    report = verify(out, world["signer"])
    assert report.ok and "compared_names" not in [w.code for w in report.warnings]
    set_model(out, world["signer"], edition=6)
    assert "model_mismatch" in codes(verify(out, world["signer"]))


@pytest.mark.parametrize("length", [20, 250, 290, 400])
def test_require_complete_pairs_red_and_green_by_the_whole_name(world, length):
    name = "test_" + "x" * length
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", A=rule(**{**BEFORE, "test": f"tests/test_links.py::{name}", "requirements": []}))
    green = design(world["inputs"], A=rule(test=name, requirements=[]))
    out = make(world, runs=[junit(world, ("tests.t", "test_FR_1_a", ""))], designs=[red, green])
    report = D.verify_dossier(out, anchor_public_key=world["signer"].public_key, require_complete=True)
    assert report.ok, report.errors


@pytest.mark.parametrize("file,test,cls,name", [
    ("d" * 180 + "/test_a.py", f"{'d' * 180}/test_a.py::test_FR_2_{'x' * 150}", "d" * 180 + ".test_a", f"test_FR_2_{'x' * 150}"),
    ("tests/a.test.ts", "FR-2 " + "x" * 400, "tests/a.test.ts", "FR-2 " + "x" * 400),
    ("tests/a.test.ts", "FR-2 " + "x" * 600, "tests/a.test.ts", "FR-2 " + "x" * 600),
    ("tests/a.test.ts", "FR-2 two  spaces", "tests/a.test.ts", "FR-2 two  spaces"),
    ("tests/a.test.ts", "FR-2 two spaces", "tests/a.test.ts", "FR-2 two  spaces"),
    ("e" * 250 + "/a.test.ts", "FR-2 long folder", "e" * 250 + "/a.test.ts", "FR-2 long folder")])
def test_a_changed_test_is_found_by_its_full_name(world, file, test, cls, name):
    """What a dossier shows of a long name is shortened; what it compares is not."""
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    out = make(world, runs=[junit(world, (cls, name, ""))], designs=[design(world["inputs"], A=rule(file=file, test=test, **MARKED))])
    assert {k: r["verdict"] for k, r in rows(out).items()} == {"FR-1": "unreviewed", "FR-2": "unreviewed"}
    model = json.loads((out / D.MODEL_FILE).read_text())
    shown = model["design"][0]["rules"][0]
    assert len(shown["file"]) < 220 and len(shown["test"]) < 320
    assert all(len(t["test"]) < 820 for r in model["requirements"] for t in r["tests"])
    assert verify(out, world["signer"]).ok


def test_a_failing_rule_in_a_long_folder_counts_for_its_file(world):
    file = "e" * 250 + "/test_a.py"
    tracker(world, {"id": "FR-1", "test_files": [file]}, {"id": "FR-9"})
    failed = rule(file=file, requirements=["FR-9"], result="failed", exit_code=1)
    out = make(world, runs=[junit(world, ("e" * 250 + ".test_a", "test_other", ""))], designs=[design(world["inputs"], A=failed)])
    assert rows(out)["FR-1"]["verdict"] == "failing" and verify(out, world["signer"]).ok


def test_a_requirement_named_at_the_end_of_a_very_long_title_is_seen(world):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("a", "FR-2 short", ""), ("a", "x " * 300 + "FR-2", "<failure/>"))])
    assert rows(out)["FR-2"]["verdict"] == "failing" and verify(out, world["signer"]).ok


def test_long_parameters_alone_need_no_new_edition(world):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("tests.t", f"test_FR_2_a[{'x' * 900}]", ""))])
    assert rows(out)["FR-2"]["verdict"] == "proven"
    assert json.loads((out / D.MODEL_FILE).read_text())["edition"] == 3


@pytest.mark.parametrize("rules", [[], {"A": 7}, {"A": {"file": 7, "test": "./a"}}, {"A": {"test": "./a::b"}}])
def test_rules_that_cannot_be_read_are_refused_with_a_message(world, rules):
    path = design(world["inputs"])
    path.write_text(json.dumps({**json.loads(path.read_text()), "rules": rules}))
    with pytest.raises(D.DossierError, match="not a"):
        make(world, designs=[path])


@pytest.mark.parametrize("name", sorted(REPEATED))
def test_require_complete_fails_when_requirements_share_an_id(tmp_path, name):
    out, key = golden(name, tmp_path)
    assert D.verify_dossier(out, anchor_public_key=key).ok
    errors = D.verify_dossier(out, anchor_public_key=key, require_complete=True).errors
    assert any(e.code == "incomplete" and "2 requirements share the id SC-1" in str(e) for e in errors), errors


def test_the_help_of_require_complete_names_ids(capsys):
    with pytest.raises(SystemExit):
        main(["dossier", "verify", "--help"])
    assert "every tracker entry has an id of its own" in " ".join(capsys.readouterr().out.split())


def test_a_build_with_a_repeated_id_says_so_and_proves_neither(world):
    path = world["build"] / "BRD-tracker.json"
    brd = json.loads(path.read_text())
    before = rows(make(world, "before"))
    brd["requirements"] += [{**r, "description": "another"} for r in brd["requirements"]]
    path.write_text(json.dumps(brd))
    out = make(world)
    assert verify(out, world["signer"]).ok
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert model["edition"] == 5 and model["summary"]["proven"] == 0 and "proven" in {r["verdict"] for r in before.values()}
    for row in model["requirements"]:  # a failure still counts, for both
        old = before[row["id"]]["verdict"]
        assert row["verdict"] == ("failing" if old == "failing" else "no_passing_run")
    assert "incomplete" in codes(verify(out, world["signer"], require_complete=True))
    set_model(out, world["signer"], edition=3)
    assert "model_mismatch" in codes(verify(out, world["signer"]))


def set_model(out, signer, **fields):
    model = {**json.loads((out / D.MODEL_FILE).read_text()), **fields}
    (out / D.MODEL_FILE).write_bytes(D.model_json(model))
    if signer:
        resign(out, signer)


@pytest.mark.parametrize("edition,code", [(7, "newer_edition"), (6, "model_mismatch"), (5, "model_mismatch"), (4, "model_mismatch"), (0, "model_mismatch"), (True, "model_mismatch"),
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


CHANGED_TEST = "the test changed after its first run, and no review of that change is recorded"


def test_a_passed_rule_whose_test_changed_is_counted_apart_and_not_as_proven(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    both = {"SEC-1": rule(test_changed_after_red=True), "SEC-2": rule(test="t2", requirements=["FR-2"])}
    out = make(world, runs=[], designs=[design(world["inputs"], **both)])
    model, doc = json.loads((out / D.MODEL_FILE).read_text()), (out / D.DOC_FILE).read_text()
    assert model["summary"] == {"requirements": 2, "proven": 1, "failing": 0, "no_passing_run": 0, "unreviewed": 1}
    assert rows(out)["FR-1"]["verdict"] == "unreviewed" and "1 of 2 requirements are proven" in doc
    assert "0 have a failing test. 1 passed, but a test for them changed" in doc and "0 are not proven for other reasons.**" in doc
    assert CHANGED_TEST in doc and "no passing run" not in doc
    assert "| 1 passed but test changed | Passed, test changed, review not recorded |" in doc
    report = verify(out, world["signer"])
    assert report.ok and report.stats["unreviewed"] == 1
    assert "incomplete" in codes(D.verify_dossier(out, anchor_public_key=world["signer"].public_key, require_complete=True))


def test_no_word_in_the_records_makes_a_changed_test_reviewed(world):
    """No record says reliably that the change was looked at: a review of the run, or a field nobody defined, does not."""
    tracker(world, {"id": "FR-1"})
    state = json.loads((world["build"] / D.STATE_FILE).read_text())
    state["review_waves"] = [{"gate": "qa_tests", "verdict": "PASS", "summary": "SEC-1: changed test reviewed"}]
    (world["build"] / D.STATE_FILE).write_text(json.dumps(state))
    told = rule(test_changed_after_red=True, reviewed=True, test_change_reviewed=True, review={"by": "qa", "test_sha256": "b" * 64})
    assert rows(make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": told})]))["FR-1"]["verdict"] == "unreviewed"


@pytest.mark.parametrize("more,others,verdict", [
    ({"result": "failed", "exit_code": 1}, {}, "failing"), ({"result": "skipped"}, {}, "no_passing_run"),
    ({"exit_code": 137}, {}, "no_passing_run"), ({"command_changed_after_red": True}, {}, "no_passing_run"),
    ({"code": {"commit": "0" * 40}}, {}, "no_passing_run"),
    ({}, {"SEC-2": rule(test="t2")}, "unreviewed"), ({}, {"SEC-2": rule(test="t2", result="skipped")}, "no_passing_run"),
    ({}, {"SEC-2": rule(test="t2", result="failed", exit_code=1)}, "failing"),
    ({}, {"SEC-2": rule(test="t2", command_changed_after_red=True)}, "no_passing_run")])
def test_a_changed_test_hides_nothing_else_that_speaks_against_the_requirement(world, more, others, verdict):
    tracker(world, {"id": "FR-1"})
    rules = {"SEC-1": rule(test_changed_after_red=True, **more), **others}
    assert rows(make(world, runs=[], designs=[design(world["inputs"], **rules)]))["FR-1"]["verdict"] == verdict


def test_a_changed_test_beside_a_passing_named_test_or_a_file_nobody_ran(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2", "test_files": ["tests/never_ran.py"]})
    changed = design(world["inputs"], **{"SEC-1": rule(test_changed_after_red=True, requirements=["FR-1", "FR-2"])})
    got = rows(make(world, runs=[junit(world, ("t", "test_FR_1_a", ""))], designs=[changed]))
    assert (got["FR-1"]["verdict"], got["FR-2"]["verdict"]) == ("unreviewed", "no_passing_run")
    got = rows(make(world, "two", runs=[junit(world, ("t", "test_FR_1_a", "<skipped/>"))], designs=[changed]))
    assert got["FR-1"]["verdict"] == "no_passing_run"


@pytest.mark.parametrize("order", [("a", "b"), ("b", "a")])
def test_a_changed_test_whose_other_green_run_does_not_count_is_not_called_passed(world, order):
    tracker(world, {"id": "FR-1"})
    runs = {"a": rule(test_changed_after_red=True), "b": rule(exit_code=137)}
    files = [design(world["inputs"], **{"SEC-1": runs[n]}).rename(world["inputs"] / f"{n}.json") for n in order]
    assert rows(make(world, runs=[], designs=files))["FR-1"]["verdict"] == "no_passing_run"


def test_a_file_the_tracker_lists_counts_as_seen_when_its_changed_test_passed(world):
    tracker(world, {"id": "FR-1", "test_files": ["tests/test_links.py"]})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(test_changed_after_red=True)})])
    assert rows(out)["FR-1"]["verdict"] == "unreviewed" and rows(out)["FR-1"]["unseen_test_files"] == []


OLD_CODE = {"code": {"commit": "0" * 40, "fingerprint": "sha256:" + "1" * 64}}


@pytest.mark.parametrize("red,green,verdict", [
    ({**OLD_CODE, "test_sha256": "e" * 64}, {}, "unreviewed"),
    ({**OLD_CODE, "test_sha256": None}, {}, "no_passing_run"), (OLD_CODE, {"test_sha256": None}, "no_passing_run"),
    ({"test_sha256": "e" * 64}, {}, "no_passing_run"), ({}, {"test_changed_after_red": True}, "no_passing_run")])
def test_a_changed_test_is_only_called_that_when_both_runs_are_known_and_agree(world, red, green, verdict):
    """An unknown test file, or a test that failed on the same code, is more than a change nobody looked at."""
    tracker(world, {"id": "FR-1"})
    before = rule(result="failed", exit_code=1, started_at="2026-12-22T00:00:00Z", **red)
    out = make(world, runs=[], designs=[design(world["inputs"], "red", **{"SEC-1": before}), design(world["inputs"], **{"SEC-1": rule(**green)})])
    assert rows(out)["FR-1"]["verdict"] == verdict


def test_the_command_line_counts_changed_tests_apart(world, capsys):
    tracker(world, {"id": "FR-1"})
    record, out = design(world["inputs"], **{"SEC-1": rule(test_changed_after_red=True)}), world["tmp"] / "cli"
    assert main(["dossier", "build", "--path", str(world["build"]), "--out", str(out), "--unsigned", "--commit", COMMIT, "--design", str(record)]) == 0
    assert main(["dossier", "verify", str(out), "--unsigned"]) == 3
    said = capsys.readouterr()
    assert all("0 failing, 1 passed with a changed test whose review is not recorded, 0 not proven for other reasons" in text for text in (said.err, said.out))


def test_a_timeout_written_with_a_separator_is_a_failure(world):
    tracker(world, {"id": "FR-1"})
    path = world["inputs"] / "s.xml"
    path.write_text("<testsuite><testcase classname='t' name='test_FR_1_a' status='Timed-Out'/></testsuite>")
    assert rows(make(world, runs=[path]))["FR-1"]["verdict"] == "failing"


def test_an_unsigned_check_of_a_folder_with_a_signature_asks_for_the_key(world):
    out = make(world)
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert not report.ok and "--anchor" in " ".join(str(e) for e in report.errors)


def test_a_signed_dossier_without_its_signature_is_no_unsigned_one(world):
    out = make(world)
    (out / D.SIG_FILE).unlink()
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert "not the model of an unsigned dossier" in " ".join(str(e) for e in report.errors)


def test_no_edition_before_the_third_made_unsigned_dossiers(tmp_path):
    out, _ = golden("0.2.0", tmp_path)
    (out / D.SIG_FILE).unlink()
    model = {**json.loads((out / D.MODEL_FILE).read_text()), "signer": None}
    (out / D.MODEL_FILE).write_bytes(D.model_json(model))
    (out / D.DOC_FILE).write_text(D.render_markdown(model))
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert not report.ok and "no bpc" in " ".join(str(e) for e in report.errors)


def greens(world, *sets):
    """One green record per set of rules."""
    return [design(world["inputs"], **s).rename(world["inputs"] / f"green-{n}.json") for n, s in enumerate(sets)]


MARKED, PLAIN = {"test_changed_after_red": True}, {}


@pytest.mark.parametrize("sets,verdict", [
    ([{"A": rule(**MARKED), "B": rule(**PLAIN)}], "unreviewed"), ([{"A": rule(**PLAIN), "B": rule(**MARKED)}], "unreviewed"),
    ([{"A": rule(**MARKED)}, {"A": rule(**PLAIN)}], "unreviewed"), ([{"A": rule(**PLAIN)}, {"A": rule(**MARKED)}], "unreviewed"),
    ([{"A": rule(**MARKED, requirements=["FR-2"]), "B": rule(**PLAIN)}], "unreviewed"),
    ([{"A": rule(**MARKED), "B": rule(test="tests/test_links.py::test_refuses_empty")}], "unreviewed"),
    ([{"A": rule(command_changed_after_red=True), "B": rule(**PLAIN)}], "no_passing_run"),
    # a mark counts even from a run on other code: nobody recorded a look at the change
    ([{"A": rule(**MARKED, code={"commit": "0" * 40})}, {"A": rule()}], "no_passing_run"),
    ([{"A": rule(**MARKED, code={"commit": "0" * 40}, test_sha256=None)}, {"A": rule()}], "no_passing_run"),
    ([{"A": rule(**MARKED, code={"commit": "0" * 40}, test_sha256="e" * 64)}, {"A": rule()}], "no_passing_run"),
    ([{"A": rule(command_changed_after_red=True, code={"commit": "0" * 40})}, {"A": rule()}], "no_passing_run")])
def test_a_mark_on_one_green_run_of_a_test_holds_for_its_other_runs(world, sets, verdict):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    out = make(world, runs=[], designs=greens(world, *sets))
    assert rows(out)["FR-1"]["verdict"] == verdict
    assert verify(out, world["signer"]).ok


def test_a_changed_command_is_not_called_a_changed_test(world):
    tracker(world, {"id": "FR-1"})
    doc = (make(world, runs=[], designs=greens(world, {"A": rule(command_changed_after_red=True)}, {"A": rule()})) / D.DOC_FILE).read_text()
    assert doc.count("the test's command changed after its first run") == 2 and "the test changed" not in doc


BEFORE = {"result": "failed", "exit_code": 1, "started_at": "2026-12-22T00:00:00Z", **OLD_CODE}
WHOLE_ID = "tests/test_links.py::test_refuses_empty"


@pytest.mark.parametrize("red,green", [({"test": WHOLE_ID}, {}), ({}, {"test": WHOLE_ID})])
@pytest.mark.parametrize("more,verdict", [({"test_sha256": "e" * 64}, "unreviewed"), ({"code": rule()["code"]}, "no_passing_run"), ({}, "proven")])
def test_red_and_green_are_compared_however_the_test_s_name_is_written(world, red, green, more, verdict):
    tracker(world, {"id": "FR-1"})
    before = design(world["inputs"], "red", **{"A": rule(**{**BEFORE, **red, **more})})
    out = make(world, runs=[], designs=[before, design(world["inputs"], **{"A": rule(**green)})])
    assert rows(out)["FR-1"]["verdict"] == verdict
    report = D.verify_dossier(out, anchor_public_key=world["signer"].public_key, require_complete=True)
    assert report.ok == (verdict == "proven"), [str(e) for e in report.errors]


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
@pytest.mark.parametrize("reds,green,verdict", [
    (({"test_sha256": "e" * 64}, {"test_sha256": None}), {}, "no_passing_run"),
    (({"test_sha256": "e" * 64}, {}), {}, "unreviewed"),
    (({"test_sha256": "e" * 64}, {"code": rule()["code"]}), {}, "no_passing_run"),
    (({}, {}), {**MARKED, "test_sha256": None}, "no_passing_run")])
def test_the_order_of_the_red_runs_changes_nothing(world, order, reds, green, verdict):
    tracker(world, {"id": "FR-1"})
    files = [design(world["inputs"], "red", **{"A": rule(**{**BEFORE, **r})}).rename(world["inputs"] / f"red-{n}.json") for n, r in enumerate(reds)]
    out = make(world, runs=[], designs=[*(files[n] for n in order), design(world["inputs"], **{"A": rule(**green)})])
    assert rows(out)["FR-1"]["verdict"] == verdict


def test_two_green_runs_with_different_test_files_are_not_proven_by_the_one_that_fits(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"A": rule(**BEFORE)})
    out = make(world, runs=[], designs=[red, *greens(world, {"A": rule()}, {"A": rule(test_sha256="e" * 64)})])
    assert rows(out)["FR-1"]["verdict"] == "unreviewed"


def test_a_changed_test_that_never_failed_first_is_not_said_to_have_failed(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"A": rule(**{**BEFORE, "result": "passed", "exit_code": 0, "already_met": "src/a.py", "test_sha256": "e" * 64})})
    doc = (make(world, runs=[], designs=[red, design(world["inputs"], **{"A": rule()})]) / D.DOC_FILE).read_text()
    assert CHANGED_TEST in doc and "failing run" not in doc


@pytest.mark.parametrize("rule_test,case,more,verdict", [
    ("test_FR_2_a", ("tests.t", "test_FR_2_a"), {}, "unreviewed"), ("tests/t.py::test_FR_2_a", ("tests.t", "test_FR_2_a"), {}, "unreviewed"),
    ("test_FR_2_a", ("tests.t", "test_FR_2_a[x-1]"), {}, "unreviewed"), ("TestX::test_FR_2_a", ("tests.t.TestX", "test_FR_2_a"), {}, "unreviewed"),
    ("test_FR_2_a", ("tests.t", "test_FR_2_a"), {"test_sha256": None}, "no_passing_run"),
    ("test_FR_2_a", ("tests.t", "test_FR_2_a"), {"test_changed_after_red": False}, "proven"),
    ("test_FR_2_a", ("tests.t", "test_FR_2_ab"), {}, "proven"), ("test_FR_2_a", ("tests.other", "test_FR_2_a"), {}, "proven")])
def test_a_changed_test_proves_no_other_requirement_through_junit(world, rule_test, case, more, verdict):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    changed = rule(file="tests/t.py", test=rule_test, **{**MARKED, **more})
    out = make(world, runs=[junit(world, (*case, ""))], designs=[design(world["inputs"], **{"A": changed})])
    assert rows(out)["FR-2"]["verdict"] == verdict
    assert verify(out, world["signer"]).ok


def test_a_changed_javascript_test_proves_no_other_requirement_through_junit(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    changed = design(world["inputs"], **{"A": rule(file="tests/a.test.ts", test="FR-2: rejects", **MARKED)})
    out = make(world, runs=[junit(world, ("tests/a.test.ts", "links &gt; FR-2: rejects", ""))], designs=[changed])
    assert rows(out)["FR-2"]["verdict"] == "unreviewed"


def test_a_requirement_without_a_test_gets_nothing_from_a_changed_test(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR-9"}, {"id": "FR-8", "test_files": ["tests/never.py"]})
    changed = design(world["inputs"], **{"A": rule(file="tests/t.py", test="test_x", **MARKED)})
    out = make(world, runs=[junit(world, ("tests.t", "test_x", ""))], designs=[changed])
    assert {k: r["verdict"] for k, r in rows(out).items()} == {"FR-1": "unreviewed", "FR-9": "no_passing_run", "FR-8": "no_passing_run"}
    assert "| FR-9 |  | - | 0 | no test | Not proven |" in (out / D.DOC_FILE).read_text()


PY, JS = "tests/t.py", "tests/a.test.ts"


@pytest.mark.parametrize("file,name,cls,title,same", [
    (JS, "FR-2: rejects", "links FR-2: rejects", "links FR-2: rejects", True),  # jest-junit as it comes
    (JS, "FR-2: loads config.js", "links FR-2: loads config.js", "links FR-2: loads config.js", True),
    (JS, "FR-2: loads", "config.js", "FR-2: loads", True), (JS, "FR-2: loads", "config.js", "config.js FR-2: loads", True),
    (JS, "FR-2: loads config.js", "FR-2: loads config.js", "links FR-2: loads config.js", True), (JS, "FR-2: loads", "src/config.js", "FR-2: loads", True),
    (JS, "FR-2: loads", "FR-2: reads tests/a.js", "FR-2: loads", True), (JS, "FR-2: loads", "tests/b.js", "FR-2: loads", False),
    (JS, "FR-2: loads", "b.test.js", "FR-2: loads", False), (JS, "FR-2: loads", "web/__tests__/b.tsx", "FR-2: loads", False),
    (JS, "FR-2: rejects", JS, "links FR-2: rejects", True), (JS, "links FR-2: rejects", JS, "FR-2: rejects", True),
    (JS, "links::FR-2: rejects", JS, "links &gt; FR-2: rejects", True), (JS, "FR-2: Foo::bar rejects", JS, "links &gt; FR-2: Foo::bar rejects", True),
    (JS, "FR-2: Foo::bar rejects", "links FR-2: Foo::bar rejects", "links FR-2: Foo::bar rejects", True),
    ("web/tests/a.test.ts", "FR-2: rejects", JS, "FR-2: rejects", True), (JS, "FR-2: rejects", "/repo/tests/a.test.ts", "FR-2: rejects", True),
    (JS, "FR-2: rejects", "tests/b.test.ts", "FR-2: rejects", False), (JS, "FR-2: rejects", JS, "FR-2: rejects more", False),
    (JS, "FR-2: rejects", JS, "XFR-2: rejects FR-2", False), (JS, "FR-2: rejects", JS, "XFR-2: rejects", False),
    ("backend/tests/t.py", "test_FR_2_a", "tests.t", "test_FR_2_a", True), (PY, "test_FR_2_a", "backend.tests.t", "test_FR_2_a", True),
    (PY, "test_FR_2_a", "t.TestX", "test_FR_2_a", True), (PY, "TestX.test_FR_2_a", "tests.t.TestX", "test_FR_2_a", True),
    (PY, "test_FR_2_a[a.b]", "tests.t", "test_FR_2_a[a.b]", True), (PY, "test_FR_2_a", "", "test_FR_2_a", True),
    (PY, "TestX::test_FR_2_a", "tests.t.MyTestX", "test_FR_2_a", False), (PY, "TestX::test_FR_2_a", "tests.t", "test_FR_2_a", False),
    (PY, "test_FR_2_a", "tests.u", "test_FR_2_a", False), (PY, "test_FR_2_a", "other.t", "test_FR_2_a", False),
    ("test_a.py", "test_FR_2_a", "test_b", "test_FR_2_a", False), ("tests/test_a.py", "test_FR_2_a", "test_a", "test_FR_2_a", True),
    (PY, "test_FR_2_a", "TestX", "test_FR_2_a", True),
    (JS, "FR-2: rejects", "tests/b.test.tsx", "FR-2: rejects", False), (JS, "FR-2: rejects", "tests/b.spec.mjs", "FR-2: rejects", False),
    ("src/LinkTest.java", "test_FR_2_a", "com.x.OtherTest", "test_FR_2_a", False), ("src/LinkTest.java", "test_FR_2_a", "com.x.LinkTest$Deep", "test_FR_2_a", True),
    ("link_test.go", "TestFR_2_a", "example.com/links", "TestFR_2_a", True), ("src/LinkTest.java", "test_FR_2_a", "com.x.LinkTest", "test_FR_2_a", True)])
def test_a_changed_test_is_known_in_junit_by_its_name_and_by_its_file_where_junit_gives_one(file, name, cls, title, same):
    title = title.replace("&gt;", ">")
    marked = [{"file": file, "test": name, "unreviewed": True}]
    assert D._changed_in_junit({f"{cls}::{title}": "passed", "x::unrelated": "passed"}, marked) == ({f"{cls}::{title}": True} if same else {})


@pytest.mark.parametrize("order", [(True, False), (False, True)])
def test_a_junit_test_of_two_changed_rules_takes_the_worse(order):
    marked = [{"file": JS, "test": "FR-2: rejects", "unreviewed": u} for u in order]
    assert D._changed_in_junit({f"{JS}::FR-2: rejects": "passed"}, marked) == {f"{JS}::FR-2: rejects": False}


def test_a_test_of_another_commit_is_not_called_passed_because_it_changed(world):
    tracker(world, {"id": "FR-1"}, {"id": "FR-2"})
    path = world["inputs"] / "two.xml"
    case = "<testcase classname='tests.t' name='test_FR_2_a'>{}</testcase>"
    path.write_text(f"<testsuites><testsuite>{case.format('')}</testsuite><testsuite><properties><property name='commit' value='{OTHER}'/></properties>"
                    f"{case.format('<failure/>')}</testsuite></testsuites>")
    out = make(world, runs=[path], designs=[design(world["inputs"], **{"A": rule(file="tests/t.py", test="test_FR_2_a", **MARKED)})])
    row = rows(out)["FR-2"]
    assert row["verdict"] == "no_passing_run" and sorted(t["outcome"] for t in row["tests"]) == ["other_commit", "passed_but_test_changed"]


def test_many_tests_and_many_changed_rules_are_compared_in_good_time():
    marked = [{"file": JS, "test": f"case {n} works", "unreviewed": True} for n in range(1000)]
    began = time.monotonic()
    assert len(D._changed_in_junit({f"{JS}::suite > case {n} works": "passed" for n in range(20000)}, marked)) == 1000
    assert time.monotonic() - began < 20  # about 50 s when every pair is prepared again


def test_many_requirements_do_not_multiply_the_work_of_finding_changed_tests(world, monkeypatch):
    calls, real = [], D._changed_in_junit
    monkeypatch.setattr(D, "_changed_in_junit", lambda *a: calls.append(1) or real(*a))
    tracker(world, *({"id": f"FR-{n}"} for n in range(1, 30)))
    make(world, runs=[junit(world, ("tests.t", "test_x", ""))], designs=[design(world["inputs"], **{"A": rule(file="tests/t.py", test="test_x", **MARKED)})])
    assert len(calls) == 2  # once for each of the two editions compared


def test_a_mark_never_makes_any_requirement_stronger(world, rounds=250):
    """Random evidence, once as it is and once without its marks: a mark takes a proof away or leaves the verdict, and
    "unreviewed" stands only where everything else proves the requirement."""
    dice = random.Random(20261222)
    ids = ["FR-1", "FR-2", "FR-3"]
    names = ["test_FR_1_a", "test_FR_2_a", "test_x"]
    raw = {n: (world["build"] / n).read_bytes() for n in (D.STATE_FILE, D.BRD_FILE)}
    seen = set()
    for _ in range(rounds):
        brd = {"requirements": [{"id": i, **({"test_files": ["tests/t.py"]} if dice.random() < .2 else {})} for i in ids]}
        cases = "".join(f"<testcase classname='{dice.choice(['tests.t', 'tests.u'])}' name='{n}'>{dice.choice(['', '', '', '<skipped/>', '<failure/>'])}</testcase>"
                        for n in names if dice.random() < .7)
        elsewhere = "".join(f"<testcase classname='tests.t' name='{n}'>{dice.choice(['', '<failure/>'])}</testcase>" for n in names if dice.random() < .3)
        runs = [("evidence/runs/01-j.xml", (f"<testsuites><testsuite>{cases}</testsuite><testsuite><properties><property name='commit' value='{OTHER}'/>"
                                            f"</properties>{elsewhere}</testsuite></testsuites>").encode())]
        sets = [{f"R{n}": dict(file=dice.choice(["tests/t.py", "tests/u.py"]), test=dice.choice(names), requirements=dice.sample(ids, dice.choice([1, 1, 2])),
                               result=dice.choice(["passed"] * 5 + ["skipped", "failed"]), exit_code=dice.choice([0] * 6 + [137]),
                               mark=dice.random() < .4, code={"commit": COMMIT if dice.random() < .9 else OTHER})
                 for n in range(dice.choice([1, 2, 3]))} for _ in range(dice.choice([1, 1, 2]))]

        def verdicts(marked):
            designs = [(f"evidence/design/0{n}-g.json", json.dumps({"format": D.DESIGN_FORMAT, "run": "green", "code_changed_during_run": False, "rules": {
                k: rule(**{x: y for x, y in r.items() if x != "mark"}, test_changed_after_red=marked and r["mark"]) for k, r in rules.items()}}).encode())
                for n, rules in enumerate(sets, 1)]
            model = D.assemble(state=json.loads(raw[D.STATE_FILE]), brd=brd, state_raw=raw[D.STATE_FILE], brd_raw=json.dumps(brd).encode(), runs=runs, scans=[],
                               attachments=[], created_at="2026-12-22T12:00:00.000000Z", commit=COMMIT, public_key=None, designs=designs, fingerprint=None)
            return {r["id"]: (r["verdict"], r["tests"]) for r in model["requirements"]}
        with_marks, without = verdicts(True), verdicts(False)
        for i in ids:
            now, before = with_marks[i][0], without[i][0]
            seen.add((before, now))
            assert now == before or (before, now) in {("proven", "unreviewed"), ("proven", "no_passing_run")}, (brd, cases, sets, i, before, now)
            assert now not in ("proven", "unreviewed") or with_marks[i][1], (brd, cases, sets, i)
            tests = [(t["run"], t["test"], t["outcome"]) for t in without[i][1]]
            for t in with_marks[i][1]:  # and only a test that passed on this build is called one that passed but changed
                was = "passed" if t["outcome"] == "passed_but_test_changed" else t["outcome"]
                assert (t["run"], t["test"], was) in tests or t["run"].startswith(D.DESIGN_DIR), (cases, elsewhere, sets, i, t)
                assert [x["outcome"] for x in with_marks[i][1]].count("other_commit") == [x[2] for x in tests].count("other_commit"), (elsewhere, sets, i)
    assert {("proven", "proven"), ("proven", "unreviewed"), ("no_passing_run", "no_passing_run"), ("failing", "failing")} <= seen


def test_a_mark_on_a_red_run_is_no_pass(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"A": rule(**MARKED, already_met="src/a.py")})
    row = rows(make(world, runs=[], designs=[red, design(world["inputs"], **{"B": rule(test="t2")})]))["FR-1"]
    assert row["verdict"] == "no_passing_run" and [t["outcome"] for t in row["tests"]] == ["passed"]


def test_the_legend_explains_every_verdict_in_the_matrix(world):
    tracker(world, {"id": "FR-1"})
    doc = (make(world, runs=[], designs=[design(world["inputs"], **{"A": rule(**MARKED)})]) / D.DOC_FILE).read_text()
    assert "Passed, test changed, review not recorded: every test for it passed, but" in doc
    doc = (make(world, "two", runs=[], designs=[design(world["inputs"], **{"A": rule()})]) / D.DOC_FILE).read_text()
    assert "review not recorded" not in doc


# ---------- what the operator dropped ----------

DROP = {"finding": "3:security_impl:HIGH-1", "severity": "HIGH", "question": "HIGH-1 was wrong. Drop it?", "words": "Drop | it",
        "at": "2026-12-22T11:44:24.257773Z"}


def summary(tmp, **kw):
    path = tmp / "design-summary.json"
    path.write_text(json.dumps({"format": "bulletproof.design-summary.v1", "workflow": "w", "dropped_by_operator": [DROP], **kw}))
    return path


def test_a_finding_the_operator_dropped_stands_above_the_matrix_with_question_words_and_time(world):
    out = make(world, attachments=[summary(world["inputs"])])
    top = (out / D.DOC_FILE).read_text().split("## How to check it")[0]
    assert "**Findings the operator dropped: 1.**" in top
    assert "| `3:security_impl:HIGH-1` | HIGH | HIGH-1 was wrong. Drop it? | Drop \\| it | 2026-12-22T11:44:24.257773Z |" in top
    assert verify(out, world["signer"]).ok
    model = json.loads((out / D.MODEL_FILE).read_text())
    assert model["dropped"] == [{**DROP, "path": "evidence/attachments/01-design-summary.json"}]


def test_what_the_record_of_a_drop_does_not_say_is_shown_as_not_recorded(world):
    out = make(world, attachments=[summary(world["inputs"], dropped_by_operator=[{"finding": "F-1"}])])
    assert "| `F-1` | not recorded | not recorded | not recorded | not recorded |" in (out / D.DOC_FILE).read_text()


def test_a_hidden_character_in_a_finding_s_name_is_shown(world):
    out = make(world, attachments=[summary(world["inputs"], dropped_by_operator=[{**DROP, "finding": "F-\u202e1"}])])
    assert "| `F-[U+202E]1` |" in (out / D.DOC_FILE).read_text()


def test_a_drop_without_words_is_not_shown_as_an_empty_answer(world):
    out = make(world, attachments=[summary(world["inputs"], dropped_by_operator=[{**DROP, "words": ""}])])
    assert "| HIGH-1 was wrong. Drop it? | not recorded |" in (out / D.DOC_FILE).read_text()


@pytest.mark.parametrize("edition,shown", [(1, False), (2, False), (3, True)])
def test_an_earlier_edition_reads_a_design_summary_as_any_attachment(world, edition, shown):
    raw = {n: (world["build"] / n).read_bytes() for n in (D.STATE_FILE, D.BRD_FILE)}
    model = D.assemble(state=json.loads(raw[D.STATE_FILE]), brd=json.loads(raw[D.BRD_FILE]), state_raw=raw[D.STATE_FILE],
                       brd_raw=raw[D.BRD_FILE], runs=[("evidence/runs/01-junit.xml", (world["inputs"] / "junit.xml").read_bytes())],
                       scans=[], attachments=[("evidence/attachments/01-s.json", summary(world["inputs"]).read_bytes())],
                       created_at="2026-12-22T12:00:00.000000Z", commit=COMMIT, public_key=None, edition=edition)
    assert ("dropped" in model) is shown


def test_a_record_without_a_drop_says_so_and_none_at_all_says_nothing(world):
    doc = (make(world, attachments=[summary(world["inputs"], dropped_by_operator=[])]) / D.DOC_FILE).read_text()
    assert "The design gate's record names no finding that the operator dropped." in doc
    assert "the operator dropped" not in (make(world, "two") / D.DOC_FILE).read_text()


GOOD = json.dumps({"format": "bulletproof.design-summary.v1", "dropped_by_operator": [DROP]}).encode()


@pytest.mark.parametrize("name,raw", [
    ("design-summary.json", GOOD[:-3]), ("design-summary.json", b"\xef\xbb\xbf" + GOOD), ("design-summary.json", GOOD.decode().encode("utf-16")),
    ("design-summary.json", GOOD.replace(b"summary.v1", b"summary.v2")), ("design-summary.json", b'{"dropped_by_operator": []}'),
    ("design-summary.json", b"[]"), ("other.json", GOOD[:-3]), ("other.json", b'{"format": "bulletproof.design-summary.v2"}'), ("other.json", b"\xef\xbb\xbf" + GOOD), ("other.json", GOOD.replace(b"summary.v1", b"summary.v2")),
    ("other.json", GOOD.decode().encode("utf-16")), ("other.json", b'{"dropped_by_operator": []}'),
    ("other.json", GOOD[:-1] + b', "dropped_by_operator": []}'), ("other.json", GOOD.replace(b'"severity"', b'"finding": "F-0", "severity"'))])
def test_a_damaged_design_summary_is_refused_and_not_taken_for_any_file(world, name, raw):
    path = world["inputs"] / name
    path.write_bytes(raw)
    with pytest.raises(D.DossierError, match="dropped"):
        make(world, attachments=[path])


@pytest.mark.parametrize("name,raw", [
    ("ui-design-summary.json", b'{"title": "Pages", "pages": 4}'), ("manifest.json", b'{"formats": ["bulletproof.design-summary.v1"]}')])
def test_an_honest_file_that_only_resembles_a_design_summary_is_attached(world, name, raw):
    path = world["inputs"] / name
    path.write_bytes(raw)
    assert "dropped" not in json.loads((make(world, attachments=[path]) / D.MODEL_FILE).read_text())


def test_two_drops_that_differ_only_after_the_cut_stay_two(world):
    two = [{**DROP, "question": "q" * 1200 + end} for end in ("a", "b")]
    assert "dropped: 2." in (make(world, attachments=[summary(world["inputs"], dropped_by_operator=two)]) / D.DOC_FILE).read_text()


def test_a_document_that_only_speaks_of_a_design_summary_is_an_ordinary_attachment(world):
    path = world["inputs"] / "notes.md"
    path.write_text("The format is bulletproof.design-summary.v1.\n")
    assert "dropped" not in json.loads((make(world, attachments=[path]) / D.MODEL_FILE).read_text())


def test_one_drop_given_twice_counts_once_and_two_summaries_are_both_read(world):
    first, other = {**DROP, "finding": "F-0"}, {**DROP, "finding": "F-2"}
    files = [summary(world["inputs"], dropped_by_operator=d, n=n).rename(world["inputs"] / f"s{n}.json") for n, d in enumerate(([first, DROP], [DROP, other]))]
    out = make(world, attachments=files)
    assert [d["finding"] for d in json.loads((out / D.MODEL_FILE).read_text())["dropped"]] == ["F-0", DROP["finding"], "F-2"]
    assert "Findings the operator dropped: 3." in (out / D.DOC_FILE).read_text()


def test_long_and_hostile_words_of_a_drop_are_bounded_and_stay_in_their_cell(world):
    long = {**DROP, "question": "Drop | <b>it</b>? [x](http://y)", "words": "w" * 999 + "END"}
    doc = (make(world, attachments=[summary(world["inputs"], dropped_by_operator=[long])]) / D.DOC_FILE).read_text()
    assert "Drop \\| &lt;b&gt;it&lt;/b&gt;? \\[x\\](http://y)" in doc and "w" * 999 + "… |" in doc


def test_too_many_drops_are_refused(world, monkeypatch):
    monkeypatch.setattr(D, "MAX_ROWS", 5)
    many = [{**DROP, "finding": f"F-{n}"} for n in range(6)]
    with pytest.raises(D.DossierError, match="dropped"):
        make(world, attachments=[summary(world["inputs"], dropped_by_operator=many)])


@pytest.mark.parametrize("dropped", [None, "none", {"F-1": 1}, ["F-1"], [{"severity": "HIGH"}], [{"finding": "  "}], [{"finding": 7}]])
def test_a_summary_whose_drops_cannot_be_read_is_refused(world, dropped):
    with pytest.raises(D.DossierError, match="dropped"):
        make(world, attachments=[summary(world["inputs"], dropped_by_operator=dropped)])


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
      "test_sha256": "e" * 64}, "unreviewed", "the test changed after its first run")])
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


# ---------- what the second Claude-only review round found ----------

DIRTY = {"commit": COMMIT, "fingerprint": "sha256:" + "2" * 64}  # the build's commit, with changes not committed


def test_records_of_one_commit_but_different_code_are_refused(world):
    tracker(world, {"id": "FR-1"})
    green = design(world["inputs"], **{"SEC-1": rule()})
    with pytest.raises(D.DossierError, match="--fingerprint"):
        make(world, runs=[], designs=[green], check_records=[record(world, code=DIRTY)])
    out = make(world, runs=[], designs=[green], check_records=[record(world, code=DIRTY)], fingerprint=FP)
    assert rows(out)["FR-1"]["verdict"] == "proven"
    assert json.loads((out / D.MODEL_FILE).read_text())["checks"][0]["verdict"] == "refused"
    out = make(world, "other", runs=[], designs=[green], check_records=[record(world, code=ELSEWHERE | {"fingerprint": "sha256:" + "3" * 64})])
    assert rows(out)["FR-1"]["verdict"] == "proven"  # a record of another commit does not count and disputes nothing


def test_records_held_to_the_commit_alone_say_so(world):
    words = "changes that were not committed then do not show"
    assert words in (make(world, check_records=[record(world)]) / D.DOC_FILE).read_text()
    assert words not in (make(world, "two", check_records=[record(world)], fingerprint=FP) / D.DOC_FILE).read_text()
    assert words not in (make(world, "three") / D.DOC_FILE).read_text()


def test_a_newer_dossier_with_a_source_this_bpc_does_not_know_asks_for_a_newer_bpc(world):
    out = make(world)
    extra = out / "evidence/reviews/01-x.json"
    extra.parent.mkdir()
    extra.write_text("{}")
    set_model(out, world["signer"], edition=D.EDITION + 1, reviews=[{"path": "evidence/reviews/01-x.json"}])
    assert codes(verify(out, world["signer"])) == {"newer_edition"}


def test_a_rule_that_only_sits_in_a_listed_file_is_not_said_to_be_for_the_requirement(world):
    tracker(world, {"id": "FR-1", "test_files": ["tests/test_links.py"]}, {"id": "FR-2"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-2": rule(requirements=["FR-2"])})])
    assert [rows(out)[i]["tests"][0]["basis"] for i in ("FR-1", "FR-2")] == ["test_file", "rule"]


def test_require_complete_refuses_a_rule_whose_runs_contradict_each_other(world):
    tracker(world, {"id": "FR-1"})
    both = {"SEC-2": rule(test="test_b", requirements=["FR-01"])}
    red = design(world["inputs"], "red", **{"SEC-2": rule(test="test_b", requirements=["FR-01"], result="failed", exit_code=1)})
    out = make(world, runs=[], designs=[red, design(world["inputs"], **{"SEC-1": rule(), **both})])
    assert rows(out)["FR-1"]["verdict"] == "proven"
    assert codes(verify(out, world["signer"], require_complete=True)) == {"incomplete"}


@pytest.mark.parametrize("rid", ["FR 2", "REQ:12", "SEC/1"])
def test_a_title_that_writes_the_id_as_the_tracker_does_names_it(world, rid):
    tracker(world, {"id": rid})
    out = make(world, runs=[junit(world, ("links", f"{rid}: rejects bad urls", "<failure/>"))])
    assert rows(out)[rid]["verdict"] == "failing"


def test_rules_revised_after_the_first_run_are_named(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"SEC-1": rule(result="failed", code=ELSEWHERE | {"fingerprint": "sha256:" + "1" * 64})})
    data = json.loads(red.read_text())
    red.write_text(json.dumps({**data, "revised": {"SEC-9#w": {"id": "SEC-9", "change": "removed"}, "x": 5}}))
    out = make(world, runs=[], designs=[red, design(world["inputs"], **{"SEC-1": rule()})])
    assert "rules changed or removed after their first run: SEC-9 (removed)" in (out / D.DOC_FILE).read_text()
    assert verify(out, world["signer"]).ok


def test_an_unsigned_dossier_s_errors_do_not_name_a_signature_file(world):
    out = unsigned(world)
    set_model(out, None, build={"id": 1.5})
    report = D.verify_dossier(out, anchor_public_key=None, unsigned=True)
    assert report.errors and all(f.path != D.SIG_FILE for f in report.errors)


@pytest.mark.parametrize("text", ["!\u200b(https://e.example/p.png)", "\u200b(https://e.example)"])
def test_a_hidden_character_cannot_make_a_link_or_an_image(world, text):
    tracker(world, {"id": "FR-1", "description": text})
    doc = (make(world) / D.DOC_FILE).read_text()
    assert "\\[U+200B\\](https" in doc and "\u200b" not in doc


def test_a_test_name_cannot_forge_cells_of_the_table(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(test="t\\| green \\| passed \\| x", result="skipped")})])
    row = next(line for line in (out / D.DOC_FILE).read_text().splitlines() if line.startswith("| SEC-1"))
    assert "\\\\|" not in row and row.count(" | ") == 7 and "[U+005C]\\|" in row


@pytest.mark.parametrize("attr,outcome", [("status='skipped'", "skipped"), ("status='NotRun'", "skipped"), ("result='skipped'", "skipped"),
                                          ("status='failed'", "failed"), ("result='error'", "error"), ("status='run'", "passed"),
                                          ("status='fail'", "failed"), ("status='not_run'", "skipped"), ("status='pending'", "skipped"),
                                          ("status='Not-Executed'", "skipped"), ("result='timeout'", "failed"),
                                          ("status='completed'", "passed"), ("result='Pass'", "passed"), ("status=''", "passed"),
                                          ("result='inconclusive'", "skipped"), ("status='not run'", "skipped")])
def test_a_status_attribute_counts_as_what_it_says(world, attr, outcome):
    tracker(world, {"id": "FR-2"})
    p = world["inputs"] / "status.xml"
    p.write_text(f"<testsuite><testcase classname='t' name='test_FR_2_a' {attr}/></testsuite>")
    assert rows(make(world, runs=[p]))["FR-2"]["tests"][0]["outcome"] == outcome


def test_a_test_case_in_an_xml_namespace_is_a_test_case(world):
    tracker(world, {"id": "FR-2"}, {"id": "FR-3"})
    p = world["inputs"] / "ns2.xml"
    p.write_text("<testsuites><testsuite><testcase classname='t' name='test_FR_2_a'/></testsuite><testsuite xmlns='urn:x'>"
                 f"<properties><property name='commit' value='{OTHER}'/></properties><testcase classname='t' name='test_FR_3'/>"
                 "</testsuite><testsuite xmlns='urn:y'><testcase classname='t' name='test_FR_2_b'><failure/></testcase></testsuite></testsuites>")
    got = rows(make(world, runs=[p]))
    assert got["FR-2"]["verdict"] == "failing" and got["FR-3"]["verdict"] == "no_passing_run"


def test_a_subtest_s_value_names_no_requirement(world):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("t", "test_escapes (value=&quot;FR-2&quot;)", ""))])
    assert rows(out)["FR-2"]["verdict"] == "no_passing_run"


def test_a_rule_whose_runs_contradict_each_other_says_so_in_both_rows(world):
    tracker(world, {"id": "FR-1"})
    red = design(world["inputs"], "red", **{"SEC-1": rule(result="failed", exit_code=1)})
    doc = (make(world, runs=[], designs=[red, design(world["inputs"], **{"SEC-1": rule()})]) / D.DOC_FILE).read_text()
    assert "passed; its test failed on the same code in the red run, so it does not count" in doc


@pytest.mark.parametrize("change", [{"command_changed_after_red": "true"}, {"command_changed_after_red": 1}])
def test_a_flag_of_another_type_is_refused(world, change):
    with pytest.raises(D.DossierError, match="SEC-1"):
        make(world, designs=[design(world["inputs"], **{"SEC-1": rule(**change)})])


def test_an_earlier_edition_does_not_judge_a_flag_it_never_read(world):
    raw = design(world["inputs"], **{"SEC-1": rule(command_changed_after_red="yes")}).read_bytes()
    assert D.parse_design(raw, "x", edition=2)["rules"][0]["outcome"] == "passed"


def test_an_exit_code_that_is_no_number_is_no_clean_exit(world):
    tracker(world, {"id": "FR-1"})
    out = make(world, runs=[], designs=[design(world["inputs"], **{"SEC-1": rule(exit_code=False)})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"


@pytest.mark.parametrize("missing,words", [("test_sha256", "the test changed after its first run"), ("started_at", "but not before the green run")])
def test_a_red_run_that_cannot_be_compared_is_not_taken_as_fine(world, missing, words):
    before = rule(result="failed", exit_code=1, code={"commit": OTHER, "fingerprint": "sha256:" + "1" * 64}, started_at="2026-12-22T00:00:00Z")
    after = rule()
    del before[missing]
    after.pop(missing if missing == "test_sha256" else "", None)
    out = make(world, runs=[], designs=[design(world["inputs"], "red", **{"SEC-1": before}), design(world["inputs"], **{"SEC-1": after})])
    assert words in (out / D.DOC_FILE).read_text()


def test_counts_that_would_take_hours_are_refused(world, monkeypatch):
    monkeypatch.setattr(D, "MAX_ROWS", 2)
    tracker(world, {"id": "FR-1"})
    with pytest.raises(D.DossierError, match="more than 2 design rules"):
        make(world, designs=[design(world["inputs"], **{f"S-{n}": rule() for n in range(3)})])
    tracker(world, *({"id": f"FR-{n}"} for n in range(3)))
    with pytest.raises(D.DossierError, match="more than 2 requirements"):
        make(world)


def test_one_message_stays_one_line_on_the_terminal(world, capsys):
    out = unsigned(world)
    (out / "x\nVERIFIED: dossier").write_text("x")
    capsys.readouterr()
    main(["dossier", "verify", str(out), "--unsigned"])
    assert not any(line.startswith("VERIFIED") for line in capsys.readouterr().out.splitlines())
    path = design(world["inputs"], **{"\x1b[2K": {"kind": 1}})
    main(["dossier", "build", "--unsigned", "--path", str(world["build"]), "--out", str(world["tmp"] / "n"), "--design", str(path)])
    err = capsys.readouterr().err
    assert "\x1b" not in err and "[U+001B]" in err


def test_a_rule_and_a_junit_test_of_the_same_name_are_two(world):
    tracker(world, {"id": "FR-1"})
    js = junit(world, ("src/a.test.ts", "FR-1: rejects", "<skipped/>"))
    out = make(world, runs=[js], designs=[design(world["inputs"], **{"SEC-1": rule(file="src/a.test.ts", test="FR-1: rejects")})])
    assert rows(out)["FR-1"]["verdict"] == "no_passing_run"


@pytest.mark.parametrize("char", ["\u200c", "\u200d", "\u00ad", "\u180e", "\U000e0041"])
def test_every_hidden_character_is_shown(world, char):
    tracker(world, {"id": "FR-1", "description": f"a{char}b"})
    assert f"a\\[U+{ord(char):04X}\\]b" in (make(world) / D.DOC_FILE).read_text()


def test_two_tests_of_one_name_in_one_file_count_as_the_worse(world):
    tracker(world, {"id": "FR-2"})
    out = make(world, runs=[junit(world, ("t", "FR-2: works", ""), ("t", "FR-2: works", "<skipped/>"))])
    assert rows(out)["FR-2"]["verdict"] == "no_passing_run"
