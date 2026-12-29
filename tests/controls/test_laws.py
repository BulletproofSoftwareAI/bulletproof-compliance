"""Laws as data: one file per law, three states per entry, and nothing said that the evidence does not show."""

import copy
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from bpc import buildreport
from bpc import dossier as D
from bpc.buildreport import load_evidence, render_markdown, report_model
from bpc.cli import main
from bpc.controls import engine, laws
from bpc.controls.engine import default_controls, evaluate, requirement_status
from bpc.controls.frameworks import CATALOG_DIR, FRAMEWORKS
from bpc.docs import conformance, overview, poam
from bpc.docs.base import CheckpointRef

from ..dossier.test_dossier import BRD, CREATED, JUNIT, STATE, codes, make, verify, world, write_build  # noqa: F401
from ..dossier.test_dossier_sources import FP, design, rule
from ..oscal_schema import errors as oscal_errors
from .test_engine import P, put

GDPR = "gdpr-2016-679"
LAW_FILES = sorted((CATALOG_DIR / "law").glob("*.json"))
RAW = (CATALOG_DIR / "law" / f"{GDPR}.json").read_bytes()
COMMIT = "7897df7bc685f74f129043423e6fef759513f966"
SRC = Path(laws.__file__).resolve().parents[2]


def brd_with(**refs):
    """The dossier fixture's tracker, with legal_refs on the named requirements (FR_1 -> FR-1)."""
    brd = copy.deepcopy(BRD)
    for r in brd["requirements"]:
        if r["id"].replace("-", "_") in refs:
            r["legal_refs"] = refs[r["id"].replace("-", "_")]
    return brd


def gdpr_row(model, entry):
    return next(r for r in model["laws"][0]["entries"] if r["entry"] == entry)


def dossier(world, name="dossier", brd=None, state=None, junit=None, **kw):  # noqa: F811
    world["build"] = write_build(world["tmp"] / f"build-{name}", state, brd)
    if junit is not None:
        (world["inputs"] / "junit.xml").write_text(junit)
    out = make(world, name, laws=[GDPR], **kw)
    return out, json.loads((out / "dossier.json").read_text())


# ---------- the data files ----------

@pytest.mark.parametrize("path", LAW_FILES, ids=lambda p: p.stem)
def test_every_law_file_is_a_valid_catalog_with_its_source_and_date(path):
    law = laws.parse_law(path.read_bytes(), path.stem)
    assert oscal_errors(json.loads(path.read_text()), "catalog") == []
    assert law.source.startswith("https://") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", law.checked) and law.text_version
    assert FRAMEWORKS[path.stem].law == law
    for e in law.entries:
        assert all((e.text, e.evidence, e.limits, e.duty)), e.id


def test_gdpr_entries_name_article_and_paragraph_and_cover_the_articles_software_can_support():
    entries = FRAMEWORKS[GDPR].law.entries
    ids = [e.id for e in entries]
    for i in ids:  # Articles 16 and 19 have a single, unnumbered paragraph
        assert re.fullmatch(r"Art\.\d+\.\d+(\.[a-z])?|Art\.(16|19)", i), i
    assert {int(i.split(".")[1]) for i in ids} >= {5, 15, 16, 17, 18, 19, 20, 21, 22, 25, 30, 32, 33, 34, 35}
    assert "not a legal opinion" in " ".join(FRAMEWORKS[GDPR].law.notes)


def test_only_security_entries_count_a_generic_control():
    """A gate or a scan proves nothing about erasure, consent or minimisation."""
    assert {e.id for e in FRAMEWORKS[GDPR].law.entries if e.controls} == {"Art.32.1", "Art.32.1.d"}


def _entry(d):
    return d["catalog"]["groups"][0]["controls"][0]


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["catalog"].pop("groups"), "groups"),
    (lambda d: d["catalog"].update(groups=[]), "no entries"),
    (lambda d: _entry(d)["parts"].pop(2), "limits"),
    (lambda d: _entry(d)["parts"][3].update(prose=" "), "duty"),
    (lambda d: _entry(d).update(id=d["catalog"]["groups"][0]["controls"][1]["id"]), "twice"),
    (lambda d: _entry(d)["parts"].reverse(), "in that order"),  # else a limit would be shown as a duty
    (lambda d: d["catalog"]["metadata"]["props"].pop(1), "rights"),
    (lambda d: _entry(d).update(id=7), "id"),
    (lambda d: _entry(d).update(extra=1), "extra"),
    (lambda d: _entry(d).update(props=[{"name": "control", "value": "BPC-NOPE-01"}]), "BPC-NOPE-01"),
    (lambda d: _entry(d).update(props=[{"name": "contrl", "value": "BPC-BLD-06"}]), "contrl"),
    (lambda d: d["catalog"]["metadata"].update(version=""), "version"),
    (lambda d: d["catalog"]["metadata"].update(links=[]), "canonical"),
    (lambda d: d["catalog"]["metadata"].update(props=[]), "text-checked"),
    (lambda d: d["catalog"]["metadata"]["props"][0].update(value="last week"), "text-checked"),
    (lambda d: d["catalog"]["metadata"]["props"][0].update(value="2026-99-99"), "text-checked"),
    (lambda d: d["catalog"]["metadata"]["props"][0].update(value="20261222"), "text-checked"),
    (lambda d: d["catalog"]["metadata"]["props"].append(dict(d["catalog"]["metadata"]["props"][0])), "twice"),
    (lambda d: d["catalog"].update(uuid=None), "uuid"),
    (lambda d: d["catalog"]["metadata"]["links"][0].update(href="javascript:alert(1)"), "https"),
    (lambda d: d["catalog"]["groups"][0].update(title=3), "title"),
    (lambda d: d["catalog"]["groups"][0].update(id=7), "group's id"),
    (lambda d: _entry(d)["parts"][0].update(id=7), "part id"),
    (lambda d: d["catalog"]["metadata"].update({"oscal-version": 1.2}), "oscal-version"),
])
def test_a_broken_law_file_is_refused_by_name(mutate, message):
    d = json.loads(RAW)
    mutate(d)
    with pytest.raises(laws.LawError, match=re.escape(message)) as exc:
        laws.parse_law(json.dumps(d).encode(), GDPR)
    assert f"{GDPR}.json" in str(exc.value)


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b"\xff", b"[" * 100_000, b'{"catalog": 1}', b'{"catalog": {}}'],
                         ids=["empty", "list", "open", "not-utf8", "deep", "number", "bare"])
def test_junk_is_refused_and_never_a_crash(raw):
    with pytest.raises(laws.LawError, match=GDPR):
        laws.parse_law(raw, GDPR)


# ---------- the next law: one file, no code ----------

def _copy_of_bpc(tmp_path):
    shutil.copytree(SRC / "bpc", tmp_path / "src" / "bpc", ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path / "src"


def _bpc(src, *args, module="bpc.cli"):
    return subprocess.run([sys.executable, "-c", f"import sys; from {module} import main; sys.exit(main())", *args],
                          capture_output=True, text=True, cwd=src.parent,
                          env={**os.environ, "PYTHONPATH": str(src), "PYTHONDONTWRITEBYTECODE": "1"})


def _invented_law():
    d = json.loads(RAW)
    cat = d["catalog"]
    cat["metadata"]["title"] = "Privacy Act of Utopia"
    cat["metadata"]["version"] = "Utopian Gazette 7"
    cat["groups"] = cat["groups"][:1]
    cat["groups"][0]["controls"] = cat["groups"][0]["controls"][:2]
    for c, new in zip(cat["groups"][0]["controls"], ("s-1", "s-2")):
        c["id"] = new
    cat["groups"][0]["controls"][1]["props"] = [{"name": "control", "value": "BPC-BLD-06"}]
    return d


def test_the_next_law_needs_one_file_and_no_code(tmp_path):
    src = _copy_of_bpc(tmp_path)
    (src / "bpc" / "controls" / "catalogs" / "law" / "utopia-1.json").write_text(json.dumps(_invented_law()))
    build = write_build(tmp_path / "build", {**STATE, "hardening": {"status": "completed", "scanHistory": [{}]}},
                        brd_with(FR_1=["utopia-1:s-1"]))
    (tmp_path / "junit.xml").write_text(JUNIT)

    r = _bpc(src, "report", "--path", str(build), "--framework", "utopia-1")
    assert r.returncode == 0, r.stderr
    assert "Privacy Act of Utopia" in r.stdout and "Utopian Gazette 7" in r.stdout
    assert "2 entries: 0 evidence shown, 2 evidence incomplete, 0 no evidence" in r.stdout

    anchor = _bpc(src, "dossier", "keygen", "signer").stdout.split()[2]
    r = _bpc(src, "dossier", "build", "--path", str(build), "--key", "signer", "--out", "d", "--run", "junit.xml",
             "--commit", COMMIT, "--framework", "utopia-1")
    assert r.returncode == 0, r.stderr
    line = (": 2 entries: 1 evidence shown (0 whose runs name the commit, 1 only by the "
            "statement of whoever made the dossier), 1 evidence incomplete, 0 no evidence")
    assert line in r.stderr
    v = _bpc(src, "dossier", "verify", "d", "--anchor", anchor)
    assert v.returncode == 0 and line in v.stdout, v.stdout + v.stderr


def test_the_next_law_reaches_the_servers_controls_too(tmp_path):
    src = _copy_of_bpc(tmp_path)
    d = _invented_law()
    d["catalog"]["groups"][0]["controls"][0]["props"] = [{"name": "control", "value": "BPC-SCAN-01"}]
    (src / "bpc" / "controls" / "catalogs" / "law" / "utopia-1.json").write_text(json.dumps(d))
    code = ("from bpc.controls.engine import default_controls as d; "
            "print([m for m in d().get('BPC-SCAN-01').mappings if m['framework'] == 'utopia-1'])")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(src)}, cwd=tmp_path)
    assert "'requirement': 's-1'" in r.stdout, r.stderr


@pytest.mark.parametrize("module", ["bpc.cli", "bpc.server.cli"])
def test_a_broken_law_file_stops_the_command_with_its_name(tmp_path, module):
    src = _copy_of_bpc(tmp_path)
    (src / "bpc" / "controls" / "catalogs" / "law" / "utopia-1.json").write_text("{")
    r = _bpc(src, "--help", module=module)
    assert r.returncode == 1 and "utopia-1.json" in r.stderr and "Traceback" not in r.stderr


# ---------- legal_refs ----------

@pytest.mark.parametrize("refs, message", [
    ([f"{GDPR}:Art.17.9"], f'FR-2 cites "{GDPR}:Art.17.9"'),
    ([f"{GDPR}:Art.17.9"], f"{GDPR}:Art.17.1"),  # the nearest valid one is named
    (["gdpr:Art.17.1"], GDPR),
    (["Art.17.1"], "Art.17.1"),
    ([7], "FR-2"),
    ("Art.17.1", "FR-2"),
    ({"a": 1}, "FR-2"),
])
def test_a_reference_to_no_entry_is_an_error_in_every_command(world, capsys, refs, message):  # noqa: F811
    build = write_build(world["tmp"] / "b", None, brd_with(FR_2=refs))
    world["build"] = build
    assert main(["report", "--path", str(build)]) == buildreport.EXIT_NO_EVIDENCE
    assert message in capsys.readouterr().err
    for kw in ({}, {"laws": [GDPR]}):  # with and without the law asked for
        with pytest.raises(D.DossierError, match=re.escape(message)):
            make(world, **kw)
        assert not (world["tmp"] / "dossier").exists()


def test_a_reference_on_a_requirement_whose_id_is_not_text_is_an_error(world):  # noqa: F811
    """The dossier leaves such a row out, so its failed test would go unseen."""
    brd = brd_with(FR_1=[f"{GDPR}:Art.17.1"])
    brd["requirements"].append({"id": 7, "legal_refs": [f"{GDPR}:Art.17.1"]})
    with pytest.raises(D.DossierError, match="give it an id"):
        dossier(world, brd=brd)


def test_a_law_cannot_take_the_name_of_a_framework(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(SRC, src)
    shutil.copy(src / "bpc/controls/catalogs/law" / f"{GDPR}.json", src / "bpc/controls/catalogs/law/nist-ssdf-1.1.json")
    r = subprocess.run([sys.executable, "-m", "bpc.cli", "--help"], env={**os.environ, "PYTHONPATH": str(src)},
                       capture_output=True, text=True)
    assert r.returncode == 1 and "nist-ssdf-1.1.json" in r.stderr and "Traceback" not in r.stderr


def test_a_reference_on_an_entry_without_an_id_is_an_error(world):  # noqa: F811
    brd = copy.deepcopy(BRD)
    brd["requirements"].append({"description": "no id", "legal_refs": [f"{GDPR}:Art.17.1"]})
    world["build"] = write_build(world["tmp"] / "b", None, brd)
    with pytest.raises(D.DossierError, match="no id"):
        make(world, laws=[GDPR])


# ---------- the dossier ----------

def test_the_three_states_in_a_dossier(world):  # noqa: F811
    state = {**STATE, "hardening": {"status": "completed", "scanHistory": [{}]}}
    out, m = dossier(world, state=state, brd=brd_with(
        FR_1=[f"{GDPR}:Art.17.1"],                        # passes
        FR_10=[f"{GDPR}:Art.15.1", f"{GDPR}:Art.17.1"],   # fails
        FR_2=[f"{GDPR}:Art.16"],                          # passes
        SC_1=[f"{GDPR}:Art.25.1"]))                       # has no test
    assert gdpr_row(m, "Art.16")["state"] == "evidence_shown"
    assert gdpr_row(m, "Art.15.1")["state"] == "evidence_incomplete"  # its test failed
    assert gdpr_row(m, "Art.17.1")["state"] == "evidence_incomplete"  # one passes, one fails
    assert gdpr_row(m, "Art.25.1")["state"] == "evidence_incomplete"  # cited, no test
    assert gdpr_row(m, "Art.32.1.d")["state"] == "evidence_incomplete"  # a scan ran, no citing requirement
    assert gdpr_row(m, "Art.20.1")["state"] == "no_evidence"
    n = len(FRAMEWORKS[GDPR].law.entries)
    assert m["laws"][0]["counts"] == {"evidence_shown": 1, "evidence_incomplete": 4, "no_evidence": n - 5}
    assert len(m["laws"][0]["entries"]) == n
    r = verify(out, world["signer"])
    assert r.ok, r.errors


def test_a_control_with_no_evidence_leaves_no_evidence(world):  # noqa: F811
    _, m = dossier(world)
    row = gdpr_row(m, "Art.32.1.d")
    assert row["state"] == "no_evidence" and {c["status"] for c in row["controls"]} == {"no_evidence"}


def test_a_failed_control_keeps_an_entry_from_being_shown(world):  # noqa: F811
    refs = brd_with(FR_1=[f"{GDPR}:Art.32.1.d"])
    _, m = dossier(world, "a", brd=refs)
    assert gdpr_row(m, "Art.32.1.d")["state"] == "evidence_shown"
    _, m = dossier(world, "b", brd=refs, state={**STATE, "hardening": {"status": "failed"}})
    assert gdpr_row(m, "Art.32.1.d")["state"] == "evidence_incomplete"


COMMIT_PROP = '<properties><property name="commit" value="{}"/></properties>\n<testcase classname="tests.test_links"'


@pytest.mark.parametrize("run_commit, build_commit, state, says", [
    (COMMIT, COMMIT, "evidence_shown", "run"),
    (COMMIT[:12], COMMIT, "evidence_shown", "run"),
    (None, COMMIT, "evidence_shown", "stated"),        # the run does not say; the dossier's maker does, and it shows
    ("0" * 40, COMMIT, "evidence_incomplete", None),   # not proven at all
    ("not-a-commit", COMMIT, "evidence_incomplete", None),
    (None, None, "evidence_incomplete", "none"),       # no release commit named
])
def test_a_run_of_another_commit_does_not_count(world, run_commit, build_commit, state, says):  # noqa: F811
    junit = JUNIT if run_commit is None else JUNIT.replace(
        '<testcase classname="tests.test_links"', COMMIT_PROP.format(run_commit), 1)
    out, m = dossier(world, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]), junit=junit, commit=build_commit)
    row = gdpr_row(m, "Art.17.1")
    assert row["state"] == state and row["requirements"] == [
        {"id": "FR-1", "verdict": "proven", "commit": says} if says else {"id": "FR-1", "verdict": "no_passing_run"}]
    assert verify(out, world["signer"]).ok


NAMED = '<properties><property name="commit" value="{}"/></properties>'
CASE = '<testcase classname="tests.test_links" name="{}">{}</testcase>'


def suite(*cases, commit=COMMIT):
    """One <testsuite>; a case is a test name, or (name, "skipped" or "failure")."""
    body = "".join(CASE.format(*((c, "") if isinstance(c, str) else (c[0], f"<{c[1]}/>"))) for c in cases)
    return f'<testsuite name="s">{NAMED.format(commit) if commit else ""}{body}</testsuite>'


OLD = "0" * 40


@pytest.mark.parametrize("files, says", [
    ([suite("test_FR_1_a", "test_FR_1_b")], "run"),
    ([suite("test_FR_1_a"), suite("test_FR_1_b", commit=OLD)], None),                # one half ran elsewhere
    ([suite("test_FR_1_a", ("test_FR_1_b", "skipped")), suite("test_FR_1_b", commit=OLD)], None),
    ([suite("test_FR_1_a", ("test_FR_1_b", "skipped"))], None),
    ([suite("test_FR_1_a"), suite("test_FR_1_b", commit=None)], "stated"),           # the weakest tie is told
    ([suite("test_FR_1_a", ("test_FR_1_b", "skipped")), suite("test_FR_1_a", "test_FR_1_b")], "run"),  # two systems
    ([suite(("test_FR_1_a", "skipped")), suite("test_FR_1_a", commit=None)], "stated"),  # skipped where it is named
    ([suite("test_FR_1_a", commit=None), suite("test_FR_1_a")], "run"),              # one run that names it is enough
    # one file: a suite's commit is not its neighbour's
    ([f"<testsuites>{suite('test_FR_1_a')}{suite('test_x_FR_1', commit=None)}</testsuites>"], "stated"),
    ([f"<testsuites>{suite('test_FR_1_a')}{suite('test_x_FR_1', commit=OLD)}</testsuites>"], None),
    ([f"<testsuites>{NAMED.format(COMMIT)}{suite('test_FR_1_a', commit=None)}</testsuites>"], "run"),
    # the same test twice in one file: the worse result counts
    ([suite("test_FR_1_a", ("test_FR_1_a", "failure"))], None),
    ([suite(("test_FR_1_a", "failure"), "test_FR_1_a")], None),
])
def test_every_linked_test_must_pass_on_the_release_commit(world, files, says):  # noqa: F811
    runs = []
    for n, xml in enumerate(files):
        runs.append(world["inputs"] / f"r{n}.xml")
        runs[-1].write_text(xml)
    out, m = dossier(world, runs=runs, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1", f"{GDPR}:Art.17.2"]))
    for entry in ("Art.17.1", "Art.17.2"):  # a requirement that cites two entries speaks to both
        row = gdpr_row(m, entry)
        assert row["requirements"][0].get("commit") == says
        assert row["state"] == ("evidence_shown" if says in ("run", "stated") else "evidence_incomplete")
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("test", ["test_refuses_empty", "tests/test_links.py::test_refuses_empty"])
@pytest.mark.parametrize("named, tie", [(COMMIT, "run"), (OLD, "code"), (None, "code")])
def test_a_design_rule_that_counts_by_its_fingerprint_is_counted_apart(world, named, tie, test):  # noqa: F811
    path = design(world["tmp"], R1=rule(test=test, code={"commit": named, "fingerprint": FP}))
    out, m = dossier(world, runs=[], designs=[path], fingerprint=FP, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    assert gdpr_row(m, "Art.17.1")["requirements"][0]["commit"] == tie
    assert m["laws"][0]["shown_by"] == {"run": tie == "run", "code": tie == "code", "stated": 0}
    md = (out / "dossier.md").read_text()
    assert ("1 by a code fingerprint that whoever made the dossier gave" in md) == (tie == "code")
    assert ("(a run counts by a code fingerprint that whoever made the dossier gave; it names another commit or none)" in md) == (tie == "code")
    assert "or whoever made the dossier states it, or gave the fingerprint of the code" in md
    assert verify(out, world["signer"]).ok


@pytest.mark.parametrize("junit_commit, tie", [(None, "stated"), (COMMIT, "code")])
def test_the_weakest_of_mixed_ties_is_told(world, junit_commit, tie):  # noqa: F811
    """FR-1 rests on a fingerprint and a JUnit run; Art.16 on FR-1 and on FR-2, which has the JUnit run alone."""
    path = design(world["tmp"], R1=rule(code={"commit": OLD, "fingerprint": FP}))
    junit = world["inputs"] / "mixed.xml"
    junit.write_text(suite("test_FR_1_FR_2_a", commit=junit_commit))
    out, m = dossier(world, runs=[junit], designs=[path], fingerprint=FP,
                     brd=brd_with(FR_1=[f"{GDPR}:Art.17.1", f"{GDPR}:Art.16"], FR_2=[f"{GDPR}:Art.16"]))
    assert gdpr_row(m, "Art.17.1")["requirements"][0]["commit"] == tie
    assert m["laws"][0]["shown_by"] == {"run": 0, "code": 0, "stated": 0, tie: 2}
    assert verify(out, world["signer"]).ok


def test_a_rule_and_a_junit_test_of_one_name_are_told_apart(world):  # noqa: F811
    """The dossier never takes the two for one test, so the run that names the commit cannot speak for the rule."""
    junit = world["inputs"] / "same.xml"
    junit.write_text(suite("test_FR_1_a").replace("tests.test_links", "tests/test_links.py"))
    path = design(world["tmp"], R1=rule(test="test_FR_1_a", code={"commit": OLD, "fingerprint": FP}))
    out, m = dossier(world, runs=[junit], designs=[path], fingerprint=FP, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    assert len({t["test"] for t in m["requirements"][0]["tests"]}) == 1 < len(m["requirements"][0]["tests"])
    assert gdpr_row(m, "Art.17.1")["requirements"][0]["commit"] == "code"
    assert verify(out, world["signer"]).ok


def test_an_entry_two_requirements_cite_rests_on_the_weaker_one(world):  # noqa: F811
    path = design(world["tmp"], R1=rule(requirements=["FR-1"], code={"commit": OLD, "fingerprint": FP}))
    junit = world["inputs"] / "plain.xml"
    junit.write_text(suite("test_FR_2_a", commit=None).replace("test_links", "test_urls"))  # FR-1 lists test_links
    _, m = dossier(world, runs=[junit], designs=[path], fingerprint=FP,
                   brd=brd_with(FR_1=[f"{GDPR}:Art.16"], FR_2=[f"{GDPR}:Art.16"]))
    assert [q["commit"] for q in gdpr_row(m, "Art.16")["requirements"]] == ["code", "stated"]
    assert m["laws"][0]["shown_by"] == {"run": 0, "code": 0, "stated": 1}


def test_a_requirement_whose_changed_test_nobody_reviewed_shows_nothing_for_a_law(world):  # noqa: F811
    """Everything passed, but a design rule's test changed after its first run: "unreviewed", not "proven"."""
    path = design(world["tmp"], R1=rule(test_changed_after_red=True))
    out, m = dossier(world, runs=[], designs=[path], brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    row = gdpr_row(m, "Art.17.1")
    assert row["requirements"] == [{"id": "FR-1", "verdict": "unreviewed"}] and row["state"] == "evidence_incomplete"
    assert m["laws"][0]["counts"]["evidence_shown"] == 0
    line = next(ln for ln in (out / "dossier.md").read_text().splitlines() if ln.startswith("| Art.17.1: "))
    assert "**Evidence incomplete**" in line and "FR-1: Passed, test changed, review not recorded" in line
    assert verify(out, world["signer"]).ok


def test_a_run_that_names_the_commit_is_not_said_to_be_of_the_committed_code(world):  # noqa: F811
    """Changes that were not committed: the record names the release commit, but the code is another."""
    path = design(world["tmp"], R1=rule(code={"commit": COMMIT, "fingerprint": "sha256:" + "2" * 64}))
    out, m = dossier(world, runs=[], designs=[path], brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    assert gdpr_row(m, "Art.17.1")["requirements"][0]["commit"] == "run"
    table = (out / "dossier.md").read_text().split("Evidence shown: ")[1]
    assert "does not show changes that were not committed when it ran" in table
    assert "passed on the release commit" not in table and "passes on the release commit" not in table


def test_the_name_of_a_law_must_match_letter_for_letter(world):  # noqa: F811
    """A disk that ignores case would find the file, and every citation would count as another law's."""
    with pytest.raises(D.DossierError, match="not a law a dossier can show"):
        D.build_dossier(world["build"], world["tmp"] / "x", world["signer"], runs=[world["inputs"] / "junit.xml"],
                        laws=[GDPR.upper()])


@pytest.mark.parametrize("bad", ["a\r\r# compliant", "a\x1b[2K", "a\u2028b", "\ud800"])
def test_text_that_can_leave_its_line_is_refused(bad):
    d = json.loads(RAW)
    d["catalog"]["metadata"]["version"] = bad
    with pytest.raises(laws.LawError, match="one line of text"):
        laws.parse_law(json.dumps(d).encode(), GDPR)
    with pytest.raises(laws.LawError) as exc:
        laws.check_refs([{"id": f"FR{bad}", "legal_refs": [bad]}], laws.installed().values())
    assert str(exc.value).isprintable()


def test_the_looser_rules_of_an_earlier_edition_never_show_a_law():
    """Under edition 2 one passing test was enough; no bpc of that edition showed laws, so such a folder is made up."""
    with pytest.raises(D.DossierError, match="edition"):
        D.assemble(state=STATE, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]), state_raw=b"{}", brd_raw=b"{}",
                   runs=[("evidence/runs/01-a.xml", suite("test_FR_1_a", ("test_FR_1_b", "skipped")).encode())],
                   scans=[], attachments=[], created_at=CREATED, commit=COMMIT, public_key=None, edition=2,
                   laws=[(f"evidence/laws/01-{GDPR}.json", RAW)], controls_raw=D.BUILD_CONTROLS.read_bytes())


def test_a_large_law_is_read_in_reasonable_time():
    d = json.loads(RAW)
    group = d["catalog"]["groups"][0]
    group["controls"] = [{**group["controls"][0], "id": f"s-{n}"} for n in range(20000)]
    start = time.process_time()
    assert len(laws.parse_law(json.dumps(d).encode(), GDPR).entries) > 20000
    assert time.process_time() - start < 4  # comparing each id with all others took far longer


def test_a_law_file_that_cannot_be_opened_is_named(tmp_path, monkeypatch):
    (tmp_path / "y.json").mkdir()
    monkeypatch.setattr(laws, "LAW_DIR", tmp_path)
    with pytest.raises(laws.LawError, match="y.json"):
        laws.installed.__wrapped__()


def test_a_listed_test_file_that_is_missing_from_the_results_is_not_shown(world):  # noqa: F811
    brd = brd_with(FR_1=[f"{GDPR}:Art.17.1"])
    brd["requirements"][0]["test_files"] = ["tests/test_erase_everywhere.py"]
    _, m = dossier(world, brd=brd)
    assert gdpr_row(m, "Art.17.1")["state"] == "evidence_incomplete"


@pytest.mark.parametrize("commit, state", [(COMMIT, "evidence_shown"), (OLD, "evidence_incomplete")])
def test_a_design_rule_of_other_code_shows_nothing(world, commit, state):  # noqa: F811
    path = design(world["tmp"], R1=rule(code={"commit": commit, "fingerprint": FP}))
    out, m = dossier(world, runs=[], designs=[path], brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    row = gdpr_row(m, "Art.17.1")
    assert row["state"] == state and row["requirements"][0].get("commit") == ("run" if commit == COMMIT else None)
    assert verify(out, world["signer"]).ok


def test_the_summary_counts_a_statement_apart_from_a_run_that_names_its_commit(world):  # noqa: F811
    """FR-1 passes in a run that names the commit, FR-2 only in one that does not. An entry both cite rests on
    the statement."""
    other = world["inputs"] / "other.xml"
    other.write_text(JUNIT.replace('<testcase classname="tests.test_links"', COMMIT_PROP.format(COMMIT), 1)
                     .replace("test_FR_1_FR_2_round_trip", "test_round_trip").replace("test_FR_2_", "test_"))
    plain = world["inputs"] / "plain.xml"
    plain.write_text('<testsuite><testcase classname="tests.test_urls" name="test_FR_2_rejects"/></testsuite>')
    out, m = dossier(world, runs=[other, plain], brd=brd_with(
        FR_1=[f"{GDPR}:Art.17.1", f"{GDPR}:Art.16"], FR_2=[f"{GDPR}:Art.15.1", f"{GDPR}:Art.16"]))
    assert m["laws"][0]["shown_by"] == {"run": 1, "code": 0, "stated": 2} and m["laws"][0]["counts"]["evidence_shown"] == 3
    line = "3 evidence shown (1 whose runs name the commit, 2 only by the statement of whoever made the dossier)"
    assert line in (out / "dossier.md").read_text()
    r = verify(out, world["signer"])
    assert r.ok and r.stats["laws"][GDPR]["shown_by"] == {"run": 1, "code": 0, "stated": 2}


def test_the_document_puts_limits_and_duties_next_to_the_state(world):  # noqa: F811
    out, m = dossier(world, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    md = (out / "dossier.md").read_text()
    law = FRAMEWORKS[GDPR].law
    for e in law.entries:
        line = next(ln for ln in md.splitlines() if ln.startswith(f"| {e.id}: "))
        assert e.limits in line and e.duty in line, e.id
        assert ("**Evidence shown**" in line) == (e.id == "Art.17.1"), e.id
    n = len(law.entries)
    assert (f"{n} entries: 1 evidence shown (0 whose runs name the commit, 1 only by the statement of whoever made the "
            f"dossier), 0 evidence incomplete, {n - 1} no evidence") in md
    assert laws.NEXT_STEP in md  # a reader of many "no evidence" rows learns what would change that
    assert law.text_version in md and law.source in md and law.checked in md
    assert "whoever made the dossier states it" in md
    assert not re.search(r"\bcompliant\b|\| \*\*met\*\*", md, re.I)


def test_a_dossier_without_a_law_is_unchanged(world):  # noqa: F811
    out = make(world)
    assert "laws" not in json.loads((out / "dossier.json").read_text()) and not (out / "evidence/laws").exists()


def _resign(world, out, render=True):  # noqa: F811
    m = json.loads((out / "dossier.json").read_text())
    if render:
        (out / "dossier.md").write_text(D.render_markdown(m))
    D.write_signature(out, D.manifest_of(out, created_at=CREATED, build_id=m["build"]["id"]), world["signer"])


@pytest.mark.parametrize("tamper", [
    lambda m: gdpr_row(m, "Art.20.1").update(state="evidence_shown"),
    lambda m: m["laws"][0]["counts"].update(evidence_shown=40),
    lambda m: gdpr_row(m, "Art.20.1").update(limits="Nothing."),
    lambda m: m["laws"][0]["entries"].pop(),
])
def test_a_resigned_false_state_is_refused(world, tamper):  # noqa: F811
    out, m = dossier(world)
    tamper(m)
    (out / "dossier.json").write_bytes(D.model_json(m))
    _resign(world, out)
    assert "model_mismatch" in codes(verify(out, world["signer"]))


@pytest.mark.parametrize("value", [[], None, 1, [1], [{}], [{"path": "evidence/scans/01-gitleaks.json"}]])
def test_a_malformed_laws_field_is_refused_not_a_crash(world, value):  # noqa: F811
    out, m = dossier(world)
    m["laws"] = value
    (out / "dossier.json").write_bytes(D.model_json(m))
    _resign(world, out, render=False)
    assert "model_mismatch" in codes(verify(out, world["signer"]))


def test_a_law_copy_that_is_not_the_installed_one_is_named(world, monkeypatch):  # noqa: F811
    """An old dossier carries the text it was built against; a reader learns that the installed one differs."""
    out, _ = dossier(world)
    assert verify(out, world["signer"]).warnings == []
    newer = json.loads(RAW)
    newer["catalog"]["metadata"]["version"] = "a later text"
    newer["catalog"]["groups"][0]["controls"][0]["parts"][2]["prose"] = "Nothing."
    entry = newer["catalog"]["groups"][0]["controls"][0]["id"]
    changed = laws.parse_law(json.dumps(newer).encode(), GDPR)
    monkeypatch.setattr(D, "law_file", lambda law_id: json.dumps(newer).encode())
    monkeypatch.setattr(laws, "installed", lambda: {GDPR: changed})
    r = verify(out, world["signer"])
    assert r.ok, r.errors
    assert f"differing entries: 1 ({entry})" in r.warnings[0].message
    assert [w.code for w in r.warnings] == ["law_differs"]
    newer = json.loads(RAW)
    newer["catalog"]["metadata"]["version"] = "a later text"  # the entries are the same
    changed = laws.parse_law(json.dumps(newer).encode(), GDPR)
    (w,) = verify(out, world["signer"]).warnings
    assert w.code == "law_differs" and "no entry differs, only the file's own data (here: a later text," in w.message
    monkeypatch.setattr(D, "law_file", lambda law_id: None)
    monkeypatch.setattr(laws, "installed", lambda: {})
    (w,) = verify(out, world["signer"]).warnings
    assert w.code == "law_differs" and "this bpc does not ship this law" in w.message and "differ" not in w.message


def test_verify_needs_no_other_law_and_no_control_that_was_since_removed(world, monkeypatch):  # noqa: F811
    """A dossier is judged by its own folder: what the reader's bpc ships must not change the verdict."""
    out, _ = dossier(world, brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    tracker = json.loads((out / D.BRD_COPY).read_text())
    tracker["requirements"][1]["legal_refs"] = ["law-the-reader-lacks:s-1"]
    (out / D.BRD_COPY).write_text(json.dumps(tracker))
    monkeypatch.setattr(laws, "_control_ids", lambda: frozenset())
    fewer = tuple(c for c in buildreport.build_controls() if c.id not in ("BPC-BLD-06", "BPC-BLD-08"))
    monkeypatch.setattr(buildreport, "build_controls", lambda: fewer)
    monkeypatch.setattr(D, "BUILD_CONTROLS", write_build(world["tmp"] / "newer") / D.BRD_FILE)  # any other file
    m = json.loads((out / "dossier.json").read_text())
    m["evidence"]["brd_tracker"]["sha256"] = D._sha((out / D.BRD_COPY).read_bytes())
    (out / "dossier.json").write_bytes(D.model_json(m))
    _resign(world, out)
    r = verify(out, world["signer"])
    assert r.ok, r.errors
    assert [w.code for w in r.warnings] == ["controls_differ"]


@pytest.mark.parametrize("raw", [b"[]", b'{"controls": 1}', b'{"controls": [{"id": "BPC-BLD-06"}]}', b"{",
                                 b'{"controls": [{"id": "BPC-BLD-06", "check": {"kind": "new"}}]}'])
def test_control_definitions_that_cannot_be_read_are_refused_not_a_crash(world, raw):  # noqa: F811
    out, _ = dossier(world)
    (out / D.CONTROLS_COPY).write_bytes(raw)
    _resign(world, out)
    assert codes(verify(out, world["signer"])) == {"model_mismatch"}


@pytest.mark.parametrize("refs", [[f"{GDPR}:Art.99.1"], f"{GDPR}:Art.20.1"])
def test_verify_refuses_a_bad_reference_to_its_own_law(world, refs):  # noqa: F811
    out, m = dossier(world)
    tracker = json.loads((out / D.BRD_COPY).read_text())
    tracker["requirements"][0]["legal_refs"] = refs
    (out / D.BRD_COPY).write_text(json.dumps(tracker))
    _resign(world, out)
    r = verify(out, world["signer"])
    assert codes(r) == {"model_mismatch"} and "FR-1" in str(r.errors[0])


def test_dossier_refuses_a_framework_that_is_not_a_law_and_drops_repeats(world):  # noqa: F811
    with pytest.raises(D.DossierError, match=GDPR):
        make(world, laws=["nist-ssdf-1.1"])
    out = make(world, laws=[GDPR, GDPR])
    assert len(json.loads((out / "dossier.json").read_text())["laws"]) == 1


# ---------- bpc report ----------

def test_the_build_report_never_goes_past_incomplete(tmp_path):
    """The report sees the tracker's word, not a recorded run, so it cannot show evidence for a legal entry."""
    brd = brd_with(FR_1=[f"{GDPR}:Art.17.1"])
    m = report_model(load_evidence(write_build(tmp_path / "b", None, brd), None))
    info = m["laws"][GDPR]
    assert GDPR not in m["frameworks"]
    row = next(r for r in info["entries"] if r["entry"] == "Art.17.1")
    assert row["state"] == "evidence_incomplete" and row["requirements"][0]["id"] == "FR-1"
    assert info["counts"]["evidence_shown"] == 0 and sum(info["counts"].values()) == len(info["entries"])
    md = render_markdown(m)
    line = next(ln for ln in md.splitlines() if ln.startswith("| Art.17.1: "))
    assert "**Evidence incomplete**" in line and "complete" in line and "bpc dossier" in md
    assert "is not proven by recorded test runs" in md and "own section" not in md  # this report has none
    assert "**No evidence**" in next(ln for ln in md.splitlines() if ln.startswith("| Art.20.1: "))


# ---------- the server's documents ----------

def test_server_states_limits_and_counts(ledger):
    def rows():
        return {r["requirement"]: r for r in requirement_status(evaluate(ledger, P), default_controls(), GDPR)}

    assert {r["status"] for r in rows().values()} == {"no_evidence"}
    put(ledger, "scan", "ci_verified", name="semgrep")
    after = rows()
    assert after["Art.32.1.d"]["status"] == "evidence_incomplete" and after["Art.17.1"]["status"] == "no_evidence"
    assert after["Art.17.1"]["limits"] and after["Art.17.1"]["duty"]

    ledger.checkpoint()
    m = conformance.build_model(ledger, project=P, subject={"framework": GDPR},
                                checkpoint=CheckpointRef.latest(ledger, P), org_checkpoint=None, org_name="Acme",
                                version=1, supersedes=None)
    law = FRAMEWORKS[GDPR].law
    assert m["title"].endswith("evidence report") and dict(m["summary"])["no_evidence"] == len(law.entries) - 1
    assert oscal_errors(conformance.render_oscal(m), "assessment-results") == []
    result = conformance.render_oscal(m)["assessment-results"]["results"][0]
    assert "findings" not in result  # OSCAL knows only satisfied and not-satisfied; this report says neither
    said = {o["title"].split(":")[0]: o for o in result["observations"]}
    assert said["Art.32.1.d"]["props"][0]["value"] == "evidence_incomplete" and "Art.17.1" not in said
    picked = result["reviewed-controls"]["control-selections"][0]
    assert {"control-id": "Art.32.1.d"} in picked["include-controls"]
    assert {"control-id": "Art.17.1"} in picked["exclude-controls"]
    assert law.text_version in json.dumps(conformance.render_oscal(m), ensure_ascii=False)
    md, page = conformance.render_markdown(m), conformance.render_html(m)
    for e in law.entries:
        line = next(ln for ln in md.splitlines() if ln.startswith(f"| {e.id} |"))
        assert e.limits in line and e.duty in line
    assert laws.NEXT_STEP.split(" (")[0] in md
    assert law.entries[0].duty in page and law.text_version in md and law.text_version in page


def test_a_law_that_no_control_speaks_to_gives_a_valid_oscal_report(ledger, monkeypatch):
    monkeypatch.setitem(FRAMEWORKS, "utopia-1", replace(FRAMEWORKS[GDPR], id="utopia-1"))
    put(ledger, "agent_session", "declared")
    ledger.checkpoint()
    m = conformance.build_model(ledger, project=P, subject={"framework": "utopia-1"},
                                checkpoint=CheckpointRef.latest(ledger, P), org_checkpoint=None, org_name="Acme",
                                version=1, supersedes=None)
    assert dict(m["summary"])["no_evidence"] == len(FRAMEWORKS[GDPR].law.entries)
    oscal = conformance.render_oscal(m)
    assert oscal_errors(oscal, "assessment-results") == []
    # OSCAL wants controls named, or "all"; every entry is then excluded, so nobody reads that all were assessed
    (picked,) = oscal["assessment-results"]["results"][0]["reviewed-controls"]["control-selections"]
    assert picked["include-all"] == {}
    assert picked["exclude-controls"] == [{"control-id": e.id} for e in FRAMEWORKS[GDPR].law.entries]
    assert "were not assessed" in picked["remarks"]


def test_a_controls_file_of_the_operators_own_keeps_the_laws_mappings(tmp_path):
    own = tmp_path / "controls.json"
    own.write_bytes(Path(engine.DEFAULT_CONTROLS).read_bytes())
    mapped = {(c.id, m["requirement"]) for c in engine.load_controls(own).controls for m in c.mappings
              if m["framework"] == GDPR}
    assert ("BPC-SCAN-01", "Art.32.1.d") in mapped
    data = laws.with_law_mappings(json.loads(own.read_bytes()))
    assert laws.with_law_mappings(data) == data  # a file that already has them gets none twice


@pytest.mark.parametrize("broken", [{}, {"controls": [{}]}])
def test_a_broken_controls_file_of_the_operators_own_is_refused_by_what_is_in_it(tmp_path, broken):
    (tmp_path / "controls.json").write_text(json.dumps(broken))
    with pytest.raises(engine.ControlError):
        engine.load_controls(tmp_path / "controls.json")


def test_the_action_plan_puts_limits_and_duties_beside_each_entry(ledger):
    put(ledger, "agent_session", "declared")
    ledger.checkpoint()
    m = poam.build_model(ledger, project=P, subject={"scope": "project"}, checkpoint=CheckpointRef.latest(ledger, P),
                         org_checkpoint=None, org_name="Acme", version=1, supersedes=None)
    named = {e for i in m["open_items"] for f in i["affects"] if f["framework"] == GDPR for e in f["requirements"]}
    assert named
    oscal = poam.render_oscal(m)
    assert oscal_errors(oscal, "poam") == []
    for text in (poam.render_markdown(m), html.unescape(poam.render_html(m)), json.dumps(oscal, ensure_ascii=False)):
        for e in FRAMEWORKS[GDPR].law.entries:
            assert (e.limits in text and e.duty in text) == (e.id in named), e.id


def test_the_overview_counts_every_entry_of_a_law(ledger):
    put(ledger, "agent_session", "declared")
    ledger.checkpoint()
    m = overview.build_model(ledger, project=P, subject={"scope": "project"},
                             checkpoint=CheckpointRef.latest(ledger, P), org_checkpoint=None, org_name="Acme",
                             version=1, supersedes=None)
    n = len(FRAMEWORKS[GDPR].law.entries)
    assert GDPR not in {p["id"] for p in m["posture"]}
    row = next(p for p in m["laws"] if p["id"] == GDPR)
    assert dict(row["counts"]) == {"evidence_shown": 0, "evidence_incomplete": 0, "no_evidence": n}
    assert f"| 0 | 0 | {n} | {n} |" in overview.render_markdown(m)


# ---------- a dossier with a law that readers already hold ----------

GOLDEN = Path(__file__).resolve().parents[1] / "dossier" / "golden"
GOLDEN_LAWS = ("law-edition-3", "law-states-edition-3", "law-no-commit-edition-3")
GOLDEN_4 = "law-proposed-edition-4"


@pytest.mark.parametrize("name", GOLDEN_LAWS)
def test_a_stored_dossier_with_a_law_still_verifies(name, capsys):
    """Never rebuild these folders to make this pass: a failure means that dossiers people hold stop verifying."""
    code = main(["dossier", "verify", str(GOLDEN / name), "--anchor", "oGOs4NhTsD4mofAFQUV5vmvoBcnHdMrzPoMhJtfRR3A"])
    out = capsys.readouterr().out
    assert code == 0, out
    text = "OJ L 119, 4.5.2016" if name == "law-edition-3" else "Utopian Gazette 7"
    assert text in out.splitlines()[-1]  # the version of the law's text stands in the short output too


def test_the_stored_dossiers_hold_every_sentence_a_row_can_have():
    text = "".join((GOLDEN / name / "dossier.md").read_text() for name in GOLDEN_LAWS)
    for said in [*laws.TIES.values(), *laws._CONTROL_SAYS.values(), *laws.STATE_LABEL.values(), "Would support it",
                 "by a code fingerprint"]:
        assert said in text, said


def test_a_law_is_shown_once_and_counts_as_two_files(world, monkeypatch):  # noqa: F811
    with pytest.raises(D.DossierError, match="there twice"):
        D.assemble(state=STATE, brd=BRD, state_raw=b"{}", brd_raw=b"{}", runs=[], scans=[], attachments=[],
                   created_at=CREATED, commit=COMMIT, public_key=None, controls_raw=D.BUILD_CONTROLS.read_bytes(),
                   laws=[(f"evidence/laws/{n}-{GDPR}.json", RAW) for n in ("01", "02")])
    for name, kw in (("law", {"laws": [GDPR]}), ("none", {})):  # a dossier without a law loses no place to it
        files = sum(p.is_file() for p in make(world, name, **kw).rglob("*")) - 1  # the signature is not in the list
        monkeypatch.setattr(D, "MAX_FILES", files)
        assert verify(make(world, f"{name}-exactly", **kw), world["signer"]).ok
        monkeypatch.setattr(D, "MAX_FILES", files - 1)
        with pytest.raises(D.DossierError, match="at most"):
            make(world, f"{name}-over", **kw)
        monkeypatch.undo()


# ---------- references an agent proposed, and the list of what can be cited ----------

def proposed_brd():
    brd = brd_with(FR_1=[f"{GDPR}:Art.17.1", f"{GDPR}:Art.16"])
    for r in brd["requirements"]:
        if r["id"] == "FR-1":
            r["legal_refs_proposed"] = [f"{GDPR}:Art.17.1"]
    return brd


def test_a_proposed_reference_is_told_until_a_person_confirms_it(world):  # noqa: F811
    out, m = dossier(world, brd=proposed_brd())
    assert m["edition"] == 4
    assert [q.get("proposed") for q in gdpr_row(m, "Art.17.1")["requirements"]] == [True]
    assert ["proposed" in q for q in gdpr_row(m, "Art.16")["requirements"]] == [False]
    doc = (out / "dossier.md").read_text()
    assert doc.count(f"({laws.PROPOSED})") == 1 and f"1 cited by a {laws.PROPOSED}" in doc
    r = verify(out, world["signer"])
    assert r.ok, r.errors
    out, m = dossier(world, "confirmed", brd=brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    assert m["edition"] == 3 and laws.PROPOSED not in (out / "dossier.md").read_text()


def test_a_dossier_without_a_law_keeps_its_edition(world):  # noqa: F811
    world["build"] = write_build(world["tmp"] / "b", None, proposed_brd())
    assert json.loads((make(world) / "dossier.json").read_text())["edition"] == 3


def test_an_edition_3_dossier_with_proposed_references_is_warned_of(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(D, "_has_proposed", lambda reqs, law_paths=None: False)  # as bpc 0.3.0 made it
    out, m = dossier(world, brd=proposed_brd())
    monkeypatch.undo()
    assert m["edition"] == 3
    r = verify(out, world["signer"])
    assert r.ok and "proposed_references" in [w.code for w in r.warnings]


@pytest.mark.parametrize("made_by", ["this version", "0.4.2"])
def test_a_proposed_reference_to_a_law_the_dossier_does_not_show_does_not_count(tmp_path, made_by):
    src = _copy_of_bpc(tmp_path)
    (src / "bpc" / "controls" / "catalogs" / "law" / "utopia-1.json").write_text(json.dumps(_invented_law()))
    brd = brd_with(FR_1=[f"{GDPR}:Art.17.1", "utopia-1:s-1"])
    next(r for r in brd["requirements"] if r["id"] == "FR-1")["legal_refs_proposed"] = ["utopia-1:s-1"]
    build = write_build(tmp_path / "build", None, brd)
    (tmp_path / "junit.xml").write_text(JUNIT)
    anchor = _bpc(src, "dossier", "keygen", "signer").stdout.split()[2]
    module = src / "bpc" / "dossier.py"
    code = module.read_text()
    if made_by == "0.4.2":  # it looked at the references to every law
        module.write_text(code.replace("def _has_proposed(", "def _of_any_law(") +
                          "\n\ndef _has_proposed(reqs, law_paths=None):\n    return _of_any_law(reqs)\n")
    for law, edition in ((GDPR, 4 if made_by == "0.4.2" else 3), ("utopia-1", 4)):
        r = _bpc(src, "dossier", "build", "--path", str(build), "--key", "signer", "--out", law, "--run", "junit.xml",
                 "--commit", COMMIT, "--framework", law)
        assert r.returncode == 0, r.stderr
        assert json.loads((tmp_path / law / "dossier.json").read_text())["edition"] == edition
    module.write_text(code)
    for law in (GDPR, "utopia-1"):
        v = _bpc(src, "dossier", "verify", law, "--anchor", anchor)
        assert v.returncode == 0 and "an agent chose references" not in v.stdout + v.stderr, v.stdout + v.stderr


def test_the_build_report_tells_a_proposed_reference(world, capsys):  # noqa: F811
    build = write_build(world["tmp"] / "b", None, proposed_brd())
    assert main(["report", "--path", str(build), "--framework", GDPR]) == 0
    assert capsys.readouterr().out.count(f"({laws.PROPOSED})") == 1


def test_the_stored_edition_4_dossier_says_what_was_proposed():
    """That it verifies is tested with the other editions, in test_dossier_sources."""
    text = (GOLDEN / GOLDEN_4 / "dossier.md").read_text()
    assert f"({laws.PROPOSED})" in text and f"1 cited by a {laws.PROPOSED}" in text


@pytest.mark.parametrize("value", ["x", {"a": 1}, 7, None])
def test_a_malformed_proposed_list_is_an_error(world, value):  # noqa: F811
    brd = proposed_brd()
    for r in brd["requirements"]:
        if r["id"] == "FR-1":
            r["legal_refs_proposed"] = value
    with pytest.raises(D.DossierError, match="legal_refs_proposed is not a list"):
        dossier(world, brd=brd)


@pytest.mark.parametrize("value", [f"{GDPR}:Art.17.1 ", f"{GDPR}:art.17.1", "Art.17.1", f"{GDPR}:Art.20.1",
                                   [f"{GDPR}:Art.17.1"], 7, None])
def test_a_proposed_value_that_is_no_reference_of_its_requirement_is_refused(world, capsys, value):  # noqa: F811
    """Else the reference it was meant for would look confirmed."""
    brd = proposed_brd()
    for r in brd["requirements"]:
        if r["id"] == "FR-1":
            r["legal_refs_proposed"] = [f"{GDPR}:Art.16", value]
    why = "FR-1: legal_refs_proposed holds .*, which is not one of its legal_refs"
    with pytest.raises(D.DossierError, match=why):
        dossier(world, brd=brd)
    for command in (["laws", "--check"], ["report", "--framework", GDPR]):
        assert main([*command, "--path", str(world["build"])]) != 0
        assert re.search(why, capsys.readouterr().err)


@pytest.mark.parametrize("value", ["x", None, {}, 7, [f"{GDPR}:Art.17.1 "], [["x"]]])
def test_an_edition_3_dossier_verifies_whatever_its_proposed_field_holds(world, value):  # noqa: F811
    """bpc 0.3.0 did not read the field, so its dossiers may hold anything there. Edition 4 reads it."""
    def with_value(name, brd):
        out, m = dossier(world, name, brd=brd)
        tracker = json.loads((out / D.BRD_COPY).read_text())
        tracker["requirements"][1]["legal_refs_proposed"] = value
        (out / D.BRD_COPY).write_text(json.dumps(tracker))
        m["evidence"]["brd_tracker"]["sha256"] = D._sha((out / D.BRD_COPY).read_bytes())
        (out / "dossier.json").write_bytes(D.model_json(m))
        _resign(world, out)
        return m["edition"], verify(out, world["signer"])
    edition, r = with_value("three", brd_with(FR_1=[f"{GDPR}:Art.17.1"]))
    assert edition == 3 and r.ok and not r.warnings, r.errors
    edition, r = with_value("four", proposed_brd())
    assert edition == 4 and codes(r) == {"model_mismatch"} and "legal_refs_proposed" in str(r.errors[0])


def test_laws_lists_every_entry_as_it_is_cited(capsys):
    assert main(["laws"]) == 0
    assert GDPR in capsys.readouterr().out
    assert main(["laws", GDPR]) == 0
    text = capsys.readouterr().out
    for e in FRAMEWORKS[GDPR].law.entries:
        assert f"\n{GDPR}:{e.id}  {e.title}\n" in text and e.limits in text
    assert main(["laws", "utopia"]) == 2
    assert main(["laws", GDPR, "--check"]) == 2


def test_laws_check_reads_a_tracker_that_lists_requirements_by_id(tmp_path, capsys):
    """The conductor writes both shapes, and `bpc report` reads both."""
    path = tmp_path / "BRD-tracker.json"
    check = ["laws", "--check", "--path", str(tmp_path)]
    path.write_text(json.dumps({"requirements": {"P-1": {"legal_refs": [f"{GDPR}:Art.17.1"]}, "P-2": "complete"}}))
    assert main(check) == 0, capsys.readouterr().err
    assert "1 references" in capsys.readouterr().out
    path.write_text(json.dumps({"requirements": {"P-1": {"legal_refs": [f"{GDPR}:Art.17.99"]}}}))
    assert main(check) == 1
    err = capsys.readouterr().err
    assert "P-1" in err and "nearest" in err
    for junk in ('{"requirements": 7}', '{"requirements": null}', '{"requirements": "P-1"}'):
        path.write_text(junk)
        assert main(check) == 1
        assert "has no list of requirements" in capsys.readouterr().err


@pytest.mark.parametrize("name", [".conductor/design.json", "BRD-tracker.json"])
def test_laws_check_reads_only_regular_files_of_the_project(tmp_path, capsys, monkeypatch, name):
    outside, project = tmp_path / "outside.json", tmp_path / "p"
    outside.write_text(json.dumps({"rules": [], "requirements": []}))
    path = project / name
    path.parent.mkdir(parents=True)
    check = ["laws", "--check", "--path", str(project)]

    def refused(says):
        assert main(check) == 1
        err = capsys.readouterr().err
        assert err.startswith("bpc: ") and err.count("\n") == 1 and name in err and says in err, err

    path.symlink_to(outside)
    refused("is a symbolic link; bpc reads only files in the project")
    path.unlink()
    path.symlink_to(tmp_path / "nothing")  # was taken as absent
    refused("is a symbolic link")
    path.unlink()
    path.mkdir()
    refused("is not a regular file")
    path.rmdir()
    os.mkfifo(path)  # was waited on without end
    refused("is not a regular file")
    path.unlink()
    path.write_bytes(outside.read_bytes())
    assert main(check) == 0
    monkeypatch.setattr(buildreport, "MAX_FILE_BYTES", 10)
    refused("is over")


def test_laws_check_does_not_follow_a_linked_folder(tmp_path, capsys):
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "design.json").write_text('{"rules": []}')
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / ".conductor").symlink_to(tmp_path / "elsewhere")
    assert main(["laws", "--check", "--path", str(tmp_path / "p")]) == 1
    assert ".conductor is a symbolic link" in capsys.readouterr().err


@pytest.mark.parametrize("name, key", [(".conductor/design.json", "rules"), ("BRD-tracker.json", "requirements")])
def test_laws_check_finds_a_reference_to_no_entry(tmp_path, capsys, name, key):
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    check = ["laws", "--check", "--path", str(tmp_path)]
    assert main(check) == buildreport.EXIT_NO_EVIDENCE
    path.write_text(json.dumps({key: [{"id": "P-1", "legal_refs": [f"{GDPR}:Art.17.1"]}, {"id": "P-2"}]}))
    assert main(check) == 0
    assert "1 references" in capsys.readouterr().out
    path.write_text(json.dumps({key: [{"id": "P-1", "legal_refs": [f"{GDPR}:Art.17.99"]}]}))
    assert main(check) == 1
    err = capsys.readouterr().err
    assert name in err and "P-1" in err and "nearest" in err
    for junk in ("{", "{}", "[" * 100000, "7"):
        path.write_text(junk)
        assert main(check) == 1
        assert name in capsys.readouterr().err
