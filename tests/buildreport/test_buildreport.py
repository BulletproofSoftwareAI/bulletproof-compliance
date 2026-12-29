"""`bpc report`: a control-mapped report for one conductor build, from the build's own files, with no server."""

import copy
import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from bpc import buildreport
from bpc.buildreport import (BuildControlError, BuildEvidenceError, build_controls, build_id, evaluate,
                             load_evidence, parse_build_controls, render_markdown, report_model)
from bpc.cli import main
from bpc.controls.frameworks import FRAMEWORKS, requirements

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "fixtures" / "sample-build"
GOLDEN = HERE / "golden"
SAMPLE_ID = "7d0c4c1e-2b7a-4f7e-9a51-3f7f1e0a9b42"


def sample_state():
    return json.loads((SAMPLE / "conductor-state.json").read_text())


def project(tmp_path, state=None, brd=None, log_lines=None, name="p"):
    root = tmp_path / name
    root.mkdir()
    if state is not None:
        (root / "conductor-state.json").write_text(json.dumps(state))
    if brd is not None:
        (root / "BRD-tracker.json").write_text(json.dumps(brd))
    if log_lines is not None:
        (root / ".conductor").mkdir()
        (root / ".conductor" / "change-log.jsonl").write_text(
            "".join((ln if isinstance(ln, str) else json.dumps(ln)) + "\n" for ln in log_lines))
    return root


def results_by_id(root, build=None):
    return {r.control.id: r for r in evaluate(load_evidence(root, build))}


# ---------- the golden sample ----------

@pytest.mark.parametrize("fmt, golden", [("markdown", "sample-build.md"), ("json", "sample-build.json")])
def test_sample_build_matches_the_committed_golden(tmp_path, fmt, golden, capsys):
    out = tmp_path / golden
    assert main(["report", "--build", SAMPLE_ID, "--path", str(SAMPLE), "--format", fmt, "--out", str(out)]) == 0
    if os.environ.get("BPC_UPDATE_GOLDEN") == "1":
        shutil.copyfile(out, GOLDEN / golden)
    assert out.read_text(encoding="utf-8") == (GOLDEN / golden).read_text(encoding="utf-8"), \
        "the report changed; if that is intended, rerun with BPC_UPDATE_GOLDEN=1 and review the diff"
    assert (f"Wrote {out}: build {SAMPLE_ID}, 9 pass, 1 fail, 3 no evidence (nist-ssdf-1.1 FAIL; owasp-asvs-5.0 PASS; "
            "slsa-1.2 NO EVIDENCE)") in capsys.readouterr().err


def test_sample_golden_says_what_it_is_and_what_is_missing():
    md = (GOLDEN / "sample-build.md").read_text(encoding="utf-8")
    assert "rests on **declared** evidence" in md and "not CI-verified or approved by a person" in md
    assert "## What is missing" in md
    assert "- BPC-BLD-07: conductor-state.json: verification_status.post_pentest = 'pass' (now 'pending')" in md
    assert "- BPC-BLD-12: conductor-state.json: verification_status.pre_release = 'pass' (now absent)" in md
    assert "- BPC-BLD-13: compliance-evidence/attestations/: signed SLSA provenance for the build's output (none)" in md
    assert "### BPC-BLD-01 Every requirement of the build is tracked to a final state: FAIL" in md
    assert md.index("## Yardstick") < md.index("## Summary") < md.index("## Build controls")
    assert "### NIST SSDF (SP 800-218 v1.1): the development process: FAIL on 11 of 42 requirements" in md
    assert ("### OWASP ASVS 5.0.0 Level 2: application security (V15, the build-time chapter): PASS on 2 of 13 "
            "requirements") in md
    assert "### SLSA Build Level 2: signed, traceable builds: NO EVIDENCE\n" in md
    assert "  - REQ-004: implemented (implemented)" in md
    assert "/Users/" not in md and "/home/" not in md  # nothing from the machine that made it


def test_report_is_deterministic_and_stdout_by_default(capsys):
    assert main(["report", "--path", str(SAMPLE)]) == 0
    first = capsys.readouterr().out
    assert main(["report", "--path", str(SAMPLE)]) == 0
    assert capsys.readouterr().out == first == (GOLDEN / "sample-build.md").read_text(encoding="utf-8")


def test_json_report_shape():
    model = report_model(load_evidence(SAMPLE, SAMPLE_ID))
    assert model["schema"] == "bpc.build-report/v1" and model["assurance"] == "declared"
    assert model["build"]["id"] == SAMPLE_ID and model["build"]["project"] == "payments-api"
    assert model["summary"] == {"pass": 9, "fail": 1, "no_evidence": 3}
    assert set(model["frameworks"]) == {f for f in FRAMEWORKS if not FRAMEWORKS[f].law}
    assert set(model["laws"]) == {f for f in FRAMEWORKS if FRAMEWORKS[f].law}
    assert list(model["frameworks"])[:3] == ["nist-ssdf-1.1", "owasp-asvs-5.0", "slsa-1.2"]  # the yardstick first
    assert [(y["framework"], y["verdict"]) for y in model["yardstick"]] == [
        ("nist-ssdf-1.1", "fail"), ("owasp-asvs-5.0", "pass"), ("slsa-1.2", "no_evidence")]
    slsa = model["yardstick"][2]
    assert slsa["requirements"] == [{"requirement": "build-l1", "status": "no_evidence"},
                                    {"requirement": "build-l2", "status": "no_evidence"}]
    assert slsa["requirements_in_scope"] == 2 and [c["control"] for c in slsa["controls"]] == ["BPC-BLD-13"]
    for fw, info in model["frameworks"].items():
        assert sum(info["counts"].values()) == len(requirements(fw))
    ssdf = {r["requirement"]: r["status"] for r in model["frameworks"]["nist-ssdf-1.1"]["requirements"]}
    assert ssdf["PW.1.2"] == "gap" and ssdf["PW.7.2"] == "met" and ssdf["PW.8.2"] == "no_evidence"
    files = {f["path"]: f["sha256"] for f in model["evidence_files"]}
    assert files["conductor-state.json"] == hashlib.sha256((SAMPLE / "conductor-state.json").read_bytes()).hexdigest()
    assert model["notes"] == [".conductor/change-log.jsonl: 1 lines are from before this build started (or undated) "
                              "and were not counted"]


# ---------- naming the build ----------

def test_build_id_is_the_conductors_audit_session_id_or_its_fallback():
    assert build_id({"governance": {"audit_session_id": "abc"}, "project_name": "x"}) == "abc"
    # conductor hooks/scripts/lib/audit_emitter.py _session_id: sha256(project_name + str(initiated_at))[:16]
    want = hashlib.sha256(b"api2026-12-01T09:00:00Z").hexdigest()[:16]
    assert build_id({"project_name": "api", "initiated_at": "2026-12-01T09:00:00Z"}) == want
    assert build_id({"governance": {"audit_session_id": ""}, "project_name": "api",
                     "initiated_at": "2026-12-01T09:00:00Z"}) == want


def test_another_build_id_is_refused_and_names_the_build_that_is_there(capsys):
    assert main(["report", "--build", "not-this-one", "--path", str(SAMPLE)]) == 3
    err = capsys.readouterr().err
    assert "no conductor evidence found for build not-this-one" in err
    assert f"conductor-state.json there is build {SAMPLE_ID} (project 'payments-api'" in err
    assert "Here is what is missing:" in err


# ---------- degrading clearly ----------

def test_no_conductor_evidence_lists_what_is_missing(tmp_path, capsys):
    empty = project(tmp_path)
    assert main(["report", "--build", "b-1", "--path", str(empty)]) == 3
    err = capsys.readouterr().err
    assert f"no conductor evidence found for build b-1 in {empty}" in err
    for line in ("conductor-state.json: written by the conductor while it builds (missing)",
                 "BRD-tracker.json: the requirements and their status (missing)",
                 ".conductor/change-log.jsonl: one line per file change (missing)"):
        assert f"  - {line}" in err
    assert "Run the build with the conductor in that directory" in err


def test_not_a_directory_and_unreadable_state(tmp_path, capsys):
    assert main(["report", "--path", str(tmp_path / "nowhere")]) == 3
    assert "is not a directory" in capsys.readouterr().err
    bad = project(tmp_path, name="bad")
    (bad / "conductor-state.json").write_text("{not json")
    assert main(["report", "--path", str(bad)]) == 3
    assert "conductor-state.json is not valid JSON" in capsys.readouterr().err
    arr = project(tmp_path, state=[1, 2], name="arr")
    assert main(["report", "--path", str(arr)]) == 3
    assert "conductor-state.json is not a JSON object" in capsys.readouterr().err


def test_oversized_evidence_is_refused(tmp_path, monkeypatch, capsys):
    root = project(tmp_path, state={"project_name": "x"})
    monkeypatch.setattr(buildreport, "MAX_FILE_BYTES", 10)
    assert main(["report", "--path", str(root)]) == 3
    assert "conductor-state.json is over" in capsys.readouterr().err


def test_evidence_that_grows_before_it_is_read_is_held_to_the_limit(tmp_path, monkeypatch):
    path = tmp_path / "f.json"
    path.write_bytes(b"x" * 10)
    monkeypatch.setattr(buildreport, "MAX_FILE_BYTES", 10)
    assert buildreport._read_bytes(tmp_path, "f.json") == b"x" * 10
    opened = os.open

    def grown(name, *args, **kw):
        path.write_bytes(b"x" * 11)
        return opened(name, *args, **kw)

    monkeypatch.setattr(buildreport.os, "open", grown)
    with pytest.raises(buildreport.BuildEvidenceError, match="f.json is over"):
        buildreport._read_bytes(tmp_path, "f.json")


def test_state_alone_gives_a_report_that_says_what_else_is_missing(tmp_path, capsys):
    root = project(tmp_path, state={"project_name": "solo", "initiated_at": "2026-12-01T09:00:00Z"})
    assert main(["report", "--path", str(root)]) == 0
    md = capsys.readouterr().out
    assert "13 build controls: 0 pass, 0 fail, 13 no evidence." in md
    assert "- BPC-BLD-01: BRD-tracker.json: the build's requirements (missing)" in md
    assert "- BPC-BLD-10: .conductor/change-log.jsonl: written by the conductor's change tracker (missing)" in md
    assert "- BPC-BLD-06: conductor-state.json: hardening (missing)" in md
    assert "| `BRD-tracker.json` | not present |" in md


# ---------- each check ----------

def test_gates(tmp_path):
    state = sample_state()
    state["verification_status"].update(post_qa="fail", post_pentest="skipped", post_ciso="advisory_pass_with_findings",
                                        pre_release="pass")
    r = results_by_id(project(tmp_path, state=state))
    assert r["BPC-BLD-04"].status == "fail" and r["BPC-BLD-04"].detail == "verification_status.post_qa is 'fail'"
    assert r["BPC-BLD-07"].status == "no_evidence" and "(now 'skipped')" in r["BPC-BLD-07"].missing
    assert r["BPC-BLD-02"].status == "pass" and r["BPC-BLD-02"].items == (
        "left-pad 1.3.0 is unmaintained; tracked as DEP-7",)
    assert r["BPC-BLD-12"].status == "pass"
    state["verification_status"] = "garbage"
    r = results_by_id(project(tmp_path, state=state, name="q"))
    assert r["BPC-BLD-04"].status == "no_evidence" and r["BPC-BLD-04"].detail.endswith("is absent")


def test_requirements(tmp_path):
    state = sample_state()
    done = {"requirements": {"R1": {"status": "verified_in_staging"}, "R2": "superseded"}}
    assert results_by_id(project(tmp_path, state, done))["BPC-BLD-01"].status == "pass"
    odd = {"requirements": [{"id": "R1", "status": "merged"}, {"id": "R2", "status": "complete"}]}
    r = results_by_id(project(tmp_path, state, odd, name="q"))["BPC-BLD-01"]
    assert r.status == "fail" and r.items == ("R1: merged (other)",)  # an unknown status is never done
    none = results_by_id(project(tmp_path, state, {"requirements": []}, name="r"))["BPC-BLD-01"]
    assert none.status == "no_evidence" and none.detail == "BRD-tracker.json lists no requirements"
    listed = results_by_id(project(tmp_path, state, [{"id": "R1", "status": "done"}], name="s"))["BPC-BLD-01"]
    assert listed.status == "pass"


def test_adversarial_review(tmp_path):
    state = sample_state()
    state["adversarialReview"]["remediationComplete"] = False
    assert results_by_id(project(tmp_path, state))["BPC-BLD-05"].status == "fail"
    del state["adversarialReview"]
    state["adversarial_review"] = {"status": "in_progress"}
    r = results_by_id(project(tmp_path, state, name="q"))["BPC-BLD-05"]
    assert r.status == "no_evidence" and "(now 'in_progress')" in r.missing
    state["adversarial_review"] = {"status": "failed"}
    assert results_by_id(project(tmp_path, state, name="r"))["BPC-BLD-05"].status == "fail"


def test_hardening_skipped_is_never_satisfied(tmp_path):
    state = sample_state()
    state["hardening"] = {"status": "skipped_unavailable", "reason": "Code Hardener is not installed"}
    r = results_by_id(project(tmp_path, state))["BPC-BLD-06"]
    assert r.status == "no_evidence"
    assert "the scan did not run: Code Hardener is not installed" in r.detail
    assert "(now 'skipped_unavailable': the scan did not run)" in r.missing
    state["hardening"] = {"status": "failed", "unfixableFindings": ["a", "b"]}
    r = results_by_id(project(tmp_path, state, name="q"))["BPC-BLD-06"]
    assert r.status == "fail" and r.items == ("a", "b")


def test_agents_and_failed_tasks(tmp_path):
    state = sample_state()
    state["agent_instances"].append({"agent": "rogue"})
    state["failed_tasks"] = [{"step": 7, "name": "Migrate", "failure_type": "timeout"}]
    r = results_by_id(project(tmp_path, state))
    assert r["BPC-BLD-09"].status == "fail" and "(no nhi_id): rogue (unknown)" in r["BPC-BLD-09"].items
    assert r["BPC-BLD-11"].status == "fail" and r["BPC-BLD-11"].items == ("step 7 Migrate: timeout",)
    del state["failed_tasks"]
    state["agent_instances"] = []
    r = results_by_id(project(tmp_path, state, name="q"))
    assert r["BPC-BLD-11"].status == "no_evidence" and r["BPC-BLD-09"].status == "no_evidence"


def test_change_log_counts_only_this_build_and_flags_unattributed_changes(tmp_path):
    state = sample_state()
    lines = [{"ts": "2026-11-01T00:00:00Z", "agent": "a", "phase": 1, "file": "old"},
             {"ts": "2026-12-01T10:00:00.000Z", "agent": "builder", "phase": 3, "tool": "Edit", "file": "a.py"},
             {"ts": "2026-12-01T10:05:00.000Z", "agent": None, "phase": 3, "tool": "Write", "file": "b.py"},
             "not json", "[1]", {"ts": "yesterday", "agent": "x", "phase": 1}]
    ev = load_evidence(project(tmp_path, state, log_lines=lines), None)
    assert len(ev.changes) == 2
    assert ev.notes == [".conductor/change-log.jsonl: 2 lines are not JSON objects and were not counted",
                        ".conductor/change-log.jsonl: 2 lines are from before this build started (or undated) "
                        "and were not counted"]
    r = {x.control.id: x for x in evaluate(ev)}["BPC-BLD-10"]
    assert r.status == "fail" and r.items == ("2026-12-01T10:05:00.000Z Write b.py",)
    r = results_by_id(project(tmp_path, state, log_lines=[lines[0]], name="q"))["BPC-BLD-10"]
    assert r.status == "no_evidence" and r.detail == ".conductor/change-log.jsonl has no entries for this build"
    undated = dict(state, initiated_at=None)
    ev = load_evidence(project(tmp_path, undated, log_lines=lines[:3], name="r"), None)
    assert len(ev.changes) == 3 and "so every .conductor/change-log.jsonl line was counted" in ev.notes[-1]


# ---------- output and options ----------

def test_agent_written_text_cannot_break_the_markdown(tmp_path):
    state = sample_state()
    state["project_name"] = "evil | name\n# injected <script>`x`</script>"
    state["failed_tasks"] = [{"step": 1, "name": "a|b\n## Fake heading", "failure_type": "<img src=x>"}]
    md = render_markdown(report_model(load_evidence(project(tmp_path, state), None)))
    assert "\n# injected" not in md and "\n## Fake heading" not in md
    assert "<script>" not in md and "<img" not in md
    assert "# Build compliance report: evil \\| name # injected &lt;script&gt;'x'&lt;/script&gt;" in md


def test_framework_filter_check_flag_and_unknown_framework(tmp_path, capsys):
    assert main(["report", "--path", str(SAMPLE), "--format", "json", "--framework", "sox-itgc",
                 "--framework", "sox-itgc"]) == 0
    model = json.loads(capsys.readouterr().out)
    assert list(model["frameworks"]) == ["sox-itgc"]
    assert main(["report", "--path", str(SAMPLE), "--check"]) == 1  # REQ-004 is only implemented
    capsys.readouterr()
    clean = sample_state()
    clean["verification_status"].update(post_pentest="pass", pre_release="pass")
    brd = {"requirements": [{"id": "R1", "status": "verified"}]}
    log = [{"ts": "2026-12-01T10:00:00Z", "agent": "b", "phase": 3, "file": "a.py"}]
    assert main(["report", "--path", str(project(tmp_path, clean, brd, log)), "--check"]) == 0
    capsys.readouterr()
    assert main(["report", "--path", str(SAMPLE), "--framework", "made-up"]) == 2
    assert "unknown framework made-up" in capsys.readouterr().err


# ---------- the build controls ----------

def test_every_build_control_maps_to_real_requirements():
    controls = build_controls()
    assert [c.id for c in controls] == [f"BPC-BLD-{i:02d}" for i in range(1, 14)]
    for c in controls:
        for m in c.mappings:
            assert m["requirement"] in requirements(m["framework"])
        # 800-218A keeps SSDF's task ids, so each SSDF mapping holds for the profile too (as in controls.json)
        ssdf = {(m["requirement"], m["relationship"]) for m in c.mappings if m["framework"] == "nist-ssdf-1.1"}
        assert ssdf == {(m["requirement"], m["relationship"]) for m in c.mappings
                        if m["framework"] == "nist-sp-800-218a"}, c.id


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["controls"][0]["mappings"].append(
        {"framework": "nist-ssdf-1.1", "requirement": "PW.99.9", "relationship": "intersects-with"}),
     "nist-ssdf-1.1 has no requirement 'PW.99.9'"),
    (lambda d: d["controls"][0]["mappings"].append(
        {"framework": "made-up", "requirement": "X", "relationship": "intersects-with"}), "unknown framework"),
    (lambda d: d["controls"][0]["mappings"][0].update(relationship="sort-of"), "relationship must be one of"),
    (lambda d: d["controls"][1].update(id=d["controls"][0]["id"]), "duplicate control id"),
    (lambda d: d["controls"][0].update(check={"kind": "vibes"}), "unknown check kind 'vibes'"),
    (lambda d: d["controls"][1].update(check={"kind": "gate"}), "a gate check names its gate"),
    (lambda d: d["controls"][0].update(mappings=[]), "maps to no framework requirement"),
    (lambda d: d["controls"][0].update(title=""), "title is required"),
    (lambda d: d.update(controls=[]), "no build controls"),
])
def test_bad_build_controls_are_refused(mutate, message):
    data = json.loads(buildreport.BUILD_CONTROLS.read_text())
    bad = copy.deepcopy(data)
    mutate(bad)
    with pytest.raises(BuildControlError, match=message.replace("(", r"\(").replace(")", r"\)").replace(".", r"\.")):
        parse_build_controls(bad)


def test_evidence_error_carries_missing_items(tmp_path):
    with pytest.raises(BuildEvidenceError) as exc:
        load_evidence(project(tmp_path), "x")
    assert len(exc.value.missing) == 3


# ---------- SLSA provenance ----------


@pytest.mark.parametrize("failed", [
    ["step 4 auth module: tests failed"], [7], [None], [["nested"]], {"t1": "timeout"}, "everything failed",
])
def test_any_failed_task_fails_whatever_shape_it_has(tmp_path, failed):
    state = sample_state()
    state["failed_tasks"] = failed
    r = results_by_id(project(tmp_path, state))["BPC-BLD-11"]
    assert r.status == "fail" and r.items, r.detail


@pytest.mark.parametrize("empty", [[], {}])
def test_an_empty_failed_tasks_passes(tmp_path, empty):
    state = sample_state()
    state["failed_tasks"] = empty
    assert results_by_id(project(tmp_path, state))["BPC-BLD-11"].status == "pass"


def test_a_null_failed_tasks_is_no_evidence(tmp_path):
    state = sample_state()
    state["failed_tasks"] = None
    assert results_by_id(project(tmp_path, state))["BPC-BLD-11"].status == "no_evidence"


def test_a_scan_loop_completed_with_no_scan_recorded_is_no_evidence(tmp_path):
    state = sample_state()
    state["hardening"]["scanHistory"] = []
    r = results_by_id(project(tmp_path, state))["BPC-BLD-06"]
    assert r.status == "no_evidence" and "completed with no scan recorded" in r.detail


@pytest.mark.parametrize("fmt", ["markdown", "json"])
def test_lone_surrogates_in_agent_text_are_escaped_not_a_crash(tmp_path, fmt, capsys):
    root = project(tmp_path)
    (root / "conductor-state.json").write_text('{"project_name": "x\\ud800y", "initiated_at": "2026-12-01T09:00:00Z"}')
    out = tmp_path / f"r.{fmt}"
    assert main(["report", "--path", str(root), "--format", fmt, "--out", str(out)]) == 0
    assert "x\\ud800y" in out.read_text(encoding="utf-8")
    assert main(["report", "--path", str(root), "--format", fmt, "--check"]) == 0
    assert "x\\ud800y" in capsys.readouterr().out


HOSTILE_VALUES = [[], [["x"]], 1, 10 ** 30, "x", {}, {"a": [1]}, None, True]


@pytest.mark.parametrize("value", HOSTILE_VALUES, ids=repr)
def test_hostile_shapes_in_any_field_never_crash_the_report(tmp_path, value):
    """Agent-written evidence can hold anything: each field, at the top level and one level down, gets each shape."""
    base = sample_state()
    paths = [(k,) for k in base] + [(k, k2) for k, v in base.items() if isinstance(v, dict) for k2 in v]
    for i, path in enumerate(paths):
        state = copy.deepcopy(base)
        target = state
        for k in path[:-1]:
            target = target[k]
        target[path[-1]] = value
        root = project(tmp_path, state, brd={"requirements": value}, log_lines=[json.dumps(value)], name=f"h{i}")
        render_markdown(report_model(load_evidence(root, None)))  # must not raise


def test_deeply_nested_or_huge_number_evidence_is_reported_not_a_traceback(tmp_path, capsys):
    deep = "[" * 100000 + "]" * 100000
    root = project(tmp_path, name="deep")
    (root / "conductor-state.json").write_text(deep)
    assert main(["report", "--path", str(root)]) == 3
    assert "conductor-state.json is not valid JSON" in capsys.readouterr().err
    root = project(tmp_path, state=sample_state(), log_lines=[deep, '{"n": ' + "9" * 5000 + "}"], name="log")
    ev = load_evidence(root, None)
    assert any("2 lines are not JSON objects" in n for n in ev.notes)
    env = envelope()
    env["payload"] = __import__("base64").b64encode(deep.encode()).decode()
    att = {"a.json": json.dumps(env), "b.json": deep}
    r = results_by_id(with_attestations(tmp_path, att, name="att"))["BPC-BLD-13"]
    assert r.status == "fail"


@pytest.mark.parametrize("field", ["project_name", "tier", "workflow_type", "initiated_at", "last_updated"])
@pytest.mark.parametrize("fmt", ["markdown", "json"])
def test_values_that_load_but_are_too_deep_or_large_to_print_never_crash_the_output(tmp_path, field, fmt, capsys):
    for i, raw in enumerate(["[" * 1500 + "]" * 1500, "1" + "0" * 4000]):  # loads, but deeper/larger than dumps likes
        root = project(tmp_path, name=f"{field}-{fmt}-{i}")
        (root / "conductor-state.json").write_text(f'{{"{field}": {raw}}}')
        assert main(["report", "--path", str(root), "--format", fmt]) == 0, capsys.readouterr().err
        assert capsys.readouterr().out


def test_an_unreadable_evidence_directory_exits_3_with_the_reason(tmp_path, capsys):
    root = project(tmp_path, state=sample_state())
    att = root / "compliance-evidence" / "attestations"
    att.mkdir(parents=True)
    att.chmod(0)
    try:
        if os.access(att, os.R_OK):
            pytest.skip("running as a user who can read anything")
        assert main(["report", "--path", str(root)]) == 3
        assert "cannot read the build evidence" in capsys.readouterr().err
    finally:
        att.chmod(0o755)


def test_a_provenance_subject_of_the_wrong_shape_is_read_as_no_subjects(tmp_path):
    import base64
    env = envelope()
    stmt = json.loads(base64.b64decode(env["payload"]))
    stmt["subject"] = 1
    env["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
    r = results_by_id(with_attestations(tmp_path, {"a.json": json.dumps(env)}))["BPC-BLD-13"]
    assert r.status == "pass"


@pytest.mark.parametrize("link", ["conductor-state.json", "BRD-tracker.json", ".conductor"])
def test_evidence_behind_a_symbolic_link_is_refused(tmp_path, link, capsys):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "conductor-state.json").write_text(json.dumps(sample_state()))
    (outside / "BRD-tracker.json").write_text("{}")
    (outside / "change-log.jsonl").write_text("")
    root = project(tmp_path, state=sample_state() if link != "conductor-state.json" else None, name="proj")
    target = outside if link == ".conductor" else outside / link
    (root / link).symlink_to(target)
    assert main(["report", "--path", str(root)]) == 3
    assert f"{link} is a symbolic link; bpc reads only files in the project" in capsys.readouterr().err


def test_a_linked_attestations_directory_is_not_read(tmp_path):
    root = project(tmp_path, state=sample_state())
    (tmp_path / "elsewhere").mkdir()
    (root / "compliance-evidence").symlink_to(tmp_path / "elsewhere")
    ev = load_evidence(root, None)
    assert ev.attestations is None and "compliance-evidence/attestations: a symbolic link, not read" in ev.notes

def envelope(predicate_type="https://slsa.dev/provenance/v1", signed=True, payload_type="application/vnd.in-toto+json",
             statement_type="https://in-toto.io/Statement/v1"):
    import base64

    statement = {"_type": statement_type, "predicateType": predicate_type,
                 "subject": [{"name": "payments-api.tar.gz", "digest": {"sha256": "ab" * 32}}],
                 "predicate": {"runDetails": {"builder": {"id": "https://github.com/actions/runner"}}}}
    return {"payloadType": payload_type,
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
            "signatures": [{"keyid": "k", "sig": "MEUCIQ"}] if signed else []}


def with_attestations(tmp_path, files, name="p"):
    root = project(tmp_path, state=sample_state(), name=name)
    att = root / "compliance-evidence" / "attestations"
    att.mkdir(parents=True)
    for fname, content in files.items():
        (att / fname).write_text(content)
    return root


def test_signed_slsa_provenance_passes_and_says_the_signature_is_not_verified(tmp_path):
    root = with_attestations(tmp_path, {"build.intoto.jsonl": json.dumps(envelope()) + "\n"})
    r = results_by_id(root)["BPC-BLD-13"]
    assert r.status == "pass"
    assert "the signatures are not verified here" in r.detail
    assert r.items == ("compliance-evidence/attestations/build.intoto.jsonl: payments-api.tar.gz sha256:abababababab; "
                       "built by https://github.com/actions/runner",)
    files = {f["path"] for f in report_model(load_evidence(root, None))["evidence_files"]}
    assert "compliance-evidence/attestations/build.intoto.jsonl" in files


def test_a_sigstore_bundle_and_the_v02_builder_field_are_read(tmp_path):
    env = envelope(predicate_type="https://slsa.dev/provenance/v0.2")
    import base64
    stmt = json.loads(base64.b64decode(env["payload"]))
    stmt["predicate"] = {"builder": {"id": "https://ci.example/builder"}}
    env["payload"] = base64.urlsafe_b64encode(json.dumps(stmt).encode()).decode().rstrip("=")
    root = with_attestations(tmp_path, {"out.sigstore.json": json.dumps({"dsseEnvelope": env})})
    r = results_by_id(root)["BPC-BLD-13"]
    assert r.status == "pass" and r.items[0].endswith("built by https://ci.example/builder")


@pytest.mark.parametrize("env, why", [
    (envelope(signed=False), "SLSA provenance without a signature"),
    (envelope(predicate_type="https://spdx.dev/Document"), "not SLSA provenance"),
    (envelope(payload_type="text/plain"), "payloadType is 'text/plain'"),
    (envelope(statement_type="https://example.com/x"), "payload is not an in-toto statement"),
    ({"hello": "world"}, "not a DSSE envelope"),
])
def test_attestations_that_are_not_signed_slsa_provenance_fail(tmp_path, env, why):
    r = results_by_id(with_attestations(tmp_path, {"a.json": json.dumps(env)}))["BPC-BLD-13"]
    assert r.status == "fail" and why in r.items[0]


def test_no_attestations_is_no_evidence_and_bad_files_are_named(tmp_path):
    r = results_by_id(with_attestations(tmp_path, {}))["BPC-BLD-13"]
    assert r.status == "no_evidence" and r.detail == "no files in compliance-evidence/attestations/"
    r = results_by_id(with_attestations(tmp_path, {"x.jsonl": "{\nnot json\n"}, name="q"))["BPC-BLD-13"]
    assert r.status == "fail" and r.items == ("compliance-evidence/attestations/x.jsonl: line 1 is not JSON",)


# ---------- the yardstick ----------

def test_the_yardstick_is_ssdf_asvs_level_2_and_slsa_build_level_2():
    ys = buildreport.yardstick()
    assert [y["framework"] for y in ys] == ["nist-ssdf-1.1", "owasp-asvs-5.0", "slsa-1.2"]
    assert ys[2]["requirements"] == ["build-l1", "build-l2"]
    asvs = requirements("owasp-asvs-5.0")
    assert list(asvs) == ["V15.1.1", "V15.1.2", "V15.1.3", "V15.2.1", "V15.2.2", "V15.2.3", "V15.3.1", "V15.3.2",
                          "V15.3.3", "V15.3.4", "V15.3.5", "V15.3.6", "V15.3.7"]  # V15, Levels 1 and 2 of ASVS 5.0.0
    assert all("(Level 1)" in r.text or "(Level 2)" in r.text for r in asvs.values())


def test_a_clean_build_with_provenance_passes_every_yardstick(tmp_path):
    state = sample_state()
    state["verification_status"].update(post_pentest="pass", pre_release="pass")
    root = project(tmp_path, state, {"requirements": [{"id": "R1", "status": "verified"}]},
                   [{"ts": "2026-12-01T10:00:00Z", "agent": "b", "phase": 3, "file": "a.py"}])
    (root / "compliance-evidence" / "attestations").mkdir(parents=True)
    (root / "compliance-evidence" / "attestations" / "p.intoto.jsonl").write_text(json.dumps(envelope()))
    model = report_model(load_evidence(root, None))
    assert model["summary"] == {"pass": 13, "fail": 0, "no_evidence": 0}
    assert [y["verdict"] for y in model["yardstick"]] == ["pass", "pass", "pass"]
    md = render_markdown(model)
    assert "### SLSA Build Level 2: signed, traceable builds: PASS\n" in md
    assert "this report does not verify the signature or the builder" in md


def test_framework_filter_keeps_only_matching_yardsticks():
    model = report_model(load_evidence(SAMPLE, None), ["slsa-1.2"])
    assert [y["framework"] for y in model["yardstick"]] == ["slsa-1.2"]


@pytest.mark.parametrize("yard, message", [
    ([], "no yardstick"),
    ([{"framework": "made-up", "label": "x"}], "needs a known framework and a label"),
    ([{"framework": "slsa-1.2", "label": ""}], "needs a known framework and a label"),
    ([{"framework": "slsa-1.2", "label": "x", "requirements": ["build-l9"]}], "must name requirements of slsa-1.2"),
    ([{"framework": "slsa-1.2", "label": "x", "note": 3}], "note must be text"),
])
def test_bad_yardsticks_are_refused(yard, message):
    with pytest.raises(BuildControlError, match=message):
        buildreport.parse_yardstick({"yardstick": yard})


# ---------- never silent about recording nothing ----------

def test_a_session_in_a_project_not_connected_says_so(tmp_path, capsys):
    from bpc.client import hooks

    assert hooks.run("session-start", json.dumps({"session_id": "s", "cwd": str(tmp_path)}), flush=False) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "not connected to a compliance server" in out["systemMessage"]
    assert "run `bpc report`" in out["hookSpecificOutput"]["additionalContext"]
    for event in ("post-tool-use", "stop"):  # once per session, not on every tool call
        assert hooks.run(event, json.dumps({"session_id": "s", "cwd": str(tmp_path)}), flush=False) == 0
        assert capsys.readouterr().out == ""
