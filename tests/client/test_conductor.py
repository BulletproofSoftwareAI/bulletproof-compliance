"""`bpc collect conductor`: every requirement, the real phase field, and nothing counted as done by accident."""

import json

import pytest

from bpc.cli import main
from bpc.client.conductor import ConductorError, collect, requirement_state

from .test_client import connect


@pytest.mark.parametrize("status, state", [
    ("complete", "done"), ("Completed", "done"), ("verified_in_staging", "done"), ("tested", "done"),
    ("implemented", "implemented"), ("implemented (tests: test_cli_e2e.py)", "implemented"),
    ("spec_created", "in_progress"), ("implemented_partial", "in_progress"), ("extracted", "open"),
    ("not_implemented", "open"), ("wont_do", "closed_not_done"), ("superseded", "closed_not_done"),
    ("merged", "other"), ("closed (see notes)", "other"), ("", "other"), (None, "other"), (3, "other"),
    ("completely broken", "other"), ("verified-ish", "other"),
])
def test_statuses_map_to_states_and_unknown_ones_are_never_done(status, state):
    assert requirement_state(status) == state


def write(root, state=None, brd=None):
    root.mkdir(parents=True, exist_ok=True)
    if state is not None:
        (root / "conductor-state.json").write_text(json.dumps(state))
    if brd is not None:
        (root / "BRD-tracker.json").write_text(json.dumps(brd))
    return root


def test_every_requirement_is_kept_with_the_real_phase_and_tier(tmp_path):
    reqs = [{"id": f"R{i}", "status": s, "title": f"Requirement {i}"}
            for i, s in enumerate(["complete"] * 7 + ["implemented"] * 3 + ["pending", "merged"])]
    root = write(tmp_path / "p", {"tier": {"name": "MAJOR"}, "project_name": "api",
                                  "current_phase": {"name": "Phase 3: Implementation", "number": 3}},
                 {"requirements": reqs})
    attrs, payload = collect(root)
    body = json.loads(payload)
    assert body["requirements"]["total"] == 12 and len(body["requirements"]["items"]) == 12  # no cap
    assert body["requirements"]["by_state"] == {"done": 7, "implemented": 3, "in_progress": 0, "open": 1,
                                                "closed_not_done": 0, "other": 1}
    assert body["requirements"]["by_status"]["merged"] == 1
    assert attrs["phase"] == "Phase 3: Implementation" and attrs["phase_number"] == "3" and attrs["tier"] == "MAJOR"
    assert attrs["requirements_done"] == 7 and attrs["requirements_other"] == 1
    assert attrs["size"] == len(payload) and len(attrs["sha256"]) == 64
    assert collect(root) == (attrs, payload)  # deterministic


def test_requirements_keyed_by_id_and_missing_or_odd_fields(tmp_path):
    root = write(tmp_path / "q", None, {"requirements": {"FR-1": {"status": "verified"}, "FR-2": "open", "FR-3": 7}})
    attrs, payload = collect(root)
    items = {r["id"]: r for r in json.loads(payload)["requirements"]["items"]}
    assert items["FR-1"]["state"] == "done" and items["FR-2"]["state"] == "open" and items["FR-3"]["state"] == "other"
    assert "phase" not in attrs and "tier" not in attrs
    only_state = write(tmp_path / "r", {"current_phase": "Phase 1", "tier": "MINOR"})
    attrs, _ = collect(only_state)
    assert attrs["requirements_total"] == 0 and "phase" not in attrs and attrs["tier"] == "MINOR"


def test_missing_or_broken_files_are_errors(tmp_path, monkeypatch):
    with pytest.raises(ConductorError, match="no conductor-state.json"):
        collect(tmp_path)
    (tmp_path / "BRD-tracker.json").write_text("{not json")
    with pytest.raises(ConductorError, match="not valid JSON"):
        collect(tmp_path)
    monkeypatch.setattr("bpc.client.conductor.MAX_FILE_BYTES", 4)
    with pytest.raises(ConductorError, match="over"):
        collect(tmp_path)


def test_bpc_collect_conductor_sends_declared_evidence(live, monkeypatch, capsys, tmp_path):
    connect(live, monkeypatch, capsys)
    root = write(tmp_path / "proj", {"current_phase": {"name": "Phase 6: Validation", "number": 6}},
                 {"requirements": [{"id": "R1", "status": "complete"}, {"id": "R2", "status": "pending"}]})
    assert main(["collect", "conductor", "--path", str(root)]) == 0
    out = capsys.readouterr().out
    assert "phase Phase 6: Validation, 2 requirements (1 done, 0 with an unrecognised status)" in out
    rec = live.svc.ledger.get("api", 1)
    assert rec["type"] == "evidence" and rec["assurance"] == "declared" and rec["attrs"]["source"] == "conductor"
    assert json.loads(live.svc.ledger.read_payload("api", 1))["requirements"]["total"] == 2
    _, payload = collect(root)
    assert live.svc.ledger.read_payload("api", 1) == payload
    assert main(["collect", "conductor", "--path", str(tmp_path / "nothing")]) == 1
    assert "no conductor-state.json" in capsys.readouterr().err
