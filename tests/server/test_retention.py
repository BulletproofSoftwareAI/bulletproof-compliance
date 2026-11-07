"""Payload retention: old unheld payloads are erased, every chain still verifies, held ones wait."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.verify import verify_bundle
from bpc.server.app import open_services, retention_job
from bpc.server.auth import new_totp_secret
from bpc.server.cli import init_server, main
from bpc.server.config import ServerConfig
from bpc.server.retention import retention_cutoff, run_retention


def put(ledger, project="api", payload=b"junit xml"):
    return ledger.append(project, type="evidence", actor_kind="agent", assurance="declared",
                         idempotency_key=uuid.uuid4().hex, payload=payload).record["seq"]


def test_old_payloads_go_held_ones_stay_and_the_ledger_still_verifies(ledger, signer, tmp_path):
    old, cited, no_payload = put(ledger), put(ledger), put(ledger, payload=None)
    ledger.place_hold("api", cited, holder="doc:ssdf:v1", reason="cited by SSDF v1")
    later = datetime.now(UTC) + timedelta(days=31)
    rep = run_retention(ledger, ["api"], days=30, now=later)
    assert rep.erased == [("api", old)] and rep.held == 1 and not rep.errors
    erasure = [r for r in ledger.records("api") if r["type"] == "erasure"]
    assert len(erasure) == 1 and erasure[0]["attrs"] == {"target_seq": old, "reason": "retention",
                                                         "legal_basis": "retention policy: payloads kept 30 days"}
    assert ledger.read_payload("api", cited) == b"junit xml"
    assert ledger.get("api", no_payload)["payload_ref"] is None
    assert run_retention(ledger, ["api"], days=30, now=later).erased == []  # nothing left to do
    assert verify_bundle(export_bundle(ledger, tmp_path / "b"), anchor_public_key=signer.public_key).ok


def test_recent_payloads_and_dry_runs_are_untouched(ledger):
    seq = put(ledger)
    assert run_retention(ledger, ["api"], days=30).erased == []  # received just now
    rep = run_retention(ledger, ["api"], days=30, now=datetime.now(UTC) + timedelta(days=31), dry_run=True)
    assert rep.erased == [("api", seq)] and ledger.read_payload("api", seq) == b"junit xml"
    assert not any(r["type"] == "erasure" for r in ledger.records("api"))


def test_a_retention_period_must_be_set():
    with pytest.raises(ValueError, match="at least 1"):
        retention_cutoff(0)


def _server(tmp_path, **kw):
    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="", **kw)
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    return cfg


def test_bpcd_hold_commands(tmp_path, capsys):
    cfg = _server(tmp_path)
    assert main(["--data-dir", str(cfg.data_dir), "project", "add", "api", "--name", "API"]) == 0
    svc = open_services(cfg)
    seq = put(svc.ledger)
    svc.ledger.close()
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "hold", "place", "api", str(seq), "--holder", "litigation:case-1",
                 "--reason", "preserve for case 1"]) == 0
    assert main(["--data-dir", d, "hold", "place", "api", str(seq), "--holder", "doc:x:v1", "--reason", "cited"]) == 0
    assert main(["--data-dir", d, "hold", "list", "api"]) == 0
    out = capsys.readouterr().out
    assert "now held by litigation:case-1" in out and "2 holds" in out
    assert main(["--data-dir", d, "hold", "release", "api", str(seq), "--holder", "litigation:case-1"]) == 0
    assert "still held by doc:x:v1" in capsys.readouterr().out
    assert main(["--data-dir", d, "hold", "release", "api", str(seq), "--holder", "litigation:case-1"]) == 1
    assert "not held by" in capsys.readouterr().err
    svc = open_services(cfg)
    placed = [r for r in svc.ledger.records("api") if r["type"] == "legal_hold.placed"]
    assert placed[0]["attrs"]["by"].startswith("bpcd-cli:")
    svc.ledger.close()


def test_bpcd_retention_needs_a_policy_and_can_dry_run(tmp_path, capsys):
    cfg = _server(tmp_path)
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "retention", "run"]) == 1
    assert "retention_days is 0" in capsys.readouterr().err
    cfg.retention_days = 400
    cfg.save()
    assert main(["--data-dir", d, "retention", "run", "--dry-run"]) == 0
    assert "would erase 0 payloads" in capsys.readouterr().out


def test_the_server_job_uses_the_configured_period(tmp_path, monkeypatch):
    cfg = _server(tmp_path, retention_days=30)
    main(["--data-dir", str(cfg.data_dir), "project", "add", "api", "--name", "API"])
    svc = open_services(cfg)
    put(svc.ledger)
    seen = {}

    def fake(ledger, projects, *, days, **kw):
        seen.update(projects=projects, days=days)
        return run_retention(ledger, projects, days=days, **kw)

    monkeypatch.setattr("bpc.server.app.run_retention", fake)
    assert retention_job(svc).erased == [] and seen == {"projects": ["api"], "days": 30}
    svc.ledger.close()
