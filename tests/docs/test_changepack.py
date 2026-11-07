"""The SOC 2 CC8.1 change-management pack: population, per-change tests, exceptions, formats."""

import json
import re
import uuid
from datetime import datetime, timedelta

import pytest

from bpc.controls.engine import default_controls
from bpc.controls.sampling import population, population_sha256, record_sample
from bpc.core.timefmt import TS_FORMAT, utc_now
from bpc.docs import changepack
from bpc.docs.base import CheckpointRef, DocumentError
from bpc.docs.issue import issue_change_pack
from bpc.docs.pdf import validate_seal

from ..controls.test_engine import human_pr, sync
from ..fake_github import review
from ..oscal_schema import errors as oscal_errors
from .test_provenance import HEAD, P, REPO, ci, make_pr, seal  # noqa: F401 - seal is a fixture


def shift(ts, **kw):
    return (datetime.strptime(ts, TS_FORMAT) + timedelta(**kw)).strftime(TS_FORMAT)


def put(ledger, rtype, assurance, **attrs):
    kind = {"declared": "agent", "ci_verified": "ci", "human_mfa": "human"}.get(assurance, "system")
    return ledger.append(P, type=rtype, actor="someone@acme.test", actor_kind=kind, assurance=assurance,
                         idempotency_key=uuid.uuid4().hex, attrs=attrs).record["seq"]


@pytest.fixture
def period(ledger):
    """Three merged changes: #7 passes everything, #21 is self-approved, #22 has no CI."""
    start = shift(utc_now(), seconds=-1)
    sync(ledger, make_pr(), human_pr(21, [review(5, "carol", "APPROVED", "21" * 20)]),
         human_pr(22, [review(6, "erin", "APPROVED", "22" * 20)]))
    ci(ledger)
    ci(ledger, sha="21" * 20)
    end = shift(utc_now(), microseconds=1)
    return start, end


def model_of(ledger, start, end, version=1, checkpoint=None):
    if checkpoint is None:
        ledger.checkpoint()
    return changepack.build_model(ledger, project=P, subject={"period": {"start": start, "end": end}},
                                  checkpoint=checkpoint or CheckpointRef.latest(ledger, P), org_checkpoint=None,
                                  org_name="Acme", version=version, supersedes=None)


def issue(ledger, signer, seal, tmp_path, start, end):
    return issue_change_pack(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                             start=start, end=end, org_name="Acme Ltd", project_name="Payments API")


def test_every_merge_in_the_period_is_tested(ledger, period):
    m = model_of(ledger, *period)
    rows = {c["key"]: c for c in m["changes"]}
    assert set(rows) == {f"{REPO}#7", f"{REPO}#21", f"{REPO}#22"}
    assert not rows[f"{REPO}#7"]["exception"] and rows[f"{REPO}#7"]["ai"]
    assert rows[f"{REPO}#21"]["checks"]["independent-approval"] == "not-satisfied"
    assert rows[f"{REPO}#22"]["checks"] == {"independent-approval": "satisfied",
                                            "approval-covers-final-head": "satisfied",
                                            "approved-before-merge": "satisfied",
                                            "ci-on-final-head": "not-satisfied"}
    assert m["population"] == {"size": 3, "sha256": m["population"]["sha256"], "ai_assisted": 1, "exceptions": 2}
    assert m["checks_summary"] == {f"{REPO}#7": "pass", f"{REPO}#21": "exception", f"{REPO}#22": "exception"}
    ctl = {c["id"]: c for c in m["controls"]}
    assert ctl["BPC-CHG-01"]["exceptions"] == [f"{REPO}#21"] and ctl["BPC-CHG-01"]["state"] == "not-satisfied"
    assert ctl["BPC-CI-01"]["exceptions"] == [f"{REPO}#22"]
    assert ctl["BPC-REL-01"]["state"] == "not-satisfied"  # no release gate in the period


def test_population_hash_matches_bpcd_population(ledger, period):
    m = model_of(ledger, *period)
    control = default_controls().get("BPC-CHG-01")
    assert m["population"]["sha256"] == population_sha256(population(ledger, P, control, start=period[0],
                                                                     end=period[1]))


def test_merges_outside_the_period_are_left_out(ledger, period):
    start, end = period
    sync(ledger, human_pr(30, [review(9, "erin", "APPROVED", "30" * 20)]))  # recorded after the period
    keys = [c["key"] for c in model_of(ledger, start, end)["changes"]]
    assert f"{REPO}#30" not in keys and len(keys) == 3
    assert model_of(ledger, shift(start, days=-30), shift(start, days=-1))["changes"] == []


def test_a_period_that_has_not_ended_or_is_malformed_is_refused(ledger, signer, seal, tmp_path, period):
    start, _ = period
    with pytest.raises(DocumentError, match="after the evidence cut-off"):
        issue(ledger, signer, seal, tmp_path, start, shift(utc_now(), days=1))
    with pytest.raises(DocumentError, match="must end after"):
        issue(ledger, signer, seal, tmp_path, start, start)
    with pytest.raises(DocumentError):
        issue(ledger, signer, seal, tmp_path, "2026-10-01", "2026-10-02")


def test_samples_acceptances_and_gates_are_reported(ledger, period):
    start, end = period
    control = default_controls().get("BPC-CHG-01")
    sample, _ = record_sample(ledger, P, control, start=start, end=end, size=2, seed=b"\x01" * 16)
    put(ledger, "risk_acceptance", "human_mfa", control="BPC-CI-01", decision="approved", requested_by="dev@acme",
        approved_by="ao@acme", expires="2999-01-01", reason="CI outage")
    m = model_of(ledger, start, shift(utc_now(), microseconds=1))
    assert [s["matches"] for s in m["samples"]] == []  # the sample's period differs from this pack's
    m = model_of(ledger, start, end)
    assert len(m["samples"]) == 1 and m["samples"][0]["matches"] and m["samples"][0]["size"] == 2
    assert m["acceptances"] == []  # approved after the period ended
    later_end = shift(utc_now(), microseconds=1)
    put(ledger, "gate_decision", "human_mfa", decision="approved", title="Release 1.4")
    m = model_of(ledger, start, shift(utc_now(), microseconds=1))
    assert [a["control"] for a in m["acceptances"]] == ["BPC-CI-01"]
    assert [g["decision"] for g in m["gates"]] == ["approved"]
    assert {c["id"]: c for c in m["controls"]}["BPC-REL-01"]["state"] == "satisfied"
    before_gate = model_of(ledger, start, later_end)  # the gate was decided after this period ended
    assert before_gate["gates"] == [] and [a["control"] for a in before_gate["acceptances"]] == ["BPC-CI-01"]


def test_a_merge_without_its_change_record_is_an_exception(ledger, period):
    start, _ = period
    put(ledger, "merge", "platform_verified", repo=REPO, pr=99, merged_by="mallory", head_sha="9" * 40)
    m = model_of(ledger, start, shift(utc_now(), microseconds=1))
    row = {c["key"]: c for c in m["changes"]}[f"{REPO}#99"]
    assert row["exception"] and "no change records" in row["detail"]


def test_formats_citations_and_seal(ledger, signer, seal, tmp_path, period):
    doc = issue(ledger, signer, seal, tmp_path, *period)
    oscal = json.loads(doc.files["oscal.json"].read_bytes())
    assert oscal_errors(oscal, "assessment-results") == []
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used <= defined
    assert re.search(r"^\| acme/api #21: Fix 21\[\^r\d+\] \| carol \|", md, re.M)
    for e in doc.manifest["evidence"]:
        assert ledger.get(P, e["seq"])["hash"] == e["hash"] and ledger.is_held(P, e["seq"])
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok
    assert doc.record["attrs"]["stem"] == f"cc8.1-{period[0][:10]}_{period[1][:10]}"


def test_regenerates_byte_for_byte(ledger, period):
    a = model_of(ledger, *period)
    cp = CheckpointRef.latest(ledger, P)
    sync(ledger, human_pr(31, [review(9, "erin", "APPROVED", "31" * 20)]))
    ledger.checkpoint()
    b = model_of(ledger, *period, checkpoint=cp)
    assert changepack.render_markdown(a) == changepack.render_markdown(b)
    assert changepack.render_oscal(a) == changepack.render_oscal(b)


@pytest.mark.parametrize("title", ["<img src=https://evil.test/x>", "**bold** [x](https://evil.test) | cell",
                                   "`code` ~~del~~"])
def test_hostile_pr_titles_are_inert(ledger, signer, seal, tmp_path, title):
    start = shift(utc_now(), seconds=-1)
    sync(ledger, make_pr(title=title))
    ci(ledger, sha=HEAD)
    doc = issue(ledger, signer, seal, tmp_path, start, shift(utc_now(), microseconds=1))
    md = doc.files["md"].read_text()
    for raw in (r"<img", r"\[x\]\(", r"\| cell", r"`code`", r"~~del"):
        assert not re.search(r"(?<!\\)" + raw, md), raw  # every markup character arrives escaped
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok  # rendered, nothing fetched


def test_bpcd_report_commands(tmp_path, capsys):
    from bpc.server.app import open_services
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server, main
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "project", "add", P, "--name", "API", "--repo", REPO]) == 0
    svc = open_services(cfg)
    start = shift(utc_now(), seconds=-1)
    sync(svc.ledger, make_pr())
    ci(svc.ledger)
    end = shift(utc_now(), microseconds=1)
    svc.ledger.close()
    capsys.readouterr()
    assert main(["--data-dir", d, "report", "conformance", P, "nist-ssdf-1.1"]) == 0
    out = capsys.readouterr().out
    assert "Issued conformance-nist-ssdf-1.1" in out and "not_covered: 31" in out
    assert main(["--data-dir", d, "report", "change-pack", P, "--from", start, "--to", end]) == 0
    assert "pass: 1" in capsys.readouterr().out
    assert main(["--data-dir", d, "report", "conformance", P, "iso-9001"]) == 1
    assert main(["--data-dir", d, "report", "conformance", "nope", "nist-ssdf-1.1"]) == 1
    assert main(["--data-dir", d, "report", "change-pack", P, "--from", start, "--to", "2999-01-01T00:00:00.000000Z"]) == 1
    assert "after the evidence cut-off" in capsys.readouterr().err
