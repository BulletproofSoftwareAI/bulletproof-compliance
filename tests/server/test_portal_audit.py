"""The auditor workspace: population export, recorded reproducible samples, and the project-scoped bundle."""

import argparse
import base64
import dataclasses
import io
import json
import re
import tarfile
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from bpc.controls.sampling import SAMPLE_TYPE, draw, population, population_sha256
from bpc.core.signing import FileSigner
from bpc.core.verify import verify_bundle
from bpc.server.app import run_sync_once
from bpc.server.cli import _sampling

from .conftest import PUBLIC_URL, REPO, sample_pr

TODAY = datetime.now(UTC).date()
FROM, TO = (TODAY - timedelta(days=1)).isoformat(), (TODAY + timedelta(days=1)).isoformat()
TS_FROM, TS_TO = f"{FROM}T00:00:00.000000Z", f"{TO}T00:00:00.000000Z"
SEED = "00ff" * 4


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def agent_sessions(server, n=6):
    """n declared agent sessions in api (BPC-AGT-01's population) and two in web."""
    for i in range(n):
        assert server.post_record({"type": "agent_session", "idempotency_key": f"s{i}", "actor": "dev@acme.test",
                                   "attrs": {"repo": REPO, "branch": "feat/rl", "model": "claude-opus-5-5",
                                             "agent": "claude-code", "session_id": f"s{i}"}}).status_code == 201
    for i in range(2):
        assert server.post_record({"type": "agent_session", "idempotency_key": f"w{i}", "actor": "dev@acme.test",
                                   "attrs": {"repo": "acme/web", "agent": "claude-code", "session_id": f"w{i}"}},
                                  token=server.other_token, project="web").status_code == 201


def merged_prs(server, n=6):
    """n merged pull requests in api: the population of every pr_check control."""
    for number in range(8, 8 + n - 1):
        server.github.add(REPO, dataclasses.replace(sample_pr(), number=number, merge_commit_sha=f"{number:02d}" * 20))
    run_sync_once(server.svc)


def population_get(c, control="BPC-AGT-01", start=FROM, end=TO, project="api"):
    return c.get(f"/projects/{project}/audit/population", params={"control": control, "from": start, "to": end})


def sample_post(c, project="api", token=None, **override):
    data = {"csrf": token if token is not None else csrf(c), "control": "BPC-CHG-01", "from": FROM, "to": TO,
            "size": "3", "seed": SEED, **override}
    return c.post(f"/projects/{project}/audit/samples", data=data, follow_redirects=False)


def sample_records(server, project="api"):
    return [r for r in server.svc.ledger.records(project) if r["type"] == SAMPLE_TYPE]


def bundle_post(c, project="api", token=None, **options):
    return c.post(f"/projects/{project}/audit/bundle", data={"csrf": token if token is not None else csrf(c),
                                                             **options}, follow_redirects=False)


def leftovers(server):
    return list(server.cfg.data_dir.glob("bpc-bundle-*"))


# ── access ──────────────────────────────────────────────────────────────────


def test_the_workspace_renders_for_each_allowed_role_and_not_for_developers(server):
    server.add_user("aud@acme.test", "auditor")
    for email in ("aud@acme.test", "co@acme.test", "ao@acme.test", "admin@acme.test"):
        r = client_for(server, email).get("/projects/api/audit")
        assert r.status_code == 200, (email, r.text[:300])
        for text in ("Auditor workspace", "Download population", "Draw and record", "Download bundle",
                     "No samples drawn yet.", "BPC-CHG-01", "is exclusive"):
            assert text in r.text, (email, text)
    dev = client_for(server, "dev@acme.test")
    assert dev.get("/projects/api/audit").status_code == 403
    assert population_get(dev).status_code == 403
    assert client_for(server, "aud@acme.test").get("/projects/nope/audit").status_code == 404


def test_signed_out_requests_go_to_login_or_get_401(server):
    anon = TestClient(server.client.app, base_url=PUBLIC_URL)
    for path in ("/projects/api/audit", "/projects/api/audit/population?control=BPC-CHG-01"):
        r = anon.get(path, follow_redirects=False)
        assert (r.status_code, r.headers["location"]) == (303, "/login"), path
    for path in ("/projects/api/audit/samples", "/projects/api/audit/bundle"):
        assert anon.post(path, data={"csrf": "x"}, follow_redirects=False).status_code == 401, path
    assert not sample_records(server)


# ── population ──────────────────────────────────────────────────────────────


def bpcd_population(server, capsys, control, start, end):
    capsys.readouterr()
    _sampling(server.svc, argparse.Namespace(cmd="population", project="api", control=control, start=start,
                                             end=end, out=None))
    return capsys.readouterr().out.encode()


def test_the_population_download_is_byte_identical_to_bpcd_population(server, capsys):
    server.add_user("aud@acme.test", "auditor")
    agent_sessions(server)
    merged_prs(server)
    aud = client_for(server, "aud@acme.test")
    for control in ("BPC-AGT-01", "BPC-CHG-01"):
        r = population_get(aud, control)
        assert r.status_code == 200, r.text[:300]
        assert r.headers["content-type"] == "application/json"
        assert r.headers["content-disposition"] == \
            f'attachment; filename="population-api-{control}-{FROM}-{TO}.json"'
        assert r.content == bpcd_population(server, capsys, control, TS_FROM, TS_TO)
        assert population_get(aud, control, TS_FROM, TS_TO).content == r.content  # the full form gives the same
        body = json.loads(r.content)
        assert (body["project"], body["period_start"], body["period_end"]) == ("api", TS_FROM, TS_TO)
        assert len(body["items"]) == 6
        assert all(i["project"] == "api" for i in body["items"])


def test_population_inputs_are_checked(server):
    server.add_user("aud@acme.test", "auditor")
    aud = client_for(server, "aud@acme.test")
    long_from = (TODAY - timedelta(days=3659)).isoformat()
    too_long_from = (TODAY - timedelta(days=3660)).isoformat()
    assert population_get(aud, start=long_from).status_code == 200  # exactly 3660 days
    for kw in ({"control": "BPC-NOPE"}, {"control": ""}, {"start": TO, "end": FROM}, {"start": FROM, "end": FROM},
               {"start": "2026-02-30"}, {"start": "yesterday"}, {"end": ""}, {"start": too_long_from},
               {"start": "2026-10-01T00:00:00Z"}, {"start": "2026-1-05"}):
        r = population_get(aud, **kw)
        assert r.status_code == 422, kw
        assert 'class="error"' in r.text
    assert population_get(aud, project="nope").status_code == 404


# ── sampling ────────────────────────────────────────────────────────────────


def test_a_sample_is_recorded_with_who_drew_it_and_its_seed_reproduces_it(server):
    server.add_user("aud@acme.test", "auditor")
    merged_prs(server)
    aud = client_for(server, "aud@acme.test")
    r = sample_post(aud)  # no authenticator code: a sample is a system record, not a human decision
    assert (r.status_code, r.headers["location"]) == (303, "/projects/api/audit"), r.text[:300]
    [rec] = sample_records(server)
    assert (rec["assurance"], rec["actor_kind"]) == ("system", "system")
    assert server.svc.ledger.actor_identity(rec["actor_ref"]) == "aud@acme.test"
    control = server.svc.controls.get("BPC-CHG-01")
    items = population(server.svc.ledger, "api", control, start=TS_FROM, end=TS_TO)
    a = rec["attrs"]
    assert (a["control"], a["period_start"], a["period_end"], a["seed"], a["size"]) == \
        ("BPC-CHG-01", TS_FROM, TS_TO, SEED, 3)
    assert (a["population_size"], a["population_sha256"]) == (6, population_sha256(items))
    assert a["selected"] == [i["key"] for i in draw(items, seed=bytes.fromhex(SEED), size=3)]
    page = aud.get("/projects/api/audit").text
    for text in (SEED, a["population_sha256"], "aud@acme.test", *a["selected"], f"#{rec['seq']}"):
        assert text in page, text
    assert "No samples drawn yet." in aud.get("/projects/web/audit").text  # listed per project

    # The same seed over the same population selects the same items, under another control too.
    assert sample_post(aud).status_code == 303  # an identical repeat replays the recorded draw
    assert sample_post(aud, control="BPC-CHG-02", seed=SEED.upper()).status_code == 303
    first, second = sample_records(server)
    assert second["attrs"]["control"] == "BPC-CHG-02" and second["attrs"]["selected"] == a["selected"]

    # A random draw records the seed it used.
    assert sample_post(aud, seed="", size="6").status_code == 303
    rand = sample_records(server)[-1]["attrs"]
    assert len(rand["seed"]) == 32 and sorted(rand["selected"]) == sorted(i["key"] for i in items)


def test_sampling_inputs_are_checked(server):
    server.add_user("aud@acme.test", "auditor")
    merged_prs(server)
    aud = client_for(server, "aud@acme.test")
    size, seed, period = "between 1 and the population size (6)", "The seed must be hex", "The period must end"
    for kw, why in (({"size": "0"}, size), ({"size": "7"}, size), ({"size": "-1"}, size), ({"size": "abc"}, size),
                    ({"size": ""}, size), ({"seed": "xyz1"}, seed), ({"seed": "abc"}, seed),
                    ({"seed": "ab" * 33}, seed),
                    ({"control": "BPC-NOPE"}, "Choose one of the controls"), ({"from": TO, "to": FROM}, period),
                    ({"from": FROM, "to": FROM}, period), ({"from": "2026-13-01"}, "Give the period"),
                    ({"from": "2001-01-01", "to": "2001-02-01"}, "the population is empty")):
        r = sample_post(aud, **kw)
        assert r.status_code == 422, (kw, r.status_code)
        assert 'class="error"' in r.text and why in r.text, (kw, why)
    assert not sample_records(server)
    assert sample_post(aud, token="forged").status_code == 403
    assert sample_post(aud, token="").status_code == 403
    assert aud.post("/projects/api/audit/samples", data={"control": "BPC-CHG-01", "from": FROM, "to": TO,
                                                         "size": "1"}, follow_redirects=False).status_code == 403
    assert sample_post(client_for(server, "dev@acme.test")).status_code == 403
    assert sample_post(aud, project="nope").status_code == 404
    assert not sample_records(server)
    assert sample_post(aud, size="6", seed="ab" * 32).status_code == 303  # the whole population, a 32-byte seed
    assert sample_post(aud, size="1", seed="01").status_code == 303
    assert sample_post(aud, size="2", seed="01").status_code == 409  # that seed is taken for this control
    assert sample_post(client_for(server, "co@acme.test"), size="1", seed="01").status_code == 409
    assert [r["attrs"]["size"] for r in sample_records(server)] == [6, 1]


# ── bundle ──────────────────────────────────────────────────────────────────


def downloaded(tmp_path, r, name):
    assert r.status_code == 200, r.text[:300]
    assert r.headers["content-type"] == "application/x-tar"
    assert re.fullmatch(r'attachment; filename="bpc-bundle-api-\d{8}T\d{6}Z\.tar"', r.headers["content-disposition"])
    path = tmp_path / name
    path.write_bytes(r.content)
    with tarfile.open(path) as tar:
        names = tar.getnames()
        meta = json.loads(tar.extractfile("bundle.json").read())
        records = [json.loads(ln) for ln in tar.extractfile("records/api.jsonl").read().splitlines()]
    return path, names, meta, records


def test_the_bundle_is_this_project_only_and_verifies_offline(server, tmp_path):
    server.add_user("aud@acme.test", "auditor")
    agent_sessions(server)
    run_sync_once(server.svc)
    for project, token in (("api", None), ("web", server.other_token)):
        assert server.post_record({"type": "evidence", "idempotency_key": f"e-{project}", "actor": "dev@acme.test",
                                   "payload_b64": base64.b64encode(b"training log").decode(),
                                   "attrs": {"kind": "training"}}, token=token, project=project).status_code == 201
    co = client_for(server, "co@acme.test")
    assert co.post("/projects/api/documents", data={"csrf": csrf(co), "kind": "overview"},
                   follow_redirects=False).status_code == 303
    anchor = FileSigner.load_or_create(server.cfg.ledger_key).public_key
    aud = client_for(server, "aud@acme.test")

    path, names, meta, records = downloaded(tmp_path, bundle_post(aud, with_documents="on"), "docs.tar")
    assert leftovers(server) == []
    assert (meta["projects"], meta["payloads_included"], meta["documents_included"]) == (["api"], True, True)
    assert not any("web" in n for n in names), names
    assert records and all(r["project"] == "api" for r in records)
    assert any(n.startswith("documents/api/compliance-overview/") and n.endswith(".md") for n in names)
    assert any(n.startswith("blobs/api/") for n in names)
    report = verify_bundle(path, anchor_public_key=anchor, allow_partial=True)
    assert report.ok, report.errors
    assert not verify_bundle(path, anchor_public_key=anchor).ok  # web is in the global log but not the bundle

    path, names, meta, _ = downloaded(tmp_path, bundle_post(aud), "plain.tar")
    assert (meta["payloads_included"], meta["documents_included"]) == (True, False)
    assert not any(n.startswith("documents/") for n in names) and any(n.startswith("blobs/api/") for n in names)
    assert verify_bundle(path, anchor_public_key=anchor, allow_partial=True).ok

    path, names, meta, _ = downloaded(tmp_path, bundle_post(aud, no_payloads="on"), "nopayloads.tar")
    assert (meta["payloads_included"], meta["documents_included"]) == (False, False)
    assert not any(n.startswith(("blobs/", "documents/")) for n in names)
    assert not verify_bundle(path, anchor_public_key=anchor, allow_partial=True).ok
    assert verify_bundle(path, anchor_public_key=anchor, allow_partial=True, allow_missing_payloads=True).ok
    assert leftovers(server) == []


def test_bundle_requests_are_checked(server):
    server.add_user("aud@acme.test", "auditor")
    aud = client_for(server, "aud@acme.test")
    assert bundle_post(aud, token="forged").status_code == 403
    assert bundle_post(aud, token="").status_code == 403
    assert bundle_post(client_for(server, "dev@acme.test")).status_code == 403
    assert bundle_post(aud, project="nope").status_code == 404
    assert leftovers(server) == []
    assert tarfile.open(fileobj=io.BytesIO(bundle_post(aud).content)).getnames()


def test_a_failed_export_leaves_no_temporary_file(server, monkeypatch):
    server.add_user("aud@acme.test", "auditor")
    aud = client_for(server, "aud@acme.test")
    token = csrf(aud)

    def broken(ledger, dest, **kw):
        dest.write_bytes(b"partial")
        raise OSError("disk full")

    monkeypatch.setattr("bpc.server.portal_audit.export_bundle", broken)
    with pytest.raises(OSError, match="disk full"):
        bundle_post(aud, token=token)
    assert leftovers(server) == []


def test_a_seed_too_long_for_the_ledger_key_is_refused_not_a_500(server, monkeypatch):
    from bpc.controls.engine import ControlSet

    server.add_user("aud@acme.test", "auditor")
    merged_prs(server)
    cs = server.svc.controls
    long_id = dataclasses.replace(cs.get("BPC-CHG-01"), id="BPC-" + "X" * 56)
    monkeypatch.setattr(server.svc, "controls", ControlSet(cs.version, cs.title, (*cs.controls, long_id)))
    aud = client_for(server, "aud@acme.test")
    r = sample_post(aud, control=long_id.id, seed="ab" * 32)
    assert r.status_code == 422 and "could not be recorded" in r.text
    assert sample_post(aud, control=long_id.id, seed="ab").status_code == 303


def test_only_system_sample_records_are_listed(server):
    server.add_user("aud@acme.test", "auditor")
    server.svc.ledger.append("api", type=SAMPLE_TYPE, actor="dev@acme.test", actor_kind="agent", assurance="declared",
                             idempotency_key="forged-sample",
                             attrs={"control": "BPC-CHG-01", "seed": "feedfacefeedface", "size": 1, "selected": []})
    page = client_for(server, "aud@acme.test").get("/projects/api/audit").text
    assert "feedfacefeedface" not in page and "No samples drawn yet." in page


def test_the_workspace_refusal_names_every_role_that_can_use_it(server):
    """The 403 text matches User.has: an admin holds every role, so an admin can use it too."""
    r = client_for(server, "dev@acme.test").get("/projects/api/audit")
    assert r.status_code == 403
    assert ("Only auditors, compliance officers, authorised officials and admins can use the auditor "
            "workspace.") in r.text
    assert client_for(server, "admin@acme.test").get("/projects/api/audit").status_code == 200
