"""Portal and CLI surfaces for the M5 documents, and POA&M assignment with MFA step-up."""

import datetime as dt
import re

from fastapi.testclient import TestClient

from bpc.server.app import run_sync_once

from .conftest import PUBLIC_URL, REPO


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def issue(c, **form):
    return c.post("/projects/api/documents", data={"csrf": csrf(c), **form}, follow_redirects=False)


def test_every_new_report_kind_issues_from_the_portal(server):
    run_sync_once(server.svc)
    server.post_record({"type": "agent_session", "idempotency_key": "s1", "actor": "dev@acme.test",
                        "attrs": {"repo": REPO, "branch": "feat/rl", "model": "claude-opus-5-5",
                                  "agent": "claude-code", "session_id": "abc"}})
    co = client_for(server, "co@acme.test")
    page = co.get("/projects/api").text
    for label in ("Issue POA&amp;M", "Issue Compliance overview", "Issue AI-BOM", "Issue Agent inventory"):
        assert label in page, label
    titles = {}
    for kind in ("poam", "overview", "ai-bom", "agents"):
        r = issue(co, kind=kind)
        assert r.status_code == 303, (kind, r.text[:300])
        titles[kind] = co.get(r.headers["location"]).text
    assert "Plan of" in titles["poam"] or "POA&amp;M" in titles["poam"]
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO, sha="c2" * 20)
    cdx = b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
    import base64

    assert server.post_record({"type": "sbom", "idempotency_key": "sb1", "payload_b64": base64.b64encode(cdx).decode(),
                               "attrs": {"name": "cyclonedx"}}, token=tok).status_code == 201
    r = issue(co, kind="sbom", repo=REPO, sha="c2" * 20)
    assert r.status_code == 303, r.text[:300]
    passthrough = co.get(r.headers["location"] + "/files/sbom-1.cdx.json")
    assert passthrough.status_code == 200 and passthrough.content == cdx
    assert issue(co, kind="sbom", repo="acme/other", sha="c2" * 20).status_code == 422
    assert issue(co, kind="sbom", repo=REPO, sha="ab" * 20).status_code == 422  # no SBOM for that commit


def poam_with_open_item(server):
    run_sync_once(server.svc)
    co = client_for(server, "co@acme.test")
    r = issue(co, kind="poam")
    assert r.status_code == 303, r.text[:300]
    rec = [x for x in server.svc.ledger.records("api") if x["type"] == "document.issued"][-1]
    items = sorted(k for k, v in rec["attrs"]["checks"].items() if v == "open")
    assert items, rec["attrs"]["checks"]  # e.g. no SBOM, no training evidence
    return co, r.headers["location"], items[0]


def assign(server, c, loc, email, **override):
    server.next_step()
    due = (dt.date.today() + dt.timedelta(days=30)).isoformat()
    data = {"csrf": csrf(c, loc), "owner": "Riley Chen", "due": due, "totp": server.code(email), **override}
    return c.post(loc + "/assign", data=data, follow_redirects=False)


def test_an_authorised_official_assigns_an_item_and_the_next_poam_shows_it(server):
    co, loc, item = poam_with_open_item(server)
    ao = client_for(server, "ao@acme.test")
    assert "Assign an owner and due date" in ao.get(loc).text
    r = assign(server, ao, loc, "ao@acme.test", item_id=item)
    assert r.status_code == 303, r.text[:300]
    rec = [x for x in server.svc.ledger.records("api") if x["type"] == "poam_assignment"][-1]
    assert (rec["assurance"], rec["attrs"]["item_id"], rec["attrs"]["owner"], rec["attrs"]["set_by"]) == \
        ("human_mfa", item, "Riley Chen", "ao@acme.test")
    r = issue(co, kind="poam")
    md = co.get(r.headers["location"] + "/files/md").text
    assert "Riley Chen" in md
    assert "Assign an owner and due date" not in ao.get(loc).text  # the old version is no longer assignable


def test_assignment_is_checked(server):
    co, loc, item = poam_with_open_item(server)
    dev = client_for(server, "dev@acme.test")
    assert assign(server, dev, loc, "dev@acme.test", item_id=item).status_code == 403
    assert assign(server, co, loc, "co@acme.test", item_id="not-an-item").status_code == 422
    assert assign(server, co, loc, "co@acme.test", item_id=item, owner=" ").status_code == 422
    assert assign(server, co, loc, "co@acme.test", item_id=item, due="2001-01-01").status_code == 422
    assert assign(server, co, loc, "co@acme.test", item_id=item, due="2026-02-30").status_code == 422
    assert assign(server, co, loc, "co@acme.test", item_id=item, totp="000000").status_code == 401
    assert not [x for x in server.svc.ledger.records("api") if x["type"] == "poam_assignment"]
    assert assign(server, co, loc, "co@acme.test", item_id=item).status_code == 303


def test_bpcd_report_commands_for_the_new_documents(tmp_path, capsys):
    from bpc.server.app import open_services
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server, main
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API", "--repo", REPO]) == 0
    svc = open_services(cfg)
    svc.ledger.append("api", type="agent_session", actor="dev@acme.test", actor_kind="agent", assurance="declared",
                      idempotency_key="s1", attrs={"repo": REPO, "model": "claude-opus-5-5", "agent": "claude-code"})
    svc.ledger.close()
    for args in (["poam", "api"], ["overview", "api"], ["agents", "api"], ["ai-bom", "api"]):
        capsys.readouterr()
        assert main(["--data-dir", d, "report", *args]) == 0, args
        assert "Issued " in capsys.readouterr().out
    assert main(["--data-dir", d, "report", "ai-bom", "api", "--from", "2026-01-01T00:00:00.000000Z"]) == 1
    assert main(["--data-dir", d, "report", "sbom", "api", REPO, "ab" * 20]) == 1
    assert "no CI-verified SBOM" in capsys.readouterr().err


def test_bpcd_export_with_documents_verifies_offline(tmp_path, capsys):
    import tarfile

    from bpc.core.signing import FileSigner
    from bpc.core.verify import verify_bundle
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server, main
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API", "--repo", REPO]) == 0
    from bpc.server.app import open_services

    svc = open_services(cfg)
    svc.ledger.append("api", type="agent_session", actor="dev@acme.test", actor_kind="agent", assurance="declared",
                      idempotency_key="s1", attrs={"repo": REPO, "model": "claude-opus-5-5"})
    svc.ledger.close()
    assert main(["--data-dir", d, "report", "overview", "api"]) == 0
    dest = tmp_path / "bundle.tar"
    assert main(["--data-dir", d, "export", str(dest), "--with-documents"]) == 0
    assert "bpc verify" in capsys.readouterr().out
    with tarfile.open(dest) as tar:
        names = tar.getnames()
    assert any(n.startswith("documents/api/compliance-overview/") and n.endswith(".md") for n in names)
    anchor = FileSigner.load_or_create(cfg.ledger_key).public_key
    report = verify_bundle(dest, anchor_public_key=anchor)
    assert report.ok, report.errors
    assert main(["--data-dir", d, "export", str(tmp_path / "plain.tar")]) == 0
    with tarfile.open(tmp_path / "plain.tar") as tar:
        assert not any(n.startswith("documents/") for n in tar.getnames())


def test_items_that_are_no_longer_open_cannot_be_assigned(server):
    from bpc.controls.engine import default_controls

    co, _loc, item = poam_with_open_item(server)
    for c in default_controls().controls:  # every risk accepted: nothing stays open
        server.svc.ledger.append("api", type="risk_acceptance", actor="ao@acme.test", actor_kind="human",
                                 assurance="human_mfa", idempotency_key=f"ra-{c.id}",
                                 attrs={"control": c.id, "decision": "approved", "requested_by": "co@acme.test",
                                        "approved_by": "ao@acme.test", "expires": "2999-01-01", "owner": "x",
                                        "reason": "test"})
    r = issue(co, kind="poam")
    loc2 = r.headers["location"]
    rec = [x for x in server.svc.ledger.records("api") if x["type"] == "document.issued"][-1]
    assert rec["attrs"]["checks"][item] == "accepted"
    assert assign(server, co, loc2, "co@acme.test", item_id=item).status_code == 422


def test_the_assignment_refusal_names_everyone_who_can_assign(server):
    """The 403 text matches User.has: an admin holds every role, so an admin can assign too."""
    co, loc, item = poam_with_open_item(server)
    r = assign(server, client_for(server, "dev@acme.test"), loc, "dev@acme.test", item_id=item)
    assert r.status_code == 403
    assert "Only an authorised official, a compliance officer or an admin can assign POA&amp;M items." in r.text
    admin = client_for(server, "admin@acme.test")
    assert assign(server, admin, loc, "admin@acme.test", item_id=item).status_code == 303
