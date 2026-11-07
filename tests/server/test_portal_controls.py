"""Portal controls: two-person risk acceptance, policy approval and access-review sign-off, all with MFA."""

import re
from datetime import UTC, datetime, timedelta

from bpc.controls.engine import ORG_PROJECT, evaluate


def status(server, control, project="api"):
    return {r.control: r for r in evaluate(server.svc.ledger, project, server.svc.controls)}[control]


def ask(server, control="BPC-SBOM-01", days=90, owner="Head of Platform", reason="SBOM tooling lands next sprint"):
    expires = (datetime.now(UTC).date() + timedelta(days=days)).isoformat()
    return server.client.post("/projects/api/risks", follow_redirects=False, data={
        "csrf": server.csrf("/projects/api/controls"), "control": control, "reason": reason, "owner": owner,
        "expires": expires})


def open_request(server):
    return server.svc.store.risk_requests("api", status="open")[-1]["id"]


def decide(server, rid, email, decision="approved", code=None):
    server.next_step()
    return server.client.post(f"/projects/api/risks/{rid}/decide", follow_redirects=False, data={
        "csrf": server.csrf("/projects/api/controls"), "decision": decision,
        "totp": code if code is not None else server.code(email)})


def test_a_risk_acceptance_needs_a_second_person_with_mfa(server):
    server.login("dev@acme.test")
    page = server.client.get("/projects/api/controls")
    assert page.status_code == 200 and "BPC-SBOM-01" in page.text
    assert status(server, "BPC-SBOM-01").status == "failing"
    assert ask(server).status_code == 303
    rid = open_request(server)
    assert decide(server, rid, "dev@acme.test").status_code == 403  # a developer cannot accept risks

    server.login("ao@acme.test")
    assert decide(server, rid, "ao@acme.test", code="000000").status_code == 401
    assert decide(server, rid, "ao@acme.test").status_code == 303
    res = status(server, "BPC-SBOM-01")
    assert res.status == "risk_accepted" and "Head of Platform" in res.detail
    rec = server.svc.ledger.get("api", res.cite[-1])
    assert rec["type"] == "risk_acceptance" and rec["assurance"] == "human_mfa"
    assert (rec["attrs"]["requested_by"], rec["attrs"]["approved_by"]) == ("dev@acme.test", "ao@acme.test")
    assert decide(server, rid, "ao@acme.test").status_code == 409  # decided once


def test_the_asker_cannot_accept_their_own_risk_and_rejections_change_nothing(server):
    server.login("co@acme.test")
    assert ask(server, control="BPC-SCAN-01").status_code == 303
    rid = open_request(server)
    assert decide(server, rid, "co@acme.test").status_code == 403
    server.login("ao@acme.test")
    assert decide(server, rid, "ao@acme.test", decision="rejected").status_code == 303
    assert status(server, "BPC-SCAN-01").status == "failing"
    assert server.svc.store.risk_request(rid)["status"] == "rejected"
    rec = server.svc.ledger.get("api", server.svc.store.risk_request(rid)["decision_seq"])
    assert rec["attrs"]["decision"] == "rejected" and "approved_by" not in rec["attrs"]
    assert rec["attrs"]["decided_by"] == "ao@acme.test"


def test_auditors_cannot_ask_to_accept_a_risk(server):
    server.add_user("audit@acme.test", "auditor")
    server.login("audit@acme.test")
    page = server.client.get("/projects/api/controls")
    assert page.status_code == 200 and "Ask to accept a risk" not in page.text
    assert ask(server).status_code == 403
    assert server.svc.store.risk_requests("api") == []
    server.login("dev@acme.test")
    assert "Ask to accept a risk" in server.client.get("/projects/api/controls").text


def test_risk_requests_are_validated(server):
    server.login("dev@acme.test")
    assert ask(server, days=400).status_code == 422  # more than a year
    assert ask(server, days=0).status_code == 422  # not in the future
    assert ask(server, control="BPC-NOPE").status_code == 422
    assert ask(server, owner=" ").status_code == 422
    assert server.svc.store.risk_requests("api") == []


def test_policy_approval_satisfies_the_policy_control_in_every_project(server):
    server.login("co@acme.test")
    page = server.client.get("/policies")
    assert page.status_code == 200 and "secure-development" in page.text
    server.next_step()
    r = server.client.post("/policies", follow_redirects=False, data={
        "csrf": server.csrf("/policies"), "policy": "secure-development", "version": "2026.1",
        "text": "All changes are reviewed by a second engineer.", "totp": server.code("co@acme.test")})
    assert r.status_code == 303, r.text
    assert status(server, "BPC-POL-01").status == "satisfied"
    rec = [x for x in server.svc.ledger.records(ORG_PROJECT) if x["type"] == "policy_approval"][-1]
    assert rec["attrs"]["version"] == "2026.1" and len(rec["attrs"]["sha256"]) == 64
    assert server.svc.ledger.read_payload(ORG_PROJECT, rec["seq"]) == b"All changes are reviewed by a second engineer."
    assert "2026.1" in server.client.get("/policies").text
    assert f"org#{rec['seq']}" in server.client.get("/projects/api/controls").text


def test_policies_and_signoffs_need_the_role_and_a_fresh_code(server):
    server.login("dev@acme.test")
    r = server.client.post("/policies", data={"csrf": server.csrf("/policies"), "policy": "ai-use",
                                              "version": "1", "text": "x", "totp": server.code("dev@acme.test")})
    assert r.status_code == 403
    server.login("ao@acme.test")
    bad = server.client.post("/signoffs", data={"csrf": server.csrf("/policies"), "subject": "access-review",
                                                "notes": "Removed two leavers", "totp": "123456"})
    assert bad.status_code == 401
    assert server.client.post("/policies", data={"csrf": server.csrf("/policies"), "policy": "made-up",
                                                 "version": "1", "text": "x", "totp": "1"}).status_code == 422
    server.next_step()
    ok = server.client.post("/signoffs", follow_redirects=False, data={
        "csrf": server.csrf("/policies"), "subject": "access-review", "notes": "Removed two leavers",
        "totp": server.code("ao@acme.test")})
    assert ok.status_code == 303
    assert status(server, "BPC-ACC-01").status == "satisfied"
    assert re.search(r"access-review</code> signed off", server.client.get("/policies").text)


def test_forged_portal_posts_are_refused(server):
    server.login("ao@acme.test")
    assert server.client.post("/signoffs", data={"csrf": "wrong", "subject": "access-review", "notes": "x",
                                                 "totp": server.code("ao@acme.test")}).status_code == 403
    assert server.client.post("/projects/nope/risks", data={"csrf": server.csrf("/policies")}).status_code == 404


def test_signed_out_visitors_are_turned_away(server):
    assert server.client.get("/projects/api/controls", follow_redirects=False).headers["location"] == "/login"
    assert server.client.get("/policies", follow_redirects=False).headers["location"] == "/login"
    for path in ("/projects/api/risks", "/projects/api/risks/x/decide", "/policies", "/signoffs"):
        assert server.client.post(path, data={"csrf": "x"}).status_code == 401, path


def test_risk_routes_refuse_forgeries_other_projects_and_bad_input(server):
    server.login("ao@acme.test")
    assert server.client.get("/projects/nope/controls").status_code == 404
    assert server.client.post("/projects/api/risks", data={"csrf": "wrong", "control": "BPC-SBOM-01"}).status_code == 403
    rid = server.svc.store.request_risk("api", "BPC-SBOM-01", reason="r", owner="o", requested_by="dev@acme.test",
                                        expires=(datetime.now(UTC).date() + timedelta(days=9)).isoformat())
    form = {"csrf": server.csrf("/projects/api/controls"), "decision": "approved", "totp": server.code("ao@acme.test")}
    assert server.client.post(f"/projects/api/risks/{rid}/decide", data={**form, "csrf": "x"}).status_code == 403
    assert server.client.post(f"/projects/web/risks/{rid}/decide", data=form).status_code == 404  # another project's
    assert server.client.post(f"/projects/api/risks/{rid}/decide", data={**form, "decision": "maybe"}).status_code == 422
    r = server.client.post("/projects/api/risks", data={"csrf": form["csrf"], "control": "BPC-SBOM-01", "reason": "r",
                                                        "owner": "o", "expires": "next week"})
    assert r.status_code == 422 and "expiry" in r.text
    lapsed = server.svc.store.request_risk("api", "BPC-SBOM-01", reason="r", owner="o", requested_by="dev@acme.test",
                                           expires=(datetime.now(UTC).date() - timedelta(days=1)).isoformat())
    r = decide(server, lapsed, "ao@acme.test")
    assert r.status_code == 422 and "expiry has passed" in r.text
    assert server.svc.store.risk_request(rid)["status"] == "open"
    assert status(server, "BPC-SBOM-01").status == "failing"


def test_a_decision_racing_another_is_refused_not_duplicated(server):
    server.login("ao@acme.test")
    rid = server.svc.store.request_risk("api", "BPC-SBOM-01", reason="r", owner="o", requested_by="dev@acme.test",
                                        expires=(datetime.now(UTC).date() + timedelta(days=9)).isoformat())
    # another decider's record landed in the ledger before the store row was updated
    server.svc.ledger.append("api", type="risk_acceptance", actor="co@acme.test", actor_kind="human",
                             assurance="human_mfa", idempotency_key=f"risk:{rid}:decision",
                             attrs={"control": "BPC-SBOM-01", "decision": "rejected"})
    before = server.svc.ledger.size("api")
    assert decide(server, rid, "ao@acme.test").status_code == 409
    assert server.svc.ledger.size("api") == before and server.svc.store.risk_request(rid)["status"] == "open"


def test_policy_and_signoff_input_is_validated_before_the_code_is_spent(server):
    server.login("co@acme.test")
    csrf = server.csrf("/policies")
    good = {"csrf": csrf, "policy": "secure-development", "version": "1", "text": "Reviewed.", "totp": "000000"}
    for over, message in [({"version": " "}, "version"), ({"text": " "}, "policy text"),
                          ({"text": "x" * (512 * 1024 + 1)}, "policy text")]:
        r = server.client.post("/policies", data={**good, **over})
        assert r.status_code == 422 and message in r.text, over
    sign = {"csrf": csrf, "subject": "access-review", "notes": "Removed a leaver", "totp": "000000"}
    assert server.client.post("/signoffs", data={**sign, "subject": "payroll"}).status_code == 422
    assert server.client.post("/signoffs", data={**sign, "notes": "  "}).status_code == 422
    assert not [r for r in server.svc.ledger.records(ORG_PROJECT)]


def test_a_developer_cannot_decide_someone_elses_request(server):
    server.login("co@acme.test")
    assert ask(server).status_code == 303
    rid = open_request(server)
    server.login("dev@acme.test")
    r = decide(server, rid, "dev@acme.test")
    assert r.status_code == 403 and "role cannot accept" in r.text
    assert server.svc.store.risk_request(rid)["status"] == "open"


def test_a_request_the_store_shows_as_decided_is_not_decided_again(server):
    server.login("ao@acme.test")
    rid = server.svc.store.request_risk("api", "BPC-SBOM-01", reason="r", owner="o", requested_by="dev@acme.test",
                                        expires=(datetime.now(UTC).date() + timedelta(days=9)).isoformat())
    server.svc.store.decide_risk(rid, status="rejected", decision_seq=0, decided_by="co@acme.test")
    before = server.svc.ledger.size("api")
    r = decide(server, rid, "ao@acme.test")
    assert r.status_code == 409 and "already been decided" in r.text
    assert server.svc.ledger.size("api") == before  # nothing written, and the code was not spent
