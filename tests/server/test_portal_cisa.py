"""Portal: preparing a CISA attestation draft, and signing or declining it with MFA step-up."""

import re

from fastapi.testclient import TestClient

from bpc.server.app import run_sync_once

from .conftest import PUBLIC_URL

PRODUCER = {"company": "Acme Ltd", "address": "1 Main St", "website": "https://acme.test", "contact_name": "Pat Lee",
            "contact_title": "Head of Security", "contact_email": "security@acme.test"}


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def prepare(server, c):
    run_sync_once(server.svc)
    r = c.post("/projects/api/attestations", data={"csrf": csrf(c), "software": "Payments API", "version": "2.4",
                                                    **PRODUCER}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return r.headers["location"]


def sign(server, c, location, email="ao@acme.test", **override):
    server.next_step()
    data = {"csrf": csrf(c, location), "decision": "signed", "signer_name": "Jordan Smith",
            "signer_title": "Chief Executive Officer", "designation": "yes", "totp": server.code(email),
            **{f"affirm-{i}": "yes" for i in "1234"}, **override}
    return c.post(location + "/sign", data={k: v for k, v in data.items() if v is not None}, follow_redirects=False)


def test_prepare_then_an_authorised_official_signs(server):
    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    loc = prepare(server, co)
    assert "Waiting for an authorised official (or an admin) other than the preparer (co@acme.test)" in co.get(loc).text
    gates = server.svc.store.gates(status="open", project="api")
    assert [g["title"] for g in gates] == ["Sign CISA attestation: Payments API 2.4"]
    page = ao.get(loc).text
    assert "Sign the attestation" in page and 'name="affirm-4"' in page
    r = sign(server, ao, loc)
    assert r.status_code == 303, r.text
    assert r.headers["location"] != loc
    signed_page = ao.get(r.headers["location"]).text
    assert "Signed by <strong>Jordan Smith</strong>, Chief Executive Officer" in signed_page
    md = ao.get(r.headers["location"] + "/files/md").text
    assert md.count("- [x] **") == 4
    gate = server.svc.store.gate(gates[0]["id"])
    assert gate["status"] == "approved" and gate["decided_by"] == "ao@acme.test"
    so = server.svc.ledger.get("api", gate["decision_seq"])
    assert (so["type"], so["assurance"], so["attrs"]["decision"]) == ("attestation_signoff", "human_mfa", "signed")
    assert sign(server, ao, loc).status_code == 409  # already signed
    assert "not awaiting a signature" in ao.get(loc).text


def test_an_admin_who_did_not_prepare_can_sign(server):
    """The page text says "(or an admin)": User.has() grants an admin every role (store.py)."""
    co, admin = client_for(server, "co@acme.test"), client_for(server, "admin@acme.test")
    loc = prepare(server, co)
    assert "Sign the attestation" in admin.get(loc).text
    r = sign(server, admin, loc, email="admin@acme.test")
    assert r.status_code == 303, r.text
    gate = [g for g in server.svc.store.gates(project="api") if g["title"].startswith("Sign CISA")][0]
    assert server.svc.store.gate(gate["id"])["decided_by"] == "admin@acme.test"


def test_a_compliance_officer_who_did_not_prepare_cannot_sign(server):
    """Not in SIGN_ROLES, so not named on the page either."""
    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    server.add_user("co2@acme.test", "compliance_officer")
    loc = prepare(server, co)
    r = sign(server, client_for(server, "co2@acme.test"), loc, email="co2@acme.test")
    assert r.status_code == 403
    assert "Only an authorised official or an admin who did not prepare the draft can sign" in r.text


def test_module_docstring_states_the_real_signing_rule():
    """portal_cisa.sign accepts SIGN_ROLES or admin (User.has), never the preparer."""
    import bpc.server.portal_cisa as portal_cisa

    doc = " ".join(portal_cisa.__doc__.split())
    assert "Only an authorised official or an admin who did not prepare it" in doc, doc


def test_the_preparer_cannot_sign_even_with_the_role(server):
    server.add_user("both@acme.test", "compliance_officer", "authorised_official")
    both = client_for(server, "both@acme.test")
    loc = prepare(server, both)
    assert "Sign the attestation" not in both.get(loc).text
    r = sign(server, both, loc, email="both@acme.test")
    assert r.status_code == 403 and "someone else must sign" in r.text


WAIT = "Waiting for an authorised official (or an admin) other than the preparer"
FORM = "Sign the attestation"
ROLE_403 = "Only an authorised official or an admin who did not prepare the draft can sign"


def test_an_admin_who_prepared_cannot_sign_and_sees_the_waiting_text(server):
    """An admin who prepared the draft cannot sign it, and the page says who it is waiting for."""
    admin = client_for(server, "admin@acme.test")
    loc = prepare(server, admin)
    page = admin.get(loc).text
    assert FORM not in page and WAIT in page and "admin@acme.test" in page
    r = sign(server, admin, loc, email="admin@acme.test")
    assert r.status_code == 403 and "You prepared this draft" in r.text


def test_page_text_per_role_matches_who_can_sign(server):
    """Only the users the code lets sign get the form; everyone else gets the text naming them."""
    co = client_for(server, "co@acme.test")
    loc = prepare(server, co)
    seen = {}
    for email in ("co@acme.test", "ao@acme.test", "admin@acme.test", "dev@acme.test"):
        page = client_for(server, email).get(loc).text
        seen[email] = (FORM in page, WAIT in page)
    assert seen["ao@acme.test"] == (True, False)
    assert seen["admin@acme.test"] == (True, False)
    assert seen["co@acme.test"] == (False, True)
    assert seen["dev@acme.test"] == (False, True)
    r = sign(server, client_for(server, "dev@acme.test"), loc, email="dev@acme.test")
    assert r.status_code == 403 and ROLE_403 in r.text


def test_preparer_with_mixed_case_login_is_still_the_preparer(server):
    server.add_user("Mixed.Case@Acme.test", "compliance_officer", "authorised_official")
    c = client_for(server, "Mixed.Case@Acme.test")
    loc = prepare(server, c)
    assert FORM not in c.get(loc).text
    r = sign(server, c, loc, email="Mixed.Case@Acme.test")
    assert r.status_code == 403 and "someone else must sign" in r.text


def test_signing_needs_the_role_every_item_name_designation_and_a_fresh_code(server):
    co, ao, dev = (client_for(server, e) for e in ("co@acme.test", "ao@acme.test", "dev@acme.test"))
    loc = prepare(server, co)
    assert sign(server, dev, loc, email="dev@acme.test").status_code == 403
    assert sign(server, ao, loc, **{"affirm-3": None}).status_code == 422
    assert sign(server, ao, loc, signer_title=" ").status_code == 422
    assert sign(server, ao, loc, designation=None).status_code == 422
    assert sign(server, ao, loc, totp="000000").status_code == 401
    assert sign(server, ao, loc, decision="maybe").status_code == 422
    assert server.svc.store.gates(status="open", project="api")  # still open after every refusal
    assert sign(server, ao, loc).status_code == 303


def test_decline_rejects_the_gate_without_a_signed_version(server):
    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    loc = prepare(server, co)
    server.next_step()
    r = ao.post(loc + "/sign", data={"csrf": csrf(ao, loc), "decision": "declined", "totp": server.code("ao@acme.test"),
                                     "reason": "Item 3: no SBOM evidence yet"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == loc
    gate = server.svc.store.gates(project="api")[0]
    assert gate["status"] == "rejected"
    docs = [x for x in server.svc.ledger.records("api") if x["type"] == "document.issued"]
    assert len(docs) == 1 and docs[0]["attrs"]["state"] == "draft"


def test_the_generic_gate_decision_cannot_close_a_signature_gate(server):
    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    prepare(server, co)
    gid = server.svc.store.gates(status="open", project="api")[0]["id"]
    assert "Open the document to sign or decline it" in ao.get(f"/gates/{gid}").text
    server.next_step()
    r = ao.post(f"/gates/{gid}/decide", data={"csrf": csrf(ao, f"/gates/{gid}"), "decision": "approved",
                                              "reason": "looks fine", "totp": server.code("ao@acme.test")})
    assert r.status_code == 409 and server.svc.store.gate(gid)["status"] == "open"


def test_only_compliance_officers_prepare_and_inputs_are_checked(server):
    dev, co = client_for(server, "dev@acme.test"), client_for(server, "co@acme.test")
    r = dev.post("/projects/api/attestations", data={"csrf": csrf(dev), "software": "x", "version": "1", **PRODUCER})
    assert r.status_code == 403
    r = co.post("/projects/api/attestations", data={"csrf": csrf(co), "software": "x", "version": "1",
                                                    **{**PRODUCER, "company": ""}})
    assert r.status_code == 422 and "company" in r.text
    assert co.post("/projects/nope/attestations", data={"csrf": csrf(co)}).status_code == 404


def test_a_newer_draft_supersedes_the_older_ones_gate(server):
    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    first = prepare(server, co)
    second = prepare(server, co)
    gates = server.svc.store.gates(project="api")
    assert [g["status"] for g in gates] == ["rejected", "open"]
    assert gates[0]["decided_by"].startswith("superseded by draft ")
    assert sign(server, ao, first).status_code == 409  # the old draft cannot be signed any more
    assert sign(server, ao, second).status_code == 303


def test_a_draft_replaced_outside_the_portal_cannot_be_signed_through_its_old_gate(server):
    from bpc.docs.issue import issue_cisa_attestation

    co, ao = client_for(server, "co@acme.test"), client_for(server, "ao@acme.test")
    first = prepare(server, co)
    svc = server.svc
    issue_cisa_attestation(svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=svc.cfg.docs_dir, project="api",
                           software="Payments API", version="2.4", org_name="Acme", issued_by="co@acme.test")
    assert server.svc.store.gates(status="open", project="api")  # the old gate was not closed by that path
    r = sign(server, ao, first)
    assert r.status_code == 409 and "not awaiting a signature" in r.text
