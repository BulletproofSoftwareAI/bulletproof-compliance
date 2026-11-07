"""Portal drill-down: a ledger record, its payload state, and its inclusion proof checked server-side."""

import base64
import hashlib
import html
import re

from fastapi.testclient import TestClient

from bpc.controls.engine import ORG_PROJECT
from bpc.core.merkle import inclusion_proof
from bpc.core.record import record_leaf
from bpc.server.app import run_sync_once, stamp_latest

from ..fake_tsa import FakeTsa
from .conftest import PUBLIC_URL

PROOF_OK = "inclusion proof verified ✓"
GLOBAL_OK = "checkpoint is in the global log ✓"
SIG_OK = "signed by a ledger key ✓"
SIG_BAD = "signature does not verify"


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def auditor(server):
    server.add_user("audit@acme.test", "auditor")
    return client_for(server, "audit@acme.test")


def post(server, key, *, actor="dev@acme.test", attrs=None, payload=None, client_ts=None):
    body = {"type": "evidence", "idempotency_key": key, "actor": actor, "attrs": attrs or {"name": key}}
    if payload is not None:
        body["payload_b64"] = base64.b64encode(payload).decode()
    if client_ts is not None:
        body["client_ts"] = client_ts
    r = server.post_record(body)
    assert r.status_code == 201, r.text
    return r.json()["record"]


def view(c, seq, project="api"):
    r = c.get(f"/projects/{project}/records/{seq}")
    assert r.status_code == 200, r.text[:300]
    return html.unescape(r.text)


def test_a_record_shows_its_fields_assurance_and_payload_to_an_auditor(server):
    payload = b"scan output: 0 findings"
    rec = post(server, "e1", payload=payload, client_ts="2026-10-24T09:00:00.000000Z",
               attrs={"name": "trivy", "findings": 0})
    page = view(auditor(server), rec["seq"])
    for text in ("evidence", f"api#{rec['seq']}", rec["received_ts"], "2026-10-24T09:00:00.000000Z",
                 "dev@acme.test", "agent", "assurance declared", "Nothing checked it independently",
                 rec["hash"], rec["prev_hash"], '"name": "trivy"', '"findings": 0',
                 hashlib.sha256(payload).hexdigest(), f"{len(payload)} bytes", rec["payload_commit"],
                 "Not yet in a checkpoint"):
        assert text in page, text
    assert "<pre><code>" in page and "erased" not in page and "legal hold" not in page
    assert '<a href="/projects/api/controls">Controls</a>' in page  # crumb back to the controls


def test_platform_records_from_sync_carry_their_badge(server):
    run_sync_once(server.svc)
    rec = next(r for r in server.svc.ledger.records("api") if r["assurance"] == "platform_verified")
    page = view(client_for(server, "dev@acme.test"), rec["seq"])
    assert "assurance platform_verified" in page and "Read by bpcd from GitHub itself" in page


def test_after_a_checkpoint_the_inclusion_proof_signature_and_global_anchor_verify(server):
    recs = [post(server, f"e{i}") for i in range(5)]
    c = client_for(server, "co@acme.test")
    assert "Not yet in a checkpoint" in view(c, recs[2]["seq"])
    server.svc.ledger.checkpoint()
    later = post(server, "late")
    page = view(c, recs[2]["seq"])
    assert PROOF_OK in page and GLOBAL_OK in page and SIG_BAD not in page and page.count(SIG_OK) == 2
    row = [x for x in server.svc.ledger.checkpoints() if x["kind"] == "project" and x["project"] == "api"][-1]
    assert f"#1 · {row['size']} records" in page and row["root"] in page
    leaves = [record_leaf(r) for r in server.svc.ledger.records("api")][: row["size"]]
    path = inclusion_proof(leaves, recs[2]["seq"] - 1)
    assert path and all(p.hex() in page for p in path)
    assert "no TSA token for this checkpoint yet" in page
    assert "Not yet in a checkpoint" in view(c, later["seq"])  # appended after the checkpoint


def test_the_newest_covering_checkpoint_is_used(server):
    first = post(server, "a")
    server.svc.ledger.checkpoint()
    post(server, "b")
    server.svc.ledger.checkpoint()
    page = view(client_for(server, "co@acme.test"), first["seq"])
    assert "#2 · 2 records" in page and PROOF_OK in page and GLOBAL_OK in page
    assert "Global checkpoint</dt><dd>#2 ·" in page and "Entry index</dt><dd>1<" in page  # the newer entry


def test_a_tsa_token_on_the_global_checkpoint_is_shown_and_checked(server):
    rec = post(server, "a")
    server.svc.ledger.checkpoint()
    server.svc.tsa_stamper = FakeTsa()
    assert stamp_latest(server.svc)
    page = view(client_for(server, "co@acme.test"), rec["seq"])
    assert "TSA token verified ✓" in page and "Test TSA" in page


def test_a_tsa_token_for_another_root_or_that_does_not_parse_is_reported(server):
    rec = post(server, "a")
    server.svc.ledger.checkpoint()
    g = [x for x in server.svc.ledger.checkpoints() if x["kind"] == "global"][-1]
    server.svc.store.add_timestamp(g["size"], "00" * 32, b"junk", gen_time="2026-10-24T00:00:00Z", tsa="x")
    c = client_for(server, "co@acme.test")
    page = view(c, rec["seq"])
    assert "TSA token does not verify" in page and "different root" in page
    post(server, "b")
    server.svc.ledger.checkpoint()
    g = [x for x in server.svc.ledger.checkpoints() if x["kind"] == "global"][-1]
    server.svc.store.add_timestamp(g["size"], g["root"], b"junk", gen_time="2026-10-24T00:00:00Z", tsa="x")
    page = view(c, rec["seq"])
    assert "TSA token does not verify" in page and "not a timestamp token" in page


def test_an_organisation_record_has_its_own_page_and_proof(server):
    res = server.svc.ledger.append(ORG_PROJECT, type="attestation_signoff", actor="ao@acme.test",
                                   actor_kind="human", assurance="human_mfa", idempotency_key="org1",
                                   attrs={"subject": "access-review", "notes": "Removed two leavers"})
    c = auditor(server)
    page = view(c, res.record["seq"], ORG_PROJECT)
    assert "Organisation" in page and "org#1" in page and "ao@acme.test" in page and "assurance human_mfa" in page
    assert "Not yet in a checkpoint" in page
    server.svc.ledger.checkpoint()
    page = view(c, res.record["seq"], ORG_PROJECT)
    assert PROOF_OK in page and GLOBAL_OK in page and page.count(SIG_OK) == 2


def test_an_erased_actor_reads_as_erased(server):
    rec = post(server, "e1", actor="leaver@acme.test")
    server.svc.ledger.erase_actor(rec["actor_ref"])
    page = view(client_for(server, "co@acme.test"), rec["seq"])
    assert "erased" in page and "leaver@acme.test" not in page


def test_a_record_without_an_actor_does_not_read_as_erased(server):
    res = server.svc.ledger.append("api", type="log", actor_kind="agent", assurance="declared",
                                   idempotency_key="noactor")
    page = view(client_for(server, "co@acme.test"), res.record["seq"])
    assert "erased" not in page and "This record has no payload." in page


def test_held_erased_missing_and_tampered_payloads_are_told_apart(server):
    held = post(server, "held", payload=b"keep me")
    gone = post(server, "gone", payload=b"forget me")
    lost = post(server, "lost", payload=b"lost")
    bent = post(server, "bent", payload=b"original")
    ledger = server.svc.ledger
    ledger.place_hold("api", held["seq"], holder="doc:abc:v1", reason="cited by SOC 2 report")
    erasure = ledger.erase("api", gone["seq"], reason="subject request", legal_basis="GDPR Art. 17").record
    ledger.blob_path("api", lost["payload_ref"]).unlink()
    path = ledger.blob_path("api", bent["payload_ref"])
    path.chmod(0o600)
    path.write_bytes(path.read_bytes()[:-1] + b"X")
    c = client_for(server, "co@acme.test")

    page = view(c, held["seq"])
    assert "under legal hold" in page and "doc:abc:v1" in page and "cited by SOC 2 report" in page
    assert "Stored, matches its commitment" in page

    page = view(c, gone["seq"])
    assert f'Erased by <a href="/projects/api/records/{erasure["seq"]}">' in page
    assert "subject request" in page and "GDPR Art. 17" in page and "legal hold" not in page

    page = view(c, lost["seq"])
    assert "missing from storage and no erasure was recorded" in page and "Erased by" not in page

    page = view(c, bent["seq"])
    assert "does not match its commitment" in page and "Stored, matches" not in page


def test_hostile_attrs_and_actor_are_escaped(server):
    rec = post(server, "x", actor="<img src=x onerror=alert(2)>",
               attrs={"note": "<script>alert(1)</script>", "</pre>": "<b>bold</b>"})
    raw = client_for(server, "co@acme.test").get(f"/projects/api/records/{rec['seq']}").text
    assert "<script>alert(1)" not in raw and "&lt;script&gt;alert(1)&lt;/script&gt;" in raw
    assert "<img src=x" not in raw and "&lt;img src=x onerror=alert(2)&gt;" in raw
    assert "<b>bold</b>" not in raw and raw.count("</pre>") == 1


def test_unknown_projects_and_records_are_404_and_visitors_must_sign_in(server):
    post(server, "e1")
    server.svc.ledger.append("ghost", type="log", actor_kind="agent", assurance="declared", idempotency_key="g")
    assert server.client.get("/projects/api/records/1", follow_redirects=False).headers["location"] == "/login"
    c = client_for(server, "dev@acme.test")
    for path in ("/projects/nope/records/1", "/projects/api/records/2", "/projects/api/records/0",
                 "/projects/api/records/abc", "/projects/api/records/-1", "/projects/api/records/%C2%B2",
                 "/projects/api/records/" + "9" * 30, "/projects/bpc.org/records/1", "/projects/web/records/1",
                 "/projects/bpc.other/records/1", "/projects/ghost/records/1"):
        r = c.get(path)
        assert r.status_code == 404 and "No such" in r.text, path


def test_the_controls_page_links_each_citation_to_its_record(server):
    run_sync_once(server.svc)
    co = client_for(server, "co@acme.test")
    co.get("/policies")
    server.next_step()
    r = co.post("/policies", follow_redirects=False, data={
        "csrf": re.search(r'name="csrf" value="([^"]+)"', co.get("/policies").text).group(1),
        "policy": "secure-development", "version": "2026.1", "text": "Two engineers review every change.",
        "totp": server.code("co@acme.test")})
    assert r.status_code == 303, r.text
    page = co.get("/projects/api/controls").text
    project_links = re.findall(r'href="/projects/api/records/(\d+)"><code>#(\d+)</code>', page)
    org_links = re.findall(r'href="/projects/bpc\.org/records/(\d+)"><code[^>]*>org#(\d+)</code>', page)
    assert project_links and org_links
    assert all(a == b for a, b in project_links + org_links)
    assert co.get(f"/projects/api/records/{project_links[0][0]}").status_code == 200
    assert "policy_approval" in co.get(f"/projects/bpc.org/records/{org_links[0][0]}").text


# ── negative controls: a tampered root, leaf, note or global log must not read as verified ──


def checkpointed(server, n=4):
    recs = [post(server, f"t{i}") for i in range(n)]
    server.svc.ledger.checkpoint()
    return recs, client_for(server, "co@acme.test")


def test_a_tampered_checkpoint_root_fails_the_proof_and_the_signature(server, monkeypatch):
    recs, c = checkpointed(server)
    ledger = server.svc.ledger
    real = ledger.checkpoints()
    forged = [{**x, "root": "ab" * 32} if x["kind"] == "project" else x for x in real]
    monkeypatch.setattr(ledger, "checkpoints", lambda: forged)
    page = view(c, recs[1]["seq"])
    assert PROOF_OK not in page and "Inclusion proof failed" in page and SIG_BAD in page


def test_a_tampered_record_fails_the_proof_but_not_the_signature(server, monkeypatch):
    recs, c = checkpointed(server)
    ledger = server.svc.ledger
    real_get = ledger.get
    monkeypatch.setattr(ledger, "get", lambda p, s: {**real_get(p, s), "hash": "cd" * 32})
    page = view(c, recs[1]["seq"])
    assert PROOF_OK not in page and "Inclusion proof failed" in page and page.count(SIG_OK) == 2


def test_a_missing_record_below_the_checkpoint_fails_the_proof(server, monkeypatch):
    recs, c = checkpointed(server)
    ledger = server.svc.ledger
    real = list(ledger.records("api"))
    monkeypatch.setattr(ledger, "records", lambda p: iter(real[:-1]) if p == "api" else iter([]))
    page = view(c, recs[0]["seq"])
    assert PROOF_OK not in page and "Inclusion proof failed" in page


def test_a_forged_checkpoint_note_fails_the_signature_only(server, monkeypatch):
    recs, c = checkpointed(server)
    ledger = server.svc.ledger
    real = ledger.checkpoints()
    forged = [{**x, "note": x["note"].rsplit(" ", 1)[0] + " " + base64.b64encode(b"\0" * 68).decode() + "\n"}
              for x in real]
    monkeypatch.setattr(ledger, "checkpoints", lambda: forged)
    page = view(c, recs[1]["seq"])
    assert PROOF_OK in page and GLOBAL_OK in page and page.count(SIG_BAD) == 2 and SIG_OK not in page


def test_a_tampered_global_log_fails_the_anchor(server, monkeypatch):
    recs, c = checkpointed(server)
    post(server, "web-side", actor="x@acme.test")
    assert server.post_record({"type": "evidence", "idempotency_key": "w", "attrs": {}}, token=server.other_token,
                              project="web").status_code == 201
    server.svc.ledger.checkpoint()
    ledger = server.svc.ledger
    leaves = ledger.global_leaves()
    monkeypatch.setattr(ledger, "global_leaves", lambda: [b"\x11" * 32] + leaves[1:])
    page = view(c, recs[1]["seq"])
    assert PROOF_OK in page and GLOBAL_OK not in page and "is not in global checkpoint" in page


def test_a_project_checkpoint_missing_from_the_global_log_says_so(server, monkeypatch):
    recs, c = checkpointed(server)
    ledger = server.svc.ledger
    real = ledger.checkpoints()
    monkeypatch.setattr(ledger, "checkpoints", lambda: [x for x in real if x["kind"] == "project"])
    assert "not yet in a global checkpoint" in view(c, recs[1]["seq"])
    monkeypatch.setattr(ledger, "checkpoints", lambda: real)
    monkeypatch.setattr(ledger, "global_log", lambda: [])
    page = view(c, recs[1]["seq"])
    assert "not yet in a global checkpoint" in page and PROOF_OK in page
