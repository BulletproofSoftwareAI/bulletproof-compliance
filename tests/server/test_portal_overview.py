"""The team overview: posture per project, gaps, gates waiting on me, and the integrity badge."""

import re
import uuid
from collections import Counter

from fastapi.testclient import TestClient

from bpc.controls.engine import evaluate
from bpc.server.app import run_sync_once

from .conftest import PUBLIC_URL, REPO


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def open_gate(server, actor):
    r = server.post_record({"type": "gate_request", "idempotency_key": uuid.uuid4().hex, "actor": actor,
                            "attrs": {"title": f"Ship v2 for {actor}", "repo": REPO, "pr": 7}})
    assert r.status_code == 201, r.text
    return r.json()["gate_id"]


def waiting(page):
    return page.split("<h2>Waiting on you</h2>")[1].split("</section>")[0]


def test_posture_and_gaps_come_from_the_controls_engine(server):
    run_sync_once(server.svc)
    page = client_for(server, "dev@acme.test").get("/").text
    results = evaluate(server.svc.ledger, "api", server.svc.controls)
    counts = Counter(r.status for r in results)
    label = re.search(r'aria-label="Controls for Payments API: ([^"]+)"', page).group(1)
    assert sorted(label.split(", ")) == sorted(f"{n} {st.replace('_', ' ')}" for st, n in counts.items())
    gaps = [r for r in results if r.status in ("failing", "stale")]
    assert gaps, counts  # the fake team has no SBOM, so at least one control fails
    gap_section = page.split("<h2>Gaps</h2>")[1]
    for r in results:
        assert (f"<code>{r.control}</code>" in gap_section) == (r in gaps), r.control
    every = sum(1 for p in server.svc.store.projects()
                for r in evaluate(server.svc.ledger, p["id"], server.svc.controls) if r.status in ("failing", "stale"))
    assert len(server.svc.store.projects()) > 1 and every > len(gaps)  # gaps are counted across the team
    assert f'<span class="num">{every}</span><span>control gaps' in page
    assert '<rect class="seg failing"' in page and 'href="/projects/api/controls"' in page
    svg = page.split('aria-label="Controls for Payments API: ')[1].split("</svg>")[0]
    rects = [(int(x), int(w)) for x, w in re.findall(r'x="(\d+)" y="0" width="(\d+)"', svg)]
    assert len(rects) == len(counts) > 1 and rects[0][0] == 0
    assert all(a[0] + a[1] == b[0] for a, b in zip(rects, rects[1:]))  # segments sit end to end
    assert sum(w for _, w in rects) == len(results) and f'viewBox="0 0 {len(results)} 1"' in page


def test_stale_controls_are_gaps_too(server, monkeypatch):
    import dataclasses

    from bpc.server import portal

    run_sync_once(server.svc)
    real = portal.evaluate
    sat = next(r for r in real(server.svc.ledger, "api", server.svc.controls) if r.status == "satisfied")

    def with_stale(ledger, project, controls=None, **kw):
        return [dataclasses.replace(r, status="stale") if r.control == sat.control and project == "api" else r
                for r in real(ledger, project, controls, **kw)]

    monkeypatch.setattr(portal, "evaluate", with_stale)
    gap_section = client_for(server, "dev@acme.test").get("/").text.split("<h2>Gaps</h2>")[1]
    assert f"<code>{sat.control}</code>" in gap_section and '<span class="badge stale">stale</span>' in gap_section


def test_gates_wait_on_people_who_may_decide_them_and_not_on_the_requester(server):
    gid = open_gate(server, "co@acme.test")
    assert f"/gates/{gid}" in waiting(client_for(server, "ao@acme.test").get("/").text)
    assert f"/gates/{gid}" not in waiting(client_for(server, "co@acme.test").get("/").text)  # asked for it
    assert f"/gates/{gid}" not in waiting(client_for(server, "dev@acme.test").get("/").text)  # role
    server.add_user("co2@acme.test", "compliance_officer")
    page = client_for(server, "co2@acme.test").get("/").text
    assert f"/gates/{gid}" in waiting(page) and '<span class="num">1</span><span>waiting on you' in page


def test_a_signature_gate_waits_only_on_authorised_officials(server):
    from .test_portal_cisa import prepare  # a compliance officer prepares a CISA draft, opening its gate

    prepare(server, client_for(server, "co@acme.test"))
    sig = server.svc.store.gates(status="open")
    assert len(sig) == 1
    server.add_user("co2@acme.test", "compliance_officer")
    assert f"/gates/{sig[0]['id']}" not in waiting(client_for(server, "co2@acme.test").get("/").text)
    assert f"/gates/{sig[0]['id']}" in waiting(client_for(server, "ao@acme.test").get("/").text)


def test_the_integrity_badge_reflects_the_newest_global_checkpoint(server, monkeypatch):
    c = client_for(server, "dev@acme.test")
    assert "no checkpoint yet" in c.get("/").text
    run_sync_once(server.svc)
    server.svc.ledger.checkpoint()
    first = max(x["size"] for x in server.svc.ledger.checkpoints() if x["kind"] == "global")
    open_gate(server, "dev@acme.test")
    server.svc.ledger.checkpoint()
    g = max((x for x in server.svc.ledger.checkpoints() if x["kind"] == "global"), key=lambda x: x["size"])
    assert g["size"] > first
    page = c.get("/").text
    assert f"checkpoint #{first} " not in page
    assert '<span class="badge satisfied">verified</span>' in page and f"checkpoint #{g['size']}" in page
    assert "no TSA timestamp" in page
    server.svc.store.add_timestamp(g["size"], g["root"], b"token", gen_time=g["ts"], tsa="https://tsa.test")
    assert "TSA timestamped" in c.get("/").text
    real = server.svc.ledger.checkpoints
    monkeypatch.setattr(server.svc.ledger, "checkpoints",
                        lambda: [{**x, "root": "00" * 32} if x["kind"] == "global" else x for x in real()])
    assert "signature does not verify" in c.get("/").text


def test_hostile_project_names_are_inert(server):
    server.svc.store.add_project("evil", "<script>alert(1)</script>", [])
    page = client_for(server, "dev@acme.test").get("/").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
