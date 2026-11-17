"""`/readyz`: a health light that reads the ledger, not just a port that answers.

`/healthz` stays as it is (ok and origin only). `/readyz` reads the ledger's metadata and its newest
global checkpoint, checks that checkpoint's signature, and answers 503 when any of that fails. Like
`/healthz` it takes no credential, so it says nothing about the projects on the server.
"""

import sqlite3

from .test_api import body


def test_readyz_reads_the_ledger_and_checks_the_newest_checkpoint(server):
    r = server.client.get("/readyz")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and r.json()["origin"] == server.cfg.origin
    assert r.json()["ledger"] == "readable"
    assert r.json()["checkpoint"] is None  # nothing signed yet
    assert server.post_record(body()).status_code == 201
    server.svc.ledger.checkpoint()
    r = server.client.get("/readyz")
    assert r.status_code == 200
    assert r.json()["checkpoint"] == {"size": 1, "signature": "valid"}


def test_readyz_names_no_project(server):
    assert server.post_record(body()).status_code == 201
    assert server.post_record(body(), token=server.other_token, project="web").status_code == 201
    server.svc.ledger.checkpoint()
    text = server.client.get("/readyz").text
    for project in ("api", "web", "Payments API"):
        assert f'"{project}"' not in text and f"project/{project}" not in text


def test_readyz_is_503_when_the_ledger_cannot_be_read(server):
    from bpc.core.ledger import Ledger

    svc = server.svc
    closed = Ledger(server.cfg.ledger_db, server.cfg.blob_dir, signer=svc.signer, origin=server.cfg.origin)
    closed.close()
    real, svc.ledger = svc.ledger, closed  # the server's ledger connection is gone
    try:
        r = server.client.get("/readyz")
        assert r.status_code == 503
        assert r.json() == {"ok": False, "ledger": "unreadable"}
        assert server.client.get("/healthz").status_code == 200  # the port check alone says all is well
    finally:
        svc.ledger = real


def test_readyz_is_503_when_the_ledger_fails_while_the_signature_is_checked(server, monkeypatch):
    from bpc.server import app as app_module

    assert server.post_record(body()).status_code == 201
    server.svc.ledger.checkpoint()

    def unreadable(*_a, **_k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(app_module, "checkpoint_signature_ok", unreadable)
    r = server.client.get("/readyz")
    assert r.status_code == 503
    assert r.json() == {"ok": False, "ledger": "unreadable"}


def test_readyz_is_503_when_the_newest_checkpoint_does_not_verify(server):
    assert server.post_record(body()).status_code == 201
    server.svc.ledger.checkpoint()
    con = sqlite3.connect(server.cfg.ledger_db)  # someone with write access to the file
    con.execute("DROP TRIGGER IF EXISTS checkpoints_no_update")
    con.execute("UPDATE checkpoints SET root = ? WHERE kind = 'global'", ("00" * 32,))
    con.commit()
    con.close()
    r = server.client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["ledger"] == "readable" and r.json()["checkpoint"]["signature"] == "invalid"
