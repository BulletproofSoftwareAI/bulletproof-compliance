"""Files bpcd reads from beneath its data directory at run time are never read through a symbolic link.

The directory rule (test_data_dir_directories.py) keeps links out of the directories; these pin the
files in them: a blob or an issued document's file replaced by a link to someone's file is refused, not
exported or served, and the interactive init's resume probe never opens a store reached through a link.
"""

import os
import sqlite3

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.ledger import LedgerError
from bpc.docs.overview import issue_overview
from bpc.server.config import ServerConfig
from bpc.server.setup import interrupted_admin_exists

from .conftest import PUBLIC_URL

SECRET = b"someone else's secret, which bpcd must never export or serve\n"


@pytest.fixture
def victim(tmp_path):
    v = tmp_path / "victim.txt"
    v.write_bytes(SECRET)
    return v


def _swap_for_link(path, victim):
    path.chmod(0o600)
    path.unlink()
    path.symlink_to(victim)


def test_a_blob_replaced_by_a_link_is_never_exported(server, tmp_path, victim):
    r = server.post_record({"type": "evidence", "idempotency_key": "e1", "actor": "dev@acme.test",
                            "attrs": {"name": "junit"}, "payload_b64": "cGF5bG9hZA=="})
    assert r.status_code == 201, r.text
    ref = r.json()["record"]["payload_ref"]
    _swap_for_link(server.cfg.blob_dir / "api" / ref, victim)
    with pytest.raises(LedgerError, match=ref):
        export_bundle(server.svc.ledger, tmp_path / "bundle.tar", projects=["api"])
    assert not (tmp_path / "bundle.tar").exists() or SECRET not in (tmp_path / "bundle.tar").read_bytes()
    with pytest.raises(LedgerError, match=ref):
        server.svc.ledger.read_payload("api", r.json()["record"]["seq"])


def test_a_blob_gets_its_mode_through_its_descriptor(server, monkeypatch):
    """The read-only mode of a new blob is set on the descriptor it was written through, never by name
    (a name can be swapped for a link between the write and the chmod)."""
    def by_name(*_a, **_k):
        raise AssertionError("os.chmod by name")

    monkeypatch.setattr(os, "chmod", by_name)
    r = server.post_record({"type": "evidence", "idempotency_key": "e2", "actor": "dev@acme.test",
                            "attrs": {"name": "junit"}, "payload_b64": "cGF5bG9hZA=="})
    assert r.status_code == 201, r.text
    monkeypatch.undo()
    blob = server.cfg.blob_dir / "api" / r.json()["record"]["payload_ref"]
    assert oct(blob.stat().st_mode & 0o777) == "0o400"


def test_an_issued_document_file_replaced_by_a_link_is_never_served(server, victim):
    svc = server.svc
    assert server.post_record({"type": "evidence", "idempotency_key": "e3", "actor": "dev@acme.test",
                               "attrs": {"name": "junit"}}).status_code == 201
    svc.ledger.checkpoint()
    doc = issue_overview(svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=server.cfg.docs_dir, project="api",
                         org_name=server.cfg.org_name, controls=svc.controls)
    _swap_for_link(doc.files["md"], victim)
    api = server.client.get(f"/v1/projects/api/documents/{doc.doc_id}/markdown",
                            headers={"Authorization": f"Bearer {server.token}"})
    assert api.status_code == 410 and SECRET not in api.content
    server.login("co@acme.test")
    portal = server.client.get(f"/projects/api/documents/{doc.doc_id}/files/md")
    assert portal.status_code == 410 and SECRET not in portal.content


def test_the_resume_probe_never_opens_a_store_reached_through_a_link(tmp_path):
    victim = tmp_path / "victim.sqlite"
    con = sqlite3.connect(victim)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE users (email TEXT, disabled_ts TEXT)")
    con.execute("INSERT INTO users VALUES ('admin@acme.test', NULL)")
    con.commit()
    con.close()
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    (d / "server.sqlite").symlink_to(victim)
    before = sorted(p.name for p in tmp_path.iterdir())
    cfg = ServerConfig(data_dir=d, origin="x.test/acme", org_name="Acme", public_url=PUBLIC_URL)
    assert interrupted_admin_exists(cfg, "admin@acme.test") is False
    assert sorted(p.name for p in tmp_path.iterdir()) == before  # no victim.sqlite-shm or -wal created
