"""What open_services and the commands do when files of an existing ledger are gone or are no database,
and that both databases are closed when the server stops or the ledger is refused."""

import logging
import shutil
import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from bpc.core.ledger import LedgerError
from bpc.server.app import create_app, open_services
from bpc.server.auth import new_totp_secret
from bpc.server.cli import init_server, main
from bpc.server.config import ServerConfig


@pytest.fixture
def cfg(tmp_path):
    c = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                     tsa_url="")
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    return c


def add_record(cfg, type_="evidence", attrs=None):
    svc = open_services(cfg)
    svc.ledger.append("api", type=type_, actor_kind="agent", assurance="declared",
                      idempotency_key=uuid.uuid4().hex, payload=b"junit xml", attrs=attrs or {})
    svc.close()


def is_closed(con: sqlite3.Connection) -> bool:
    try:
        con.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_a_lost_signing_key_is_refused_and_not_replaced(cfg, capsys):
    add_record(cfg)
    cfg.ledger_key.unlink()
    with pytest.raises(LedgerError, match="signing key .* is missing.*no new key was created"):
        open_services(cfg)
    assert main(["--data-dir", str(cfg.data_dir), "hold", "list"]) == 1
    assert "is missing" in capsys.readouterr().err
    assert not cfg.ledger_key.exists()


def test_a_first_start_still_creates_the_signing_key(cfg):
    cfg.ledger_key.unlink()  # no ledger yet: init does not create one
    assert not cfg.ledger_db.exists()
    open_services(cfg).close()
    assert cfg.ledger_key.exists()


def test_a_lost_evidence_directory_is_reported(cfg, caplog):
    with caplog.at_level(logging.WARNING, logger="bpcd"):
        add_record(cfg)  # the first start creates it: nothing is lost
        assert not caplog.records
        shutil.rmtree(cfg.blob_dir)
        open_services(cfg).close()
    assert [r.getMessage() for r in caplog.records if str(cfg.blob_dir) in r.getMessage()]


def test_a_lost_documents_directory_is_reported_only_when_a_document_was_issued(cfg, caplog):
    add_record(cfg)
    with caplog.at_level(logging.WARNING, logger="bpcd"):
        open_services(cfg).close()
        assert not caplog.records
        add_record(cfg, "document.issued", {"doc_type": "ssdf", "doc_id": "v1"})
        caplog.clear()
        open_services(cfg).close()
    assert [r.getMessage() for r in caplog.records if str(cfg.docs_dir) in r.getMessage()]


@pytest.mark.parametrize("which", ["ledger_db", "store_db"])
def test_a_file_that_is_no_database_gives_a_short_message(cfg, capsys, which):
    add_record(cfg)
    path = getattr(cfg, which)
    for suffix in ("-wal", "-shm"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)
    path.write_bytes(b"this is not a database\n" * 200)
    before = path.read_bytes()
    assert main(["--data-dir", str(cfg.data_dir), "hold", "list"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("bpcd: ") and "damaged or not an SQLite file" in err and "from a backup" in err
    assert path.read_bytes() == before


def test_the_store_is_closed_when_the_ledger_is_refused(cfg, monkeypatch):
    from bpc.server import app

    add_record(cfg)
    opened = []

    class Recorded(app.Store):
        def __init__(self, path):
            super().__init__(path)
            opened.append(self)

    monkeypatch.setattr(app, "Store", Recorded)
    cfg.ledger_db.unlink()
    with pytest.raises(LedgerError):
        open_services(cfg)
    assert len(opened) == 1 and is_closed(opened[0]._con)


def test_both_databases_are_closed_when_the_server_stops(cfg):
    app = create_app(cfg, run_jobs=False)
    with TestClient(app):
        svc = app.state.svc
        assert not is_closed(svc.store._con)
    assert is_closed(svc.ledger._con) and is_closed(svc.store._con)
