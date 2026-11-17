"""Timestamping off, for a server with no internet.

`tsa_url: ""` in bpcd.json already meant no RFC 3161 timestamps. A setup without a terminal now says
so with `bpcd init --no-timestamping`, the checkpoint job then makes no outbound attempt and logs
nothing, and `/readyz` reports `"timestamping": "off"`. Without the flag the default is unchanged.
"""

import base64
import logging
import os
import socket

import pytest
from fastapi.testclient import TestClient

from bpc.server import app as app_module
from bpc.server.app import checkpoint_job, create_app, open_services
from bpc.server.cli import main
from bpc.server.config import ServerConfig

from ..fake_tsa import FakeTsa

DEFAULT_TSA = ServerConfig.__dataclass_fields__["tsa_url"].default


@pytest.fixture
def init_cmd(tmp_path, monkeypatch):
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    (tmp_path / "pw").write_text("a long admin password")
    (tmp_path / "totp").write_text(base64.b32encode(os.urandom(20)).decode())
    for name in ("pw", "totp"):
        os.chmod(tmp_path / name, 0o600)
    d = tmp_path / "d"

    def run(*extra):
        return main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                     "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file",
                     str(tmp_path / "pw"), "--totp-secret-file", str(tmp_path / "totp"), *extra])

    run.data_dir = d
    return run


def test_no_timestamping_is_written_to_bpcd_json_and_the_default_is_unchanged(init_cmd, tmp_path):
    assert init_cmd("--no-timestamping") == 0
    assert ServerConfig.load(init_cmd.data_dir).tsa_url == ""
    assert DEFAULT_TSA.startswith("https://")
    other = tmp_path / "other"
    assert main(["--data-dir", str(other), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file", str(tmp_path / "pw"),
                 "--totp-secret-file", str(tmp_path / "totp")]) == 0
    assert ServerConfig.load(other).tsa_url == DEFAULT_TSA


def test_a_rerun_compares_timestamping_only_when_the_flag_is_given(init_cmd, capsys):
    assert init_cmd() == 0  # timestamping on (the default)
    assert init_cmd() == 0
    capsys.readouterr()
    assert init_cmd("--no-timestamping") == 1
    assert "tsa_url" in capsys.readouterr().err
    assert ServerConfig.load(init_cmd.data_dir).tsa_url == DEFAULT_TSA


def test_with_timestamping_off_the_checkpoint_job_makes_no_outbound_attempt_and_logs_nothing(
        init_cmd, monkeypatch, caplog):
    assert init_cmd("--no-timestamping") == 0
    cfg = ServerConfig.load(init_cmd.data_dir)
    attempts = []

    def no_network(*args, **kwargs):
        attempts.append(args)
        raise OSError("no network in this test")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(app_module, "http_stamper", lambda *a, **k: attempts.append(("stamper", a)))
    svc = open_services(cfg)
    try:
        assert svc.tsa_stamper is None
        svc.ledger.append("api", type="log", actor=None, actor_kind="agent", assurance="declared",
                          idempotency_key="k1", classification="internal", payload=None, client_ts=None,
                          attrs={"message": "m"})
        with caplog.at_level(logging.DEBUG):
            checkpoint_job(svc)
            checkpoint_job(svc)
        assert any(c["kind"] == "global" for c in svc.ledger.checkpoints())
        assert svc.store.timestamps() == {}
    finally:
        svc.ledger.close()
    assert attempts == []
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_readyz_says_whether_timestamping_is_on(init_cmd):
    assert init_cmd("--no-timestamping") == 0
    cfg = ServerConfig.load(init_cmd.data_dir)
    with TestClient(create_app(cfg, run_jobs=False), base_url="https://x.test") as client:
        r = client.get("/readyz")
        assert r.status_code == 200 and r.json()["timestamping"] == "off"
    with TestClient(create_app(cfg, tsa_stamper=FakeTsa(), run_jobs=False), base_url="https://x.test") as client:
        assert client.get("/readyz").json()["timestamping"] == "on"
