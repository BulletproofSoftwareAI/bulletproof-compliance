"""Ingest tokens handed over as files, and a project added by a setup that may run again.

A container platform mints the token into a 0600 file (`bpcd token generate`), gives the file to the
clients that send evidence, and registers it for a project (`bpcd token register`). bpcd keeps only
the token's hash, as it does for tokens it mints itself. Every step may run again after a restart.
"""

import base64
import os
import re
import stat
import uuid

import pytest
from fastapi.testclient import TestClient

from bpc.server.app import create_app
from bpc.server.auth import hash_token
from bpc.server.cli import main
from bpc.server.config import ServerConfig
from bpc.server.store import Store

TOKEN_RE = re.compile(r"bpci_[A-Za-z0-9_-]{43}")


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("BPCD_DATA_DIR", raising=False)
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "pw").write_text("a long admin password")
    (secrets_dir / "totp").write_text(base64.b32encode(os.urandom(20)).decode())
    for name in ("pw", "totp"):
        os.chmod(secrets_dir / name, 0o600)
    d = tmp_path / "d"
    assert main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file", str(secrets_dir / "pw"),
                 "--totp-secret-file", str(secrets_dir / "totp")]) == 0
    return d


def generate(path, *extra):
    return main(["token", "generate", "--out", str(path), *extra])


def test_generate_writes_one_token_to_a_new_0600_file_and_prints_none(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("BPCD_DATA_DIR", raising=False)
    out = tmp_path / "ingest-token"
    assert generate(out) == 0  # needs no data directory: the platform may mint before bpcd is set up
    token = out.read_text()
    assert TOKEN_RE.fullmatch(token)
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    printed = capsys.readouterr()
    assert token not in printed.out + printed.err and str(out) in printed.out
    other = tmp_path / "second"
    assert generate(other) == 0 and other.read_text() != token


def test_generate_never_overwrites_and_if_missing_keeps_a_good_token(tmp_path, capsys):
    out = tmp_path / "ingest-token"
    assert generate(out) == 0
    token = out.read_text()
    assert generate(out) == 1
    assert "exists" in capsys.readouterr().err and out.read_text() == token
    assert generate(out, "--if-missing") == 0 and out.read_text() == token
    out.write_text("bpci_tooshort")
    capsys.readouterr()
    assert generate(out, "--if-missing") == 1
    err = capsys.readouterr().err
    assert str(out) in err and "bpci_tooshort" not in err


def test_register_stores_only_the_hash_and_the_token_then_works(data_dir, tmp_path, capsys):
    d = str(data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API"]) == 0
    f = tmp_path / "ingest-token"
    assert generate(f) == 0
    token = f.read_text()
    capsys.readouterr()
    assert main(["--data-dir", d, "token", "register", "api", "--label", "stack", "--token-file", str(f)]) == 0
    printed = capsys.readouterr()
    assert token not in printed.out + printed.err
    cfg = ServerConfig.load(data_dir)
    raw = b"".join(p.read_bytes() for p in data_dir.glob("server.sqlite*"))
    assert token.encode() not in raw and hash_token(token).encode() in raw
    assert Store(cfg.store_db).project_for_ingest_token(token) == "api"
    app = create_app(cfg, run_jobs=False)
    with TestClient(app, base_url="https://x.test") as client:
        r = client.post("/v1/projects/api/records", headers={"Authorization": f"Bearer {token}"},
                        json={"type": "log", "idempotency_key": uuid.uuid4().hex, "attrs": {"message": "hi"}})
        assert r.status_code == 201, r.text
        assert r.json()["record"]["assurance"] == "declared"


def test_register_is_idempotent_but_never_moves_or_revives_a_token(data_dir, tmp_path, capsys):
    d = str(data_dir)
    for project in ("api", "web"):
        assert main(["--data-dir", d, "project", "add", project, "--name", project]) == 0
    f = tmp_path / "t"
    assert generate(f) == 0
    register = ["--data-dir", d, "token", "register", "api", "--label", "stack", "--token-file", str(f)]
    assert main(register) == 0
    assert main(register) == 0  # a restart registers it again: nothing changes
    store = Store(ServerConfig.load(data_dir).store_db)
    assert store._q("SELECT COUNT(*) AS n FROM ingest_tokens")[0]["n"] == 1
    capsys.readouterr()
    assert main(["--data-dir", d, "token", "register", "web", "--label", "x", "--token-file", str(f)]) == 1
    assert "another project" in capsys.readouterr().err
    assert store.project_for_ingest_token(f.read_text()) == "api"
    store.revoke_ingest_token(f.read_text())
    assert main(register) == 1
    assert "revoked" in capsys.readouterr().err
    assert store.project_for_ingest_token(f.read_text()) is None
    assert main(["--data-dir", d, "token", "register", "nope", "--label", "x", "--token-file", str(f)]) == 1


@pytest.mark.parametrize("content", [
    "bpci_" + "A" * 42,                 # one character short
    "bpci_" + "A" * 44,
    "bpcx_" + "A" * 43,                 # another prefix
    "bpci_" + "A" * 42 + "+",           # not base64url
    "  bpci_" + "A" * 43,
    "bpci_" + "A" * 43 + "\nbpci_" + "B" * 43,
    "",
])
def test_a_token_of_the_wrong_format_is_refused_naming_the_file_never_the_value(data_dir, tmp_path, capsys,
                                                                                 content):
    d = str(data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API"]) == 0
    f = tmp_path / "t"
    f.write_text(content)
    os.chmod(f, 0o600)
    capsys.readouterr()
    assert main(["--data-dir", d, "token", "register", "api", "--label", "x", "--token-file", str(f)]) == 1
    err = capsys.readouterr().err
    assert str(f) in err
    if content.strip():
        assert content.strip().split()[0] not in err
    assert Store(ServerConfig.load(data_dir).store_db)._q("SELECT COUNT(*) AS n FROM ingest_tokens")[0]["n"] == 0


def test_the_token_file_may_end_with_one_newline(data_dir, tmp_path):
    d = str(data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API"]) == 0
    token = "bpci_" + "Ab1-_" * 8 + "xyz"
    f = tmp_path / "t"
    f.write_text(token + "\n")
    os.chmod(f, 0o440)  # the stack's convention: owned by another uid, readable through a group
    assert main(["--data-dir", d, "token", "register", "api", "--label", "x", "--token-file", str(f)]) == 0
    assert Store(ServerConfig.load(data_dir).store_db).project_for_ingest_token(token) == "api"


def test_project_add_exist_ok_accepts_the_same_project_and_names_what_differs(data_dir, capsys):
    d = str(data_dir)
    add = ["--data-dir", d, "project", "add", "default", "--name", "Default project", "--repo", "acme/api"]
    assert main([*add, "--exist-ok"]) == 0
    assert main([*add, "--exist-ok"]) == 0
    assert main(add) == 1  # without the flag a duplicate is still an error
    capsys.readouterr()
    assert main(["--data-dir", d, "project", "add", "default", "--name", "Other", "--exist-ok"]) == 1
    err = capsys.readouterr().err
    assert "name" in err and "repos" in err
    assert Store(ServerConfig.load(data_dir).store_db).project("default")["name"] == "Default project"


def test_the_whole_unattended_project_setup_can_run_again_and_again(data_dir, tmp_path):
    """Owner decision B, option 1: one default project whose ingest token comes from a file."""
    d = str(data_dir)
    f = tmp_path / "ingest-token"
    steps = [
        ["--data-dir", d, "project", "add", "default", "--name", "Default project", "--exist-ok"],
        ["token", "generate", "--out", str(f), "--if-missing"],
        ["--data-dir", d, "token", "register", "default", "--label", "stack", "--token-file", str(f)],
    ]
    for _ in range(2):
        for step in steps:
            assert main(step) == 0, step
    assert Store(ServerConfig.load(data_dir).store_db).project_for_ingest_token(f.read_text()) == "default"
