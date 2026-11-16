"""bpcd gives every file and directory it creates its mode itself, whatever the umask of the process that runs
it (docs/data-directory-file-operations.md, the Mode column).

The second barrier behind the owner-only data directory: server.sqlite holds password hashes and raw TOTP
seeds, so both databases and every -wal, -shm and -journal beside them are created 0600. SQLite creates a
sidecar with the mode of its database file, at any time and from any connection, so a database bpcd
creates 0600 keeps sidecars 0600 even when one is recreated while bpcd serves. The tests run under umask 000
(nothing masked: what bpcd asks for is what it gets) and 022 (the usual default).
"""

import base64
import contextlib
import os
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bpc.core.signing import ensure_directory
from bpc.server.app import create_app
from bpc.server.cli import main
from bpc.server.config import ServerConfig
from bpc.server.store import Store

PASSWORD = "a long admin password"
UMASKS = [0o000, 0o022]
SIDECARS = ("-wal", "-shm", "-journal")


@contextlib.contextmanager
def umask(mask: int):  # type: ignore[no-untyped-def]
    old = os.umask(mask)
    try:
        yield
    finally:
        os.umask(old)


def mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def database_files(d: Path) -> dict[str, int]:
    """Every database file and sidecar in the data directory, with its mode."""
    return {p.name: mode(p) for p in sorted(d.iterdir())
            if p.name.endswith(".sqlite") or any(p.name.endswith(".sqlite" + s) for s in SIDECARS)}


@pytest.fixture
def secrets_dir(tmp_path):
    s = tmp_path / "secrets"
    s.mkdir(mode=0o700)
    pw, totp = s / "pw", s / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    return s


def init(d: Path, s: Path) -> int:
    return main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(s / "pw"),
                 "--totp-secret-file", str(s / "totp"), "--no-timestamping"])


INIT_UNDER_UMASK = "import os, sys; os.umask(int(sys.argv[1])); from bpc.server.cli import main; sys.exit(main(sys.argv[2:]))"


def init_in_a_process(d: Path, s: Path, mask: int) -> int:
    """init in its own process under `mask`: when it exits, nothing holds the store open."""
    env = {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}
    proc = subprocess.run([sys.executable, "-c", INIT_UNDER_UMASK, str(mask), "--data-dir", str(d), "init",
                           "--origin", "x.test/acme", "--org", "Acme", "--public-url", "https://x.test",
                           "--admin-email", "admin@acme.test", "--admin-password-file", str(s / "pw"),
                           "--totp-secret-file", str(s / "totp"), "--no-timestamping"],
                          capture_output=True, text=True, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return proc.returncode


def quiet(cfg: ServerConfig) -> ServerConfig:
    """No background jobs and no network while the app runs."""
    import json

    path = cfg.data_dir / "bpcd.json"
    body = json.loads(path.read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)
    path.write_text(json.dumps(body))
    return ServerConfig.load(cfg.data_dir)


@pytest.mark.parametrize("mask", UMASKS, ids=[f"umask {m:03o}" for m in UMASKS])
def test_a_fresh_init_creates_private_store_files_and_an_owner_only_keys_directory(tmp_path, secrets_dir, mask):
    d = tmp_path / "d"
    with umask(mask):
        assert init(d, secrets_dir) == 0
    assert mode(d) == 0o700
    assert mode(d / "keys") == 0o700
    assert {p.name: mode(p) for p in (d / "keys").iterdir()} == {
        "ledger-ed25519.pem": 0o600, "seal-p256.pem": 0o600, "seal.crt": 0o644}
    assert mode(d / "bpcd.init.json") == 0o600 and mode(d / "bpcd.lock") == 0o600
    assert mode(d / "bpcd.json") == 0o644  # settings, no secrets (config.py)
    files = database_files(d)
    assert "server.sqlite" in files, files
    assert files == {name: 0o600 for name in files}, files


@pytest.mark.parametrize("mask", UMASKS, ids=[f"umask {m:03o}" for m in UMASKS])
def test_serve_creates_and_recreates_private_database_sidecars(tmp_path, secrets_dir, mask):
    """Serve opens the store (SQLite creates its -wal and -shm when none are there) and creates the ledger
    and its sidecars. Every one is 0600 while bpcd serves, also after writes through the app."""
    d = tmp_path / "d"
    with umask(mask):
        assert init_in_a_process(d, secrets_dir, mask) == 0
        cfg = quiet(ServerConfig.load(d))
        for sidecar in ("server.sqlite-wal", "server.sqlite-shm"):  # as after a clean stop: serve recreates them
            (d / sidecar).unlink(missing_ok=True)  # no process has the database open
        with TestClient(create_app(cfg)) as client:
            svc = client.app.state.svc
            svc.store.add_project("acme", "Acme")
            svc.ledger.append("acme", type="log", actor_kind="system", assurance="system", payload=b"evidence",
                              idempotency_key="k1")
            files = database_files(d)
            for name in ("server.sqlite", "server.sqlite-wal", "server.sqlite-shm", "ledger.sqlite",
                         "ledger.sqlite-wal", "ledger.sqlite-shm"):
                assert files.get(name) == 0o600, files
            assert files == {name: 0o600 for name in files}, files


@pytest.mark.parametrize("mask", UMASKS, ids=[f"umask {m:03o}" for m in UMASKS])
def test_a_sidecar_any_connection_recreates_is_private(tmp_path, mask):
    """Every connection that opens a database with no -wal recreates it (and the -shm): bpcd's next start,
    a later bpcd command, or the unattended rerun. The database bpcd created 0600 gives them its mode."""
    path = tmp_path / "server.sqlite"
    with umask(mask):
        for n in range(3):
            store = Store(path)
            store.add_project(f"p{n}", "P")
            assert database_files(tmp_path) == {"server.sqlite": 0o600, "server.sqlite-shm": 0o600,
                                                "server.sqlite-wal": 0o600}
            store._con.close()
            assert not (tmp_path / "server.sqlite-wal").exists()  # recreated by the next connection


def test_an_existing_database_keeps_its_mode_and_is_accepted(tmp_path, secrets_dir, monkeypatch):
    """An install from before keeps its 0644 databases: the 0700 data directory protects them, and neither
    --check nor serve refuses them (or changes them)."""
    import uvicorn

    d = tmp_path / "d"
    assert init(d, secrets_dir) == 0
    quiet(ServerConfig.load(d))
    os.chmod(d / "server.sqlite", 0o644)
    assert main(["--data-dir", str(d), "init", "--check"]) == 0

    def run(app, **_kw):
        with TestClient(app):
            assert mode(d / "server.sqlite-wal") == 0o644  # SQLite copies the database's mode

    monkeypatch.setattr(uvicorn, "run", run)
    assert main(["--data-dir", str(d), "serve"]) == 0
    assert mode(d / "server.sqlite") == 0o644


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o277], ids=["umask 000", "umask 022", "umask 277"])
def test_a_directory_bpcd_creates_gets_exactly_its_mode(tmp_path, mask):
    """os.mkdir applies the umask; bpcd sets the mode it asked for, so a umask that took the owner's write
    bit (277) does not leave a directory bpcd cannot write, and none is ever wider than asked."""
    with umask(mask):
        assert mode(ensure_directory(tmp_path / "k", mode=0o700)) == 0o700


@pytest.mark.parametrize("mask", UMASKS, ids=[f"umask {m:03o}" for m in UMASKS])
def test_blobs_documents_and_their_directories_are_owner_only(tmp_path, secrets_dir, mask):
    from bpc.docs.overview import issue_overview

    d = tmp_path / "d"
    with umask(mask):
        assert init(d, secrets_dir) == 0
        cfg = quiet(ServerConfig.load(d))
        with TestClient(create_app(cfg)) as client:
            svc = client.app.state.svc
            svc.store.add_project("acme", "Acme")
            svc.ledger.append("acme", type="log", actor_kind="system", assurance="system", payload=b"evidence",
                              idempotency_key="k1")
            doc = issue_overview(svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=cfg.docs_dir,
                                 project="acme", org_name="Acme")
    assert mode(cfg.blob_dir) == 0o700 and mode(cfg.blob_dir / "acme") == 0o700
    blobs = list((cfg.blob_dir / "acme").iterdir())
    assert blobs and {mode(b) for b in blobs} == {0o400}
    levels = [cfg.docs_dir, *[p for p in Path(doc.directory).parents if cfg.docs_dir in p.parents],
              Path(doc.directory)]
    assert len(levels) == 4 and {mode(p) for p in levels} == {0o700}, [(str(p), oct(mode(p))) for p in levels]
    files = list(Path(doc.directory).iterdir())
    assert files and {mode(f) for f in files} == {0o400}


@pytest.mark.parametrize("mask", UMASKS, ids=[f"umask {m:03o}" for m in UMASKS])
def test_exports_bpcd_writes_where_it_is_told_are_private(tmp_path, secrets_dir, capsys, mask):
    """An auditor bundle holds payloads and documents, a population lists records: 0600 files (and 0700
    directories it creates), whatever the umask. The operator shares them deliberately."""
    from bpc.controls.engine import default_controls

    d = tmp_path / "d"
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    with umask(mask):
        assert init(d, secrets_dir) == 0
        quiet(ServerConfig.load(d))
        assert main(["--data-dir", str(d), "project", "add", "acme", "--name", "Acme"]) == 0
        tar = out / "bundle.tar"
        assert main(["--data-dir", str(d), "export", str(tar)]) == 0
        tree = out / "bundle"
        assert main(["--data-dir", str(d), "export", str(tree)]) == 0
        population = out / "population.json"
        control = default_controls().controls[0].id
        assert main(["--data-dir", str(d), "population", "acme", control, "--from", "2020-01-01T00:00:00.000000Z",
                     "--to", "2099-01-01T00:00:00.000000Z", "--out", str(population)]) == 0
    capsys.readouterr()
    assert mode(tar) == 0o600
    with tarfile.open(tar) as t:
        assert t.getnames()
    assert mode(population) == 0o600
    entries = [tree, *tree.rglob("*")]
    assert {mode(p) for p in entries if p.is_dir()} == {0o700}
    assert {mode(p) for p in entries if p.is_file()} == {0o600}
