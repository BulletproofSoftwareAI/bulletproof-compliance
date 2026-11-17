"""Every directory bpcd creates or uses beneath its data directory is a real directory of bpcd's user that
only that user can write, checked without following a link, in init, `init --check` and serve alike.

Each directory gets a symbolic link to a victim directory outside the data directory (holding a copy of
what the real one held, so the files beneath it would otherwise pass their own checks). The command must
refuse naming the directory, and nothing may be created, changed or removed in the victim. The data
directory itself may be a link the operator set up: it is resolved once, and the target is the root.
"""

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from bpc.server import setup
from bpc.server.cli import main
from bpc.server.config import ServerConfig

PASSWORD = "a long admin password"
TOP = ["keys", "blobs", "documents"]  # what a fresh init can find planted
DIRECTORIES = TOP + ["blobs/acme", "documents/acme"]


def _env():
    return {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}


@pytest.fixture
def files(tmp_path):
    s = tmp_path / "secrets"
    s.mkdir()
    pw, totp = s / "pw", s / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    return pw, totp


def init_args(d, pw, totp):
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp), "--no-timestamping"]


def finished(tmp_path, pw, totp, name="d") -> Path:
    d = tmp_path / name
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *init_args(d, pw, totp)], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    config = d / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)  # no jobs, no network
    config.write_text(json.dumps(body))
    return d


def serve(d, monkeypatch) -> int:
    """`bpcd serve` up to the point where it would listen: create_app and the app's startup run."""
    def run(app, **_kw):
        with TestClient(app):
            pass

    monkeypatch.setattr(uvicorn, "run", run)
    return main(["--data-dir", str(d), "serve"])


@pytest.fixture
def victim(tmp_path):
    v = tmp_path / "victim"
    v.mkdir(mode=0o700)
    (v / "keep.txt").write_bytes(b"someone else's file, which bpcd must never touch\n")
    (v / "sub").mkdir()
    for p in (v / "keep.txt", v / "sub", v):
        os.utime(p, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    return v


def snapshot(victim: Path) -> dict[str, tuple[int, int, int]]:
    """Every entry in the victim (the victim itself included), never following a link: a created, changed
    or removed entry changes this (the directory's own mtime moves when an entry is added or removed)."""
    def entry(p: Path) -> tuple[int, int, int]:
        st = p.lstat()
        return st.st_mode, st.st_size, st.st_mtime_ns

    return {".": entry(victim), **{str(p.relative_to(victim)): entry(p) for p in sorted(victim.rglob("*"))}}


def plant(d: Path, name: str, victim: Path) -> None:
    """Replace d/name with a link to the victim, which gets a copy of what d/name held."""
    entry = d / name
    entry.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if entry.is_dir() and not entry.is_symlink():
        for child in entry.iterdir():
            shutil.move(str(child), str(victim / child.name))
        entry.rmdir()
    for p in (victim, *victim.rglob("*")):
        os.utime(p, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000), follow_symlinks=False)
    entry.symlink_to(victim, target_is_directory=True)


# ── a planted link at each directory ────────────────────────────────────────


@pytest.mark.parametrize("name", TOP)
def test_a_fresh_init_refuses_a_planted_directory_link(tmp_path, files, victim, capsys, name):
    pw, totp = files
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    plant(d, name, victim)
    before = snapshot(victim)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert name in capsys.readouterr().err
    assert snapshot(victim) == before


def test_a_resumed_init_refuses_a_keys_directory_that_became_a_link(tmp_path, files, victim, capsys, monkeypatch):
    """A setup interrupted after the ledger-key step, whose keys/ was then replaced by a link to a directory
    holding the same key: the rerun must not write the seal (or anything) through the link."""
    pw, totp = files
    d = tmp_path / "d"
    with monkeypatch.context() as m:
        m.setattr(setup, "INIT_STEPS", setup.INIT_STEPS[:2])  # settings and ledger key, then "killed"
        assert main(init_args(d, pw, totp)) == 0
    assert (d / "keys" / "ledger-ed25519.pem").is_file() and not (d / "bpcd.json").exists()
    plant(d, "keys", victim)
    before = snapshot(victim)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert "keys" in capsys.readouterr().err
    assert snapshot(victim) == before
    assert not (d / "bpcd.json").exists()


@pytest.mark.parametrize("name", DIRECTORIES)
def test_check_and_serve_refuse_a_planted_directory_link(tmp_path, files, victim, capsys, monkeypatch, name):
    pw, totp = files
    d = finished(tmp_path, pw, totp)
    plant(d, name, victim)
    before = snapshot(victim)
    capsys.readouterr()
    check_code = main(["--data-dir", str(d), "init", "--check"])
    out = capsys.readouterr().out
    assert snapshot(victim) == before, "--check touched the victim"
    serve_code = serve(d, monkeypatch)
    err = capsys.readouterr().err
    assert snapshot(victim) == before, "serve touched the victim"
    assert (check_code, serve_code) == (1, 1), (out, err)
    assert str(d / name) in out and str(d / name) in err


@pytest.mark.parametrize("name", ["data directory", *TOP])
def test_check_and_serve_refuse_a_directory_others_can_write(tmp_path, files, capsys, monkeypatch, name):
    pw, totp = files
    d = finished(tmp_path, pw, totp)
    path = d if name == "data directory" else d / name
    path.mkdir(mode=0o700, exist_ok=True)
    os.chmod(path, 0o770)
    capsys.readouterr()
    check_code = main(["--data-dir", str(d), "init", "--check"])
    out = capsys.readouterr().out
    serve_code = serve(d, monkeypatch)
    err = capsys.readouterr().err
    assert (check_code, serve_code) == (1, 1), (out, err)
    assert str(path) in out and str(path) in err and "0o770" in err


# ── the data directory itself: owner only ────────────────────────────────────

# The data directory holds server.sqlite (password hashes, raw TOTP seeds) and the keys. A group or other
# bit on it, even read or traverse only, lets another local user reach a database file SQLite created
# 0644 (an install from before the files were created 0600). Refused by the one check every command runs.
ROOT_MODES_REFUSED = [0o750, 0o755, 0o710, 0o701, 0o704, 0o740]


@pytest.mark.parametrize("mode", ROOT_MODES_REFUSED, ids=[oct(m) for m in ROOT_MODES_REFUSED])
def test_every_command_refuses_a_data_directory_group_or_others_can_enter(finished_copy, capsys, monkeypatch,
                                                                         mode):
    d = finished_copy
    os.chmod(d, mode)
    fix = f"chmod 700 {d}"
    capsys.readouterr()
    check_code = main(["--data-dir", str(d), "init", "--check"])
    out = capsys.readouterr().out
    serve_code = serve(d, monkeypatch)
    serve_err = capsys.readouterr().err
    project_code = main(["--data-dir", str(d), "project", "add", "web", "--name", "Web"])
    project_err = capsys.readouterr().err
    assert (check_code, serve_code, project_code) == (1, 1, 1), (out, serve_err, project_err)
    for said in (out, serve_err, project_err):
        assert fix in said and oct(mode) in said, said
    assert stat.S_IMODE(os.stat(d).st_mode) == mode  # nothing but init changes the mode


def test_the_rule_applies_to_the_target_of_the_operators_link(tmp_path, files, capsys, monkeypatch):
    pw, totp = files
    real = finished(tmp_path, pw, totp, name="real")
    link = tmp_path / "data"
    link.symlink_to(real, target_is_directory=True)
    os.chmod(real, 0o755)
    capsys.readouterr()
    check_code = main(["--data-dir", str(link), "init", "--check"])
    out = capsys.readouterr().out
    serve_code = serve(link, monkeypatch)
    err = capsys.readouterr().err
    assert (check_code, serve_code) == (1, 1), (out, err)
    assert f"chmod 700 {real.resolve()}" in out and f"chmod 700 {real.resolve()}" in err
    os.chmod(real, 0o700)
    assert main(["--data-dir", str(link), "init", "--check"]) == 0
    assert serve(link, monkeypatch) == 0


def test_an_owner_only_data_directory_passes(finished_copy, monkeypatch):
    os.chmod(finished_copy, 0o700)
    assert main(["--data-dir", str(finished_copy), "init", "--check"]) == 0
    assert serve(finished_copy, monkeypatch) == 0


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o711])
def test_init_makes_the_data_directory_it_sets_up_owner_only(tmp_path, files, mode):
    """init is the one command that sets the data directory's mode: an empty directory the operator made
    (mkdir under umask 022 gives 0755) becomes 0700, so the rule never refuses an untouched install."""
    pw, totp = files
    d = tmp_path / "d"
    d.mkdir()
    os.chmod(d, mode)
    assert main(init_args(d, pw, totp)) == 0
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert main(["--data-dir", str(d), "init", "--check"]) == 0


def test_a_resumed_init_makes_a_loosened_data_directory_owner_only(tmp_path, files, monkeypatch):
    pw, totp = files
    d = tmp_path / "d"
    with monkeypatch.context() as m:
        m.setattr(setup, "INIT_STEPS", setup.INIT_STEPS[:2])  # settings and ledger key, then "killed"
        assert main(init_args(d, pw, totp)) == 0
    os.chmod(d, 0o755)
    assert main(init_args(d, pw, totp)) == 0
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


# ── whatever is at a directory's name must be that directory ────────────────

# Every level the directory rule covers beneath the data directory (docs/data-directory-file-operations.md):
# keys/, blobs/, blobs/<project>/, documents/, documents/<project>/, documents/<project>/<type>/ and
# documents/<project>/<type>/<id>/. The deeper levels need no issued document: the names are reserved.
LEVELS = TOP + ["blobs/acme", "documents/acme", "documents/acme/overview", "documents/acme/overview/doc-1"]
NOT_A_DIRECTORY = ["symbolic link", "regular file", "FIFO", "socket", "group-writable 0770"]


def make_socket(path: Path) -> None:
    import socket

    cwd = os.getcwd()
    os.chdir(path.parent)  # a socket's path is limited to about 104 bytes: bind the bare name
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(path.name)
    finally:
        os.chdir(cwd)


def plant_entry(d: Path, name: str, kind: str, victim: Path) -> None:
    """Put an entry of `kind` at d/name (replacing what is there), its parents real 0700 directories."""
    entry = d / name
    for parent in reversed(entry.relative_to(d).parents[:-1]):
        (d / parent).mkdir(mode=0o700, exist_ok=True)
    if entry.is_dir() and not entry.is_symlink():
        shutil.rmtree(entry)
    if kind == "symbolic link":
        entry.symlink_to(victim, target_is_directory=True)
    elif kind == "regular file":
        entry.write_bytes(b"not a directory\n")
    elif kind == "FIFO":
        os.mkfifo(entry, 0o600)
    elif kind == "socket":
        make_socket(entry)
    else:
        entry.mkdir(mode=0o700)
        os.chmod(entry, 0o770)


@pytest.fixture(scope="module")
def finished_template(tmp_path_factory):
    """One finished setup for the module; tests take a copy (finished_copy)."""
    root = tmp_path_factory.mktemp("finished")
    s = root / "secrets"
    s.mkdir()
    pw, totp = s / "pw", s / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    return finished(root, pw, totp)


@pytest.fixture
def finished_copy(finished_template, tmp_path):
    d = tmp_path / "d"
    shutil.copytree(finished_template, d, symlinks=True)
    return d


@pytest.mark.parametrize("kind", NOT_A_DIRECTORY)
@pytest.mark.parametrize("name", LEVELS)
def test_check_and_serve_refuse_anything_but_a_sound_directory_at_every_directory_level(
        finished_copy, victim, capsys, monkeypatch, name, kind):
    """A file, FIFO or socket where a directory belongs used to be skipped: --check said complete and serve
    started, and the first payload or document for that project then failed in ensure_directory."""
    d = finished_copy
    plant_entry(d, name, kind, victim)
    before = snapshot(victim)
    capsys.readouterr()
    check_code = main(["--data-dir", str(d), "init", "--check"])
    out = capsys.readouterr().out
    serve_code = serve(d, monkeypatch)
    err = capsys.readouterr().err
    assert snapshot(victim) == before
    assert (check_code, serve_code) == (1, 1), (out, err)
    assert str(d / name) in out and str(d / name) in err


@pytest.mark.parametrize("kind", ["regular file", "FIFO", "socket"])
@pytest.mark.parametrize("name", TOP)
def test_a_fresh_init_refuses_anything_but_a_directory_at_a_directory_name(tmp_path, files, victim, capsys,
                                                                             name, kind):
    pw, totp = files
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    plant_entry(d, name, kind, victim)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert str(d / name) in capsys.readouterr().err
    assert not (d / "bpcd.json").exists()


def test_a_subdirectory_bpcd_creates_is_never_reached_through_a_link(tmp_path, files, victim):
    """The runtime writers check each directory they create files in: a blob for a project whose blob
    directory is a link is refused, and nothing reaches the victim."""
    from bpc.core.ledger import Ledger, LedgerError
    from bpc.core.signing import FileSigner

    pw, totp = files
    d = finished(tmp_path, pw, totp)
    cfg = ServerConfig.load(d)
    ledger = Ledger(cfg.ledger_db, cfg.blob_dir, signer=FileSigner.load(cfg.ledger_key), origin=cfg.origin)
    try:
        plant(d, "blobs/acme", victim)
        before = snapshot(victim)
        with pytest.raises(LedgerError, match="acme"):
            ledger.append("acme", type="log", actor_kind="system", assurance="system", payload=b"payload bytes",
                          idempotency_key="k1")
        assert snapshot(victim) == before
    finally:
        ledger.close()


# ── the data directory itself may be the operator's link ────────────────────


def test_a_linked_data_directory_is_resolved_once_and_used(tmp_path, files, monkeypatch):
    pw, totp = files
    real = tmp_path / "volume" / "bpcd"
    real.parent.mkdir()
    link = tmp_path / "data"
    link.symlink_to(real, target_is_directory=False)  # dangling until init creates the target
    assert main(init_args(link, pw, totp)) == 0
    assert (real / "bpcd.json").is_file() and (real / "keys" / "ledger-ed25519.pem").is_file()
    assert link.is_symlink()  # the operator's link is left as it is
    assert ServerConfig.load(link).data_dir == real.resolve()
    body = json.loads((real / "bpcd.json").read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)
    (real / "bpcd.json").write_text(json.dumps(body))
    assert main(["--data-dir", str(link), "init", "--check"]) == 0
    assert serve(link, monkeypatch) == 0
    assert (real / "ledger.sqlite").is_file() and (real / "blobs").is_dir()
