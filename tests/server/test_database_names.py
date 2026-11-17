"""No command opens a database through a link, or onto a name that is not a plain file.

`init --check` and `serve` refuse a link at `server.sqlite` or `ledger.sqlite` before they open anything.
The other commands (`project add`, `user add`, ...) used to run only the directory check and then build a
`Store`: a dangling link at `server.sqlite` to a place outside the 0700 data directory made SQLite create
the target there, with its usual mode, and write password hashes and TOTP secrets into it. The check now
sits inside `Store` and `Ledger` themselves, so there is no path to a connection that skips it.
"""

import os
import shutil
import sqlite3
import subprocess
import sys

import pytest

from bpc.core.ledger import Ledger, LedgerError
from bpc.server.cli import main
from bpc.server.store import Store, StoreError

from .promptly import call_promptly
from .test_check_serve_parity import SERVE_ONCE, _env
from .test_data_dir_directories import finished_copy, finished_template, init_args  # noqa: F401  (fixtures)

ORIGIN = "bpcd.test/ledger"
SUFFIXES = ["", "-wal", "-shm", "-journal"]
KINDS = ["dangling-link", "link-to-file", "fifo", "directory"]


def plant(entry, kind, outside):
    """Put `kind` at `entry`; return the path outside the data directory a link points at, if any."""
    if os.path.lexists(entry):
        os.unlink(entry)
    target = outside / f"elsewhere-{entry.name}"
    if kind == "dangling-link":
        entry.symlink_to(target)
    elif kind == "link-to-file":
        target.write_bytes(b"")
        entry.symlink_to(target)
    elif kind == "fifo":
        os.mkfifo(entry)
    else:
        entry.mkdir()
    return target


def untouched(target, kind):
    if kind == "dangling-link":
        return not os.path.lexists(target)
    if kind == "link-to-file":
        return target.read_bytes() == b""
    return True


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("suffix", SUFFIXES)
def test_store_never_opens_a_name_that_is_not_a_plain_file(tmp_path, suffix, kind):
    data, outside = tmp_path / "d", tmp_path / "outside"
    data.mkdir(mode=0o700)
    outside.mkdir()
    db = data / "server.sqlite"
    target = plant(db.with_name(db.name + suffix), kind, outside)
    with pytest.raises(StoreError, match="not a regular file"):
        Store(db)
    assert untouched(target, kind), "the store was opened or created through the planted entry"
    assert list(outside.iterdir()) == ([target] if kind == "link-to-file" else [])


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("suffix", SUFFIXES)
def test_ledger_never_opens_a_name_that_is_not_a_plain_file(tmp_path, signer, suffix, kind):
    data, outside = tmp_path / "d", tmp_path / "outside"
    data.mkdir(mode=0o700)
    outside.mkdir()
    db = data / "ledger.sqlite"
    target = plant(db.with_name(db.name + suffix), kind, outside)
    with pytest.raises(LedgerError, match="not a regular file"):
        Ledger(db, data / "blobs", signer=signer, origin=ORIGIN)
    assert untouched(target, kind), "the ledger was opened or created through the planted entry"
    assert list(outside.iterdir()) == ([target] if kind == "link-to-file" else [])


COMMANDS = [
    ["project", "add", "web", "--name", "Web"],
    ["token", "mint", "api", "--label", "ci"],
    ["retention", "run"],
    ["controls", "status", "api"],
]
DATABASES = ["store_db", "ledger_db"]
NAMES = {"store_db": "server.sqlite", "ledger_db": "ledger.sqlite"}


@pytest.mark.parametrize("argv", COMMANDS, ids=[" ".join(c[:2]) for c in COMMANDS])
@pytest.mark.parametrize("kind", ["dangling-link", "link-to-file"])
@pytest.mark.parametrize("which", DATABASES)
def test_no_ordinary_command_follows_a_link_at_a_database(finished_copy, tmp_path, capsys, which, argv, kind):
    """The reviewed case, through the real command line: a database's name is replaced by a link that
    leaves the data directory. Nothing may be created or written at the link's target."""
    d = finished_copy
    db = d / NAMES[which]
    outside = tmp_path / "outside"
    outside.mkdir()
    for suffix in ("-wal", "-shm"):
        sidecar = db.with_name(db.name + suffix)
        if os.path.lexists(sidecar):
            os.unlink(sidecar)
    target = plant(db, kind, outside)
    capsys.readouterr()
    code = main(["--data-dir", str(d), *argv])
    err = capsys.readouterr().err
    assert untouched(target, kind), "a command wrote a database through the link"
    if which == "store_db":  # every one of these commands opens the store
        assert code == 1 and "not a regular file" in err, err
    else:  # a command that stops before it needs the ledger says so; one that opens it is refused
        assert db.is_symlink(), "the planted link was replaced"
        assert code == 0 or "not a regular file" in err or "no project" in err, err


@pytest.fixture(scope="module")
def started_template(finished_template, tmp_path_factory):
    """The finished setup, started once in a process of its own: both databases exist, no sidecar is left."""
    root = tmp_path_factory.mktemp("started")
    d = root / "d"
    shutil.copytree(finished_template, d, symlinks=True)
    script = root / "serve_once.py"
    script.write_text(SERVE_ONCE)
    proc = subprocess.run([sys.executable, str(script), "--data-dir", str(d), "serve"], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert (d / "ledger.sqlite").is_file() and (d / "server.sqlite").is_file()
    return d


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("suffix", SUFFIXES)
@pytest.mark.parametrize("which", DATABASES)
def test_the_unattended_rerun_of_a_finished_init_opens_no_database_beside_a_planted_entry(
        finished_template, started_template, tmp_path, capsys, monkeypatch, which, suffix, kind):
    """The rerun settles the write-ahead logs (`settle_databases`) with a connection of its own. It looked at
    the database, its -wal and its -shm only, so with a link, FIFO or directory at the -journal SQLite was
    still asked to open the database: it looks for a hot journal there, follows a link to it, blocks on a
    FIFO and fails on a directory. No connection of any kind may be opened on such a database."""
    d = tmp_path / "d"
    shutil.copytree(started_template, d, symlinks=True)
    secrets = finished_template.parent / "secrets"
    db = d / NAMES[which]
    outside = tmp_path / "outside"
    outside.mkdir()
    target = plant(db.with_name(db.name + suffix), kind, outside)
    connect = sqlite3.connect

    def guarded(database, *args, **kwargs):
        assert db.name not in str(database), f"SQLite was asked to open {database} beside a planted {suffix} {kind}"
        return connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", guarded)
    capsys.readouterr()
    code = call_promptly(main, init_args(d, secrets / "pw", secrets / "totp"), root=tmp_path)
    err = capsys.readouterr().err
    assert code == 1 and "not a regular file" in err, err
    assert untouched(target, kind), "the rerun reached the planted entry's target"
    assert list(outside.iterdir()) == ([target] if kind == "link-to-file" else [])
    assert os.path.lexists(db.with_name(db.name + suffix)), "the planted entry was removed"
