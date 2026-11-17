"""`bpcd init --check` passes exactly when `bpcd serve` can start.

Every file, credential and setting serve loads or validates at startup, each broken every way that
applies (missing, a symbolic link, a wrong mode, malformed or the wrong kind). For each, --check exits
non-zero if and only if serve refuses to start, and --check writes nothing. Serve here is the real
`bpcd serve` command up to the point where uvicorn would listen: the app's startup (lifespan) runs.

Items serve does not load (the init record, an enabled admin) are what --check adds for a finished
setup; they are pinned separately below.
"""

import gc
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from bpc.core.signing import FileSigner
from bpc.docs.seal import create_seal
from bpc.server.cli import main
from bpc.server.config import ServerConfig

from .promptly import call_promptly

PASSWORD = "a long admin password"

SERVE_ONCE = textwrap.dedent("""
    import sys

    import uvicorn
    from fastapi.testclient import TestClient

    def run(app, **kw):
        with TestClient(app):
            pass

    uvicorn.run = run

    from bpc.server.cli import main

    sys.exit(main(sys.argv[1:]))
""")


def _env():
    return {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """A finished setup with a summary token and a controls file, served once (so the ledger exists)."""
    import base64

    from bpc.controls import engine

    root = tmp_path_factory.mktemp("template")
    secrets_dir = root / "secrets"
    secrets_dir.mkdir()
    pw, totp, summary = secrets_dir / "pw", secrets_dir / "totp", secrets_dir / "summary-token"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    assert main(["token", "generate", "--kind", "summary", "--out", str(summary)]) == 0
    controls = secrets_dir / "controls.json"
    shutil.copyfile(Path(engine.__file__).parent / "controls.json", controls)
    d = root / "d"
    init = [sys.executable, "-m", "bpc.server.cli", "--data-dir", str(d), "init", "--origin", "x.test/acme",
            "--org", "Acme", "--public-url", "https://x.test", "--admin-email", "admin@acme.test",
            "--admin-password-file", str(pw), "--totp-secret-file", str(totp), "--no-timestamping",
            "--summary-token-file", str(summary)]
    proc = subprocess.run(init, capture_output=True, text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    config = d / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(controls_file=str(controls), checkpoint_interval_s=0, sync_interval_s=0)  # no jobs, no network
    config.write_text(json.dumps(body))
    shutil.copy2(d / "server.sqlite", root / STORE_BEFORE_FIRST_START)  # it remembers no ledger yet
    serve_once = root / "serve_once.py"
    serve_once.write_text(SERVE_ONCE)
    proc = subprocess.run([sys.executable, str(serve_once), "--data-dir", str(d), "serve"], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    serve_once.unlink()
    assert (d / "ledger.sqlite").is_file()
    return root


@pytest.fixture
def setup_copy(template, tmp_path):
    """A private copy of the template (modes kept), its settings pointing at the copy's own files."""
    root = tmp_path / "r"
    shutil.copytree(template, root, symlinks=True)
    config = root / "d" / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(summary_token_file=str(root / "secrets" / "summary-token"),
                controls_file=str(root / "secrets" / "controls.json"))
    config.write_text(json.dumps(body))
    return root


def listing(d: Path) -> dict[str, tuple[int, int, int]]:
    return {str(p.relative_to(d)): (p.lstat().st_mode, p.lstat().st_size, p.lstat().st_mtime_ns)
            for p in sorted(d.rglob("*"))}


def run_check(d: Path) -> int:
    """`bpcd init --check`, failing the test if it does not return promptly (a FIFO it blocks on)."""
    return call_promptly(main, ["--data-dir", str(d), "init", "--check"], root=d.parent)


def run_serve(d: Path, monkeypatch) -> int:
    """`bpcd serve` up to the point where it would listen: create_app and the app's startup run."""
    def run(app, **_kw):
        with TestClient(app):
            pass

    monkeypatch.setattr(uvicorn, "run", run)
    code = call_promptly(main, ["--data-dir", str(d), "serve"], root=d.parent)
    # A real `serve` ends with its process. Here the app outlives the call, and its store connection (with
    # the -wal and -shm files) lasts until the collector frees it: at some later moment, such as in the
    # middle of a "--check wrote nothing" comparison. Free it now, so the files are settled on return.
    gc.collect()
    return code


# ── breakages ────────────────────────────────────────────────────────────────


def _cfg(root: Path) -> ServerConfig:
    body = json.loads((root / "d" / "bpcd.json").read_text())
    return ServerConfig(data_dir=root / "d", **body)


def _symlink(path: Path) -> None:
    real = path.with_name(path.name + ".real")
    os.rename(path, real)
    path.symlink_to(real)


def _remove_db(path: Path) -> None:
    for p in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
        if p.exists():
            p.unlink()


def _garbage_db(path: Path) -> None:
    _remove_db(path)
    path.write_bytes(b"this is not an SQLite database " * 64)


STORE_BEFORE_FIRST_START = "server.sqlite.before-first-start"  # the template keeps a copy beside d/


def _empty_db(path: Path) -> None:
    _remove_db(path)
    path.write_bytes(b"")
    os.chmod(path, 0o600)


def _store_remembers_no_ledger(root: Path) -> None:
    """Put back the store as init left it, before the first start: the same admin, no ledger remembered.
    With a ledger beside it, that is an install from before bpcd remembered the ledger it established."""
    store = _cfg(root).store_db
    _remove_db(store)
    shutil.copy2(root / STORE_BEFORE_FIRST_START, store)


def _other_ledger_same_origin(root: Path) -> None:
    """A valid ledger for this setup's origin and key, but not the one it established."""
    from bpc.core.ledger import Ledger

    cfg = _cfg(root)
    _remove_db(cfg.ledger_db)
    Ledger(cfg.ledger_db, cfg.blob_dir, signer=FileSigner.load(cfg.ledger_key), origin=cfg.origin).close()


def _edit_config(root: Path, **change) -> None:
    config = root / "d" / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(change)
    config.write_text(json.dumps(body))


def _other_ledger_origin(root: Path) -> None:
    """A real ledger, with this setup's key, made for another origin (meta is append-only: no edit)."""
    from bpc.core.ledger import Ledger

    cfg = _cfg(root)
    _remove_db(cfg.ledger_db)
    Ledger(cfg.ledger_db, root / "other-blobs", signer=FileSigner.load(cfg.ledger_key), origin="other.test/x").close()


def _other_ledger_key(root: Path) -> None:
    key = _cfg(root).ledger_key
    key.unlink()
    FileSigner.load_or_create(key)  # a valid key, 0600, but not the ledger's


def _other_seal_cert(root: Path) -> None:
    cfg = _cfg(root)
    other = root / "other-seal"
    create_seal(other / "k", other / "c", org_name="Other")
    shutil.copyfile(other / "c", cfg.seal_cert)


def _ingest_token_as_summary(root: Path) -> None:
    path = _cfg(root).summary_token_file
    os.unlink(path)
    assert main(["token", "generate", "--kind", "ingest", "--out", path]) == 0


def _link_data_dir(root: Path) -> None:
    """The operator's own link: the data directory is a symlink to the real one (a common deployment)."""
    d = root / "d"
    os.rename(d, root / "d.real")
    d.symlink_to(root / "d.real", target_is_directory=True)


def _make_dir(path: Path, mode: int) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    os.chmod(path, mode)


def _link_project_blobs(root: Path) -> None:
    blobs = _cfg(root).blob_dir
    elsewhere = root / "elsewhere-blobs"
    elsewhere.mkdir(mode=0o700)
    (blobs / "acme").symlink_to(elsewhere, target_is_directory=True)


ENTRY_KINDS = ["a symlink", "a regular file", "a FIFO", "group-writable 0770"]  # where a directory belongs


def _put(path: Path, kind: str) -> None:
    """Replace whatever is at `path` with an entry of `kind`; missing parents become 0750 directories."""
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o750)
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()
    if kind == "a symlink":
        elsewhere = path.with_name(path.name + ".elsewhere")
        elsewhere.mkdir(mode=0o700)
        path.symlink_to(elsewhere, target_is_directory=True)
    elif kind == "a regular file":
        path.write_bytes(b"not a directory\n")
    elif kind == "a FIFO":
        os.mkfifo(path, 0o600)
    else:
        _make_dir(path, 0o770)


def _put_file(path: Path, kind: str) -> None:
    """Replace what is at a name reserved for a regular file with `kind`: a symlink (to the file that was
    there, or to an empty one), a directory or a FIFO. Missing parents become 0750 directories."""
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o750)
    if kind == "a symlink":
        real = path.with_name(path.name + ".real")
        if path.is_file() and not path.is_symlink():
            os.rename(path, real)
        else:
            real.write_bytes(b"")
        path.symlink_to(real)
        return
    if path.exists() or path.is_symlink():
        path.unlink()
    if kind == "a directory":
        path.mkdir(mode=0o700)
    else:
        os.mkfifo(path, 0o600)


FILE_KINDS = ["a directory", "a FIFO"]
BLOB = Path("blobs") / "acme" / ("0" * 32)  # blobs/<project>/<ref>: the name is reserved, no record is needed
DOCUMENT_FILE = Path("documents") / "acme" / "overview" / "doc-1" / "overview.md"


def _file_rows(where, kinds=FILE_KINDS):  # type: ignore[no-untyped-def]
    """{kind: (breaker, True)}: `where(root)` is the path; serve refuses each kind."""
    return {kind: (lambda r, kind=kind: _put_file(where(r), kind), True) for kind in kinds}


def _database_rows(where):  # type: ignore[no-untyped-def]
    rows = {}
    for suffix in ("", "-wal", "-shm"):
        for kind in ["a symlink", *FILE_KINDS]:
            label = f"{kind}" if not suffix else f"its {suffix} {kind}"
            rows[label] = (lambda r, s=suffix, kind=kind: (
                _remove_db(where(r)) if not s and kind != "a symlink" else None,
                _put_file(where(r).with_name(where(r).name + s), kind)), True)
    return rows


# documents/<project>/<type>/<id>/ (no document needs to be issued: the names are reserved for directories)
DOC_LEVELS = {"a project's directory": "acme", "a document type's directory": "acme/overview",
              "a document's directory": "acme/overview/doc-1"}

BREAK = {
    # item: {breakage: (how, serve should refuse)}
    "data directory": {
        "the operator's symlink": (_link_data_dir, False),  # resolved once; the target is the root
        "owner only 0700": (lambda r: os.chmod(r / "d", 0o700), False),
        "group-writable 0770": (lambda r: os.chmod(r / "d", 0o770), True),
        "others can write 0703": (lambda r: os.chmod(r / "d", 0o703), True),
        # It holds the credential store (password hashes, TOTP seeds) and the keys: no group or other bit at
        # all, so nobody else can even traverse it to a database file SQLite created 0644.
        **{f"group or others can enter {oct(mode)[2:].zfill(4)}": (lambda r, mode=mode: os.chmod(r / "d", mode), True)
           for mode in (0o750, 0o755, 0o710, 0o701)},
        "the operator's symlink to a 0755 target": (lambda r: (_link_data_dir(r), os.chmod(r / "d.real", 0o755)),
                                                    True),
    },
    "keys directory": {
        "symlink": (lambda r: _symlink(_cfg(r).keys_dir), True),
        "group-writable 0770": (lambda r: os.chmod(_cfg(r).keys_dir, 0o770), True),
        "a regular file": (lambda r: _put(_cfg(r).keys_dir, "a regular file"), True),
        "a FIFO": (lambda r: _put(_cfg(r).keys_dir, "a FIFO"), True),
    },
    "blobs directory": {
        "symlink": (lambda r: _symlink(_cfg(r).blob_dir), True),
        "group-writable 0770": (lambda r: os.chmod(_cfg(r).blob_dir, 0o770), True),
        "a regular file": (lambda r: _put(_cfg(r).blob_dir, "a regular file"), True),
        "a FIFO": (lambda r: _put(_cfg(r).blob_dir, "a FIFO"), True),
        "a project's blob directory a symlink": (_link_project_blobs, True),
        **{f"a project's blob directory {kind}": (lambda r, kind=kind: _put(_cfg(r).blob_dir / "acme", kind), True)
           for kind in ENTRY_KINDS[1:]},
    },
    "documents directory": {
        "symlink": (lambda r: (_make_dir(_cfg(r).docs_dir, 0o750), _symlink(_cfg(r).docs_dir)), True),
        "group-writable 0770": (lambda r: _make_dir(_cfg(r).docs_dir, 0o770), True),
        "not a directory": (lambda r: _cfg(r).docs_dir.write_text("a file"), True),
        "a FIFO": (lambda r: _put(_cfg(r).docs_dir, "a FIFO"), True),
        **{f"{level} {kind}": (lambda r, rel=rel, kind=kind: _put(_cfg(r).docs_dir / rel, kind), True)
           for level, rel in DOC_LEVELS.items() for kind in ENTRY_KINDS},
    },
    "bpcd.json": {
        "missing": (lambda r: (r / "d" / "bpcd.json").unlink(), True),
        "not JSON": (lambda r: (r / "d" / "bpcd.json").write_text("{not json"), True),
        "unknown setting": (lambda r: _edit_config(r, no_such_setting=1), True),
        "insecure public_url": (lambda r: _edit_config(r, public_url="http://x.test"), True),
        "symlink": (lambda r: _symlink(r / "d" / "bpcd.json"), True),  # init replaces it: refused
        **_file_rows(lambda r: r / "d" / "bpcd.json"),
    },
    "lock file": {
        "missing": (lambda r: (r / "d" / "bpcd.lock").unlink(), False),  # serve creates it
        "group-readable 0640": (lambda r: os.chmod(r / "d" / "bpcd.lock", 0o640), True),
        **_file_rows(lambda r: r / "d" / "bpcd.lock", ["a symlink", *FILE_KINDS]),
    },
    "summary token file": {
        "missing": (lambda r: os.unlink(_cfg(r).summary_token_file), True),
        "symlink": (lambda r: _symlink(Path(_cfg(r).summary_token_file)), True),
        "mode 0644": (lambda r: os.chmod(_cfg(r).summary_token_file, 0o644), True),
        "group-readable 0640": (lambda r: os.chmod(_cfg(r).summary_token_file, 0o640), False),  # shared-secret rule
        "malformed": (lambda r: Path(_cfg(r).summary_token_file).write_text("not a token"), True),
        "wrong prefix": (_ingest_token_as_summary, True),
        **_file_rows(lambda r: Path(_cfg(r).summary_token_file)),
    },
    "controls file": {
        "missing": (lambda r: os.unlink(_cfg(r).controls_file), True),
        "malformed": (lambda r: Path(_cfg(r).controls_file).write_text("{not json"), True),
        "symlink": (lambda r: _symlink(Path(_cfg(r).controls_file)), False),  # public configuration
        **_file_rows(lambda r: Path(_cfg(r).controls_file)),
    },
    "ledger key": {
        "missing": (lambda r: _cfg(r).ledger_key.unlink(), True),
        "symlink": (lambda r: _symlink(_cfg(r).ledger_key), True),
        "mode 0640": (lambda r: os.chmod(_cfg(r).ledger_key, 0o640), True),
        "mode 0644": (lambda r: os.chmod(_cfg(r).ledger_key, 0o644), True),
        "malformed": (lambda r: _cfg(r).ledger_key.write_text("not a key"), True),
        "another key": (_other_ledger_key, True),
        **_file_rows(lambda r: _cfg(r).ledger_key),
    },
    "seal key": {
        "missing": (lambda r: _cfg(r).seal_key.unlink(), True),
        "symlink": (lambda r: _symlink(_cfg(r).seal_key), True),
        "mode 0640": (lambda r: os.chmod(_cfg(r).seal_key, 0o640), True),
        "malformed": (lambda r: _cfg(r).seal_key.write_text("not a key"), True),
        **_file_rows(lambda r: _cfg(r).seal_key),
    },
    "seal certificate": {
        "missing": (lambda r: _cfg(r).seal_cert.unlink(), True),
        "malformed": (lambda r: _cfg(r).seal_cert.write_text("not a certificate"), True),
        "another seal's": (_other_seal_cert, True),
        "symlink": (lambda r: _symlink(_cfg(r).seal_cert), False),  # public
        **_file_rows(lambda r: _cfg(r).seal_cert),
    },
    "ledger database": {
        # The template was served once, so its store remembers the ledger: both refuse its loss, and neither
        # answers it with a new ledger. Before the first start, a missing ledger is a fresh install.
        "missing": (lambda r: _remove_db(_cfg(r).ledger_db), True),
        "missing before the first start": (lambda r: (_remove_db(_cfg(r).ledger_db), _store_remembers_no_ledger(r)),
                                           False),
        "empty": (lambda r: _empty_db(_cfg(r).ledger_db), True),
        "empty before the first start": (lambda r: (_empty_db(_cfg(r).ledger_db), _store_remembers_no_ledger(r)),
                                         False),
        "another ledger of this origin and key": (_other_ledger_same_origin, True),
        "not remembered yet (an install from before)": (_store_remembers_no_ledger, False),  # the start records it
        "malformed": (lambda r: _garbage_db(_cfg(r).ledger_db), True),
        "another origin": (_other_ledger_origin, True),
        **_database_rows(lambda r: _cfg(r).ledger_db),
    },
    "store database": {
        "missing": (lambda r: _remove_db(_cfg(r).store_db), True),  # init made it with the admin
        "malformed": (lambda r: _garbage_db(_cfg(r).store_db), True),
        **_database_rows(lambda r: _cfg(r).store_db),
    },
    "a blob file": _file_rows(lambda r: r / "d" / BLOB, ["a symlink", *FILE_KINDS]),
    "a document file": _file_rows(lambda r: r / "d" / DOCUMENT_FILE, ["a symlink", *FILE_KINDS]),
}

CASES = [(item, how) for item, ways in BREAK.items() for how in ways]


@pytest.mark.parametrize("item, how", CASES, ids=[f"{i}: {h}" for i, h in CASES])
def test_check_fails_if_and_only_if_serve_refuses_to_start(setup_copy, monkeypatch, capsys, item, how):
    d = setup_copy / "d"
    breaker, serve_should_refuse = BREAK[item][how]
    breaker(setup_copy)
    before = listing(setup_copy)
    check_refused = run_check(d) != 0
    assert listing(setup_copy) == before, "--check wrote something"
    out = capsys.readouterr()
    serve_code = run_serve(d, monkeypatch)  # an exception (a traceback, not a refusal) fails the test
    serve_err = capsys.readouterr().err
    assert serve_code in (0, 1), serve_code
    serve_refused = serve_code == 1
    assert check_refused == serve_refused, (
        f"check/serve divergence for {item} ({how}): --check {'refused' if check_refused else 'passed'}, "
        f"serve {'refused' if serve_refused else 'started'}\n--check said: {out.out}\nserve said: {serve_err}")
    assert serve_refused == serve_should_refuse, serve_err
    if item == "data directory" and serve_refused:  # both name the fix
        assert "chmod 700 " in out.out and "chmod 700 " in serve_err, (out.out, serve_err)


def test_an_intact_setup_passes_check_and_starts(setup_copy, monkeypatch):
    d = setup_copy / "d"
    before = listing(setup_copy)
    assert run_check(d) == 0
    assert listing(setup_copy) == before
    assert run_serve(d, monkeypatch) == 0


# ── what only --check requires (serve does not load these) ───────────────────


def _disable_admin(root: Path) -> None:
    con = sqlite3.connect(_cfg(root).store_db)
    con.execute("UPDATE users SET disabled_ts = '2026-01-01T00:00:00Z'")
    con.commit()
    con.close()


@pytest.mark.parametrize("how", ["init record deleted", "no enabled admin"])
def test_what_only_a_finished_setup_needs_fails_check_but_not_serve(setup_copy, monkeypatch, how):
    d = setup_copy / "d"
    if how == "init record deleted":
        (d / "bpcd.init.json").unlink()
    else:
        _disable_admin(setup_copy)
    assert run_check(d) == 1
    assert run_serve(d, monkeypatch) == 0
