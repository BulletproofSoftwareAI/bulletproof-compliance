"""Every name in the data directory that bpcd reserves for a regular file refuses a directory, a FIFO or a
link in init, `init --check` and serve alike, and promptly: a check that blocks on a FIFO is itself a defect.

The positions: the settings (bpcd.json), the init record, the lock, the three key files, both databases and
their -wal and -shm, a blob (blobs/<project>/<ref>) and an issued document's file. Links at the fixed names
are pinned in test_data_dir_entries.py; here they are added for the names that test does not plant. Each
command runs in-process with a bound (promptly.call_promptly): when it passes, any reader blocked on a FIFO is
released and the test fails, so a regression cannot hang the suite.
"""

import base64
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from bpc.server import setup
from bpc.server.cli import main

from .promptly import call_promptly

PASSWORD = "a long admin password"
BLOB = "blobs/acme/" + "0" * 32
DOCUMENT_FILE = "documents/acme/overview/doc-1/overview.md"
FIXED = ["bpcd.json", "bpcd.init.json", "bpcd.lock", "keys/ledger-ed25519.pem", "keys/seal-p256.pem",
         "keys/seal.crt", "server.sqlite", "server.sqlite-wal", "server.sqlite-shm", "ledger.sqlite",
         "ledger.sqlite-wal", "ledger.sqlite-shm"]
FILE_POSITIONS = FIXED + [BLOB, DOCUMENT_FILE]
LINKED_ELSEWHERE = {"bpcd.json", "bpcd.init.json", "bpcd.lock", "keys/ledger-ed25519.pem", "keys/seal-p256.pem",
                    "keys/seal.crt", "server.sqlite", "ledger.sqlite"}  # test_data_dir_entries.ARTIFACTS
CHECK_ONLY = {"bpcd.init.json"}  # serve does not load the init record; --check alone requires it
CASES = [(p, k) for p in FILE_POSITIONS for k in ("a directory", "a FIFO", "a symlink")
         if not (k == "a symlink" and p in LINKED_ELSEWHERE)]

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


def _secrets(root: Path) -> tuple[Path, Path]:
    s = root / "secrets"
    s.mkdir(exist_ok=True)
    pw, totp = s / "pw", s / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    return pw, totp


def init_args(d: Path, pw: Path, totp: Path) -> list[str]:
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp), "--no-timestamping"]


@pytest.fixture(scope="module")
def templates(tmp_path_factory):
    """A finished setup served once (so the ledger exists), and a setup killed after its seal step."""
    root = tmp_path_factory.mktemp("kinds")
    pw, totp = _secrets(root)
    done = root / "finished"
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *init_args(done, pw, totp)],
                          capture_output=True, text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    body = json.loads((done / "bpcd.json").read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)
    (done / "bpcd.json").write_text(json.dumps(body))
    script = root / "serve_once.py"
    script.write_text(SERVE_ONCE)
    proc = subprocess.run([sys.executable, str(script), "--data-dir", str(done), "serve"], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert (done / "ledger.sqlite").is_file()
    resumed = root / "resumed"
    steps = setup.INIT_STEPS
    setup.INIT_STEPS = steps[:3]  # settings, ledger key, seal; then "killed"
    try:
        assert main(init_args(resumed, pw, totp)) == 0
    finally:
        setup.INIT_STEPS = steps
    assert (resumed / "keys" / "seal.crt").is_file() and not (resumed / "server.sqlite").exists()
    return {"finished": done, "resumed": resumed, "pw": pw, "totp": totp}


@pytest.fixture
def victim(tmp_path):
    v = tmp_path / "victim.txt"
    v.write_bytes(b"someone else's file, which bpcd must never touch\n")
    os.utime(v, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    return v


def untouched(victim: Path) -> tuple[bytes, int]:
    return victim.read_bytes(), victim.stat().st_mtime_ns


def put(d: Path, name: str, kind: str, victim: Path) -> None:
    """Replace whatever is at d/name with `kind`; missing parents become real 0700 directories."""
    entry = d / name
    for parent in reversed(entry.relative_to(d).parents[:-1]):
        (d / parent).mkdir(mode=0o700, exist_ok=True)
    if entry.is_dir() and not entry.is_symlink():
        shutil.rmtree(entry)
    elif entry.exists() or entry.is_symlink():
        entry.unlink()
    if kind == "a directory":
        entry.mkdir(mode=0o700)
    elif kind == "a FIFO":
        os.mkfifo(entry, 0o600)
    else:
        entry.symlink_to(victim)


def serve(d: Path, monkeypatch) -> int:
    def run(app, **_kw):
        with TestClient(app):
            pass

    monkeypatch.setattr(uvicorn, "run", run)
    return main(["--data-dir", str(d), "serve"])


@pytest.mark.parametrize("name, kind", CASES, ids=[f"{n}: {k}" for n, k in CASES])
def test_check_and_serve_refuse_promptly_anything_but_a_regular_file(templates, tmp_path, victim, capsys,
                                                                    monkeypatch, name, kind):
    d = tmp_path / "d"
    shutil.copytree(templates["finished"], d, symlinks=True)
    put(d, name, kind, victim)
    before = untouched(victim)
    capsys.readouterr()
    check_code = call_promptly(main, ["--data-dir", str(d), "init", "--check"], root=d)
    out = capsys.readouterr().out
    serve_code = call_promptly(serve, d, monkeypatch, root=d)
    err = capsys.readouterr().err
    assert untouched(victim) == before
    assert check_code == 1, out
    assert Path(name).name in out, out
    if name in CHECK_ONLY:
        assert serve_code == 0, err
    else:
        assert serve_code == 1, err
        assert Path(name).name in err, err


FRESH = [(p, k) for p in FIXED for k in ("a directory", "a FIFO")]


@pytest.mark.parametrize("name, kind", FRESH, ids=[f"{n}: {k}" for n, k in FRESH])
def test_a_fresh_init_refuses_promptly_anything_but_a_regular_file(templates, tmp_path, victim, capsys, name, kind):
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    put(d, name, kind, victim)
    capsys.readouterr()
    code = call_promptly(main, init_args(d, templates["pw"], templates["totp"]), root=d)
    err = capsys.readouterr().err
    assert code == 1, err
    assert Path(name).name in err, err
    assert name == "bpcd.json" or not (d / "bpcd.json").exists()


RESUMED = [(p, k) for p in ["bpcd.json", "bpcd.init.json", "bpcd.lock", "keys/ledger-ed25519.pem",
                            "keys/seal-p256.pem", "keys/seal.crt", "server.sqlite", "server.sqlite-wal",
                            "server.sqlite-shm"]
           for k in ("a directory", "a FIFO", "a symlink")]


@pytest.mark.parametrize("name, kind", RESUMED, ids=[f"{n}: {k}" for n, k in RESUMED])
def test_a_resumed_init_refuses_promptly_anything_but_a_regular_file(templates, tmp_path, victim, capsys, name,
                                                                     kind):
    """A setup killed after its seal step, then an entry planted: the rerun must refuse it, naming it, and
    write nothing through it (a link at server.sqlite used to receive the whole store)."""
    d = tmp_path / "d"
    shutil.copytree(templates["resumed"], d, symlinks=True)
    put(d, name, kind, victim)
    before = untouched(victim)
    capsys.readouterr()
    code = call_promptly(main, init_args(d, templates["pw"], templates["totp"]), root=d)
    err = capsys.readouterr().err
    assert untouched(victim) == before
    assert code == 1, err
    assert Path(name).name in err, err
    assert "Traceback" not in err
    assert name == "bpcd.json" or not (d / "bpcd.json").exists()
