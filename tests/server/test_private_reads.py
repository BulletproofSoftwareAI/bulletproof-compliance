"""How init, `init --check` and serve read the keys and the init record: one descriptor, no symlink, bounded.

Every private file is opened once with O_NOFOLLOW, checked with fstat on that descriptor and read from
it. Two mode rules:

- Files bpcd writes itself, in its own data directory, as its own uid: the ledger key, the seal key and
  the init record (all created 0600). Owner only: `mode & 0o077` is refused (0600 and 0400 pass), in
  init, `init --check` and serve alike, so `--check` never passes a key that serve refuses.
- Secret files handed in from outside (password, TOTP secret, token files; see test_secret_files.py):
  group read allowed, `mode & 0o027` refused, because a container platform shares them through a group.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from bpc.core.signing import FileSigner, KeyringError
from bpc.server.cli import main
from bpc.server.config import ServerConfig

PASSWORD = "a long admin password"


@pytest.fixture
def finished(tmp_path):
    """A finished setup made in its own process (so every database connection is closed)."""
    import base64

    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    pw, totp = secrets_dir / "pw", secrets_dir / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    d = tmp_path / "d"
    args = init_args(d, pw, totp)
    env = {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *args], capture_output=True, text=True, env=env,
                          timeout=120)
    assert proc.returncode == 0, proc.stderr
    return d, pw, totp


def init_args(d, pw, totp):
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp)]


def check(d: Path, capsys) -> tuple[int, str]:
    capsys.readouterr()
    code = main(["--data-dir", str(d), "init", "--check"])
    return code, capsys.readouterr().out


# ── one key rule for init, --check and serve (owner only) ──────────────────


def serve_problem(d: Path, which: str) -> str | None:
    """What serve says about the key: None if it uses it. The ledger key is loaded when serve starts
    (open_services); the seal key when serve seals a document (seal_pdf)."""
    from bpc.docs.pdf import PdfError, seal_pdf
    from bpc.docs.seal import SealError
    from bpc.server.app import open_services

    cfg = ServerConfig.load(d)
    try:
        if which == "ledger":
            open_services(cfg).ledger.close()  # what `bpcd serve` runs when it starts
        else:
            seal_pdf(_blank_pdf(), key_path=cfg.seal_key, cert_path=cfg.seal_cert, reason="test",
                     signer_name="Acme")
    except (KeyringError, SealError, PdfError) as exc:
        return str(exc)
    return None


_PDF: list[bytes] = []


def _blank_pdf() -> bytes:
    if not _PDF:
        from bpc.docs.pdf import render_pdf

        _PDF.append(render_pdf("<html><body><p>seal</p></body></html>"))
    return _PDF[0]


def key_path(d: Path, which: str) -> Path:
    cfg = ServerConfig.load(d)
    return cfg.ledger_key if which == "ledger" else cfg.seal_key


AGREEMENT_MODES = [0o600, 0o400, 0o640, 0o440, 0o644, 0o660]


@pytest.mark.parametrize("which", ["ledger", "seal"])
@pytest.mark.parametrize("mode", AGREEMENT_MODES, ids=oct)
def test_check_and_serve_agree_on_every_key_mode(finished, capsys, which, mode):
    """The agreement table: for each key and mode, `init --check` passes exactly when serve uses the key,
    and both follow the owner-only rule. Fails the moment the two diverge again."""
    d, _pw, _totp = finished
    os.chmod(key_path(d, which), mode)
    code, out = check(d, capsys)
    check_ok = code == 0
    serve_ok = serve_problem(d, which) is None
    assert check_ok == serve_ok, f"divergence for the {which} key at {oct(mode)}: --check {check_ok}, serve {serve_ok}"
    assert check_ok == (mode & 0o077 == 0), out


@pytest.mark.parametrize("which", ["ledger", "seal"])
def test_init_check_and_serve_refuse_a_0640_key_with_the_same_message(finished, capsys, which):
    d, pw, totp = finished
    key = key_path(d, which)
    os.chmod(key, 0o640)
    message = serve_problem(d, which)
    assert message is not None and str(key) in message and "0o640" in message
    code, out = check(d, capsys)
    assert code == 1 and message in out
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1  # the unattended rerun on the finished setup
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o601, 0o660, 0o620, 0o640, 0o440, 0o610])
def test_check_refuses_a_ledger_key_anyone_but_the_owner_may_access(finished, capsys, mode):
    d, _pw, _totp = finished
    key = ServerConfig.load(d).ledger_key
    os.chmod(key, mode)
    code, out = check(d, capsys)
    assert code == 1
    assert "ledger key" in out and oct(mode) in out


@pytest.mark.parametrize("mode", [0o640, 0o440])
def test_every_ledger_key_loader_refuses_a_group_readable_key_alike(tmp_path, mode):
    path = tmp_path / "ledger.pem"
    FileSigner.load_or_create(path)
    os.chmod(path, mode)
    with pytest.raises(KeyringError) as by_load:
        FileSigner.load(path)
    with pytest.raises(KeyringError) as by_load_or_create:  # what serve uses
        FileSigner.load_or_create(path)
    assert str(by_load.value) == str(by_load_or_create.value) and oct(mode) in str(by_load.value)


def test_the_ledger_key_is_read_through_one_descriptor_and_a_symlink_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "ledger.pem"
    kid = FileSigner.load_or_create(path).kid
    link = tmp_path / "link.pem"
    link.symlink_to(path)
    with pytest.raises(KeyringError, match="symbolic link"):
        FileSigner.load(link)
    monkeypatch.setattr(os, "stat", lambda *a, **k: pytest.fail("stat() by path"))
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("read by path"))
    assert FileSigner.load(path).kid == kid


# ── final review finding 1: the seal key ────────────────────────────────────


def _symlink_in_place(path: Path) -> Path:
    """Move the file aside (still 0600) and leave a symlink to it at its name."""
    real = path.with_name(path.name + ".real")
    os.rename(path, real)
    path.symlink_to(real)
    return real


def test_check_refuses_a_seal_key_reached_through_a_symlink(finished, capsys):
    d, _pw, _totp = finished
    _symlink_in_place(ServerConfig.load(d).seal_key)
    code, out = check(d, capsys)
    assert code == 1
    assert "seal" in out and "symbolic link" in out


def test_a_resumed_setup_refuses_a_seal_key_reached_through_a_symlink(tmp_path):
    from bpc.docs.seal import SealError, create_seal, ensure_seal

    key, cert = tmp_path / "keys" / "seal-key", tmp_path / "keys" / "seal-cert"
    create_seal(key, cert, org_name="Acme")
    _symlink_in_place(key)
    with pytest.raises(SealError, match="symbolic link"):
        ensure_seal(key, cert, org_name="Acme")
    cert.unlink()  # a killed run left the key only: the certificate is not made for a linked key either
    with pytest.raises(SealError, match="symbolic link"):
        ensure_seal(key, cert, org_name="Acme")
    assert not cert.exists()


@pytest.mark.parametrize("mode", [0o640, 0o440])
def test_a_resume_refuses_a_group_readable_seal_key_as_check_and_serve_do(tmp_path, mode):
    from bpc.docs.seal import SealError, create_seal, ensure_seal

    key, cert = tmp_path / "k" / "seal-key", tmp_path / "k" / "seal-cert"
    create_seal(key, cert, org_name="Acme")
    os.chmod(key, mode)
    with pytest.raises(SealError, match=oct(mode)):
        ensure_seal(key, cert, org_name="Acme")


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o660, 0o640, 0o440])
def test_check_refuses_a_seal_key_anyone_but_the_owner_may_access(finished, capsys, mode):
    d, _pw, _totp = finished
    os.chmod(ServerConfig.load(d).seal_key, mode)
    code, out = check(d, capsys)
    assert code == 1
    assert "seal" in out and oct(mode) in out


def test_the_seal_key_is_checked_and_read_through_one_descriptor(finished, capsys, monkeypatch, tmp_path):
    """No stat() or read by path that a swap between the check and the read could split."""
    from bpc.docs.seal import create_seal, ensure_seal

    d, _pw, _totp = finished
    other_key, other_cert = tmp_path / "k" / "seal-key", tmp_path / "k" / "seal-cert"
    create_seal(other_key, other_cert, org_name="Acme")
    keys = {str(ServerConfig.load(d).seal_key), str(other_key)}
    real_stat, real_read, real_open = os.stat, Path.read_bytes, os.open
    opened = []

    def spy_open(p, flags, *a, **k):
        if os.fspath(p) in keys:
            opened.append(flags)
        return real_open(p, flags, *a, **k)

    def no_stat(p, *a, **k):
        if os.fspath(p) in keys:
            pytest.fail(f"stat() by path on {p}")
        return real_stat(p, *a, **k)

    def no_read(self):
        if str(self) in keys:
            pytest.fail(f"read by path: {self}")
        return real_read(self)

    monkeypatch.setattr(os, "stat", no_stat)
    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(Path, "read_bytes", no_read)
    code, out = check(d, capsys)
    assert code == 0, out
    ensure_seal(other_key, other_cert, org_name="Acme")
    assert len(opened) == 2 and all(f & os.O_NOFOLLOW and f & os.O_CLOEXEC for f in opened)


# ── final review finding 2: the init record ─────────────────────────────────


def rerun(d, pw, totp, capsys) -> tuple[int, str]:
    capsys.readouterr()
    code = main(init_args(d, pw, totp))
    return code, capsys.readouterr().err


def test_a_symlinked_init_record_is_refused(finished, capsys):
    from bpc.server import setup

    d, pw, totp = finished
    _symlink_in_place(d / setup.INIT_RECORD_NAME)
    with pytest.raises(setup.SetupError, match="symbolic link"):
        setup.read_init_record(d)
    code, err = rerun(d, pw, totp, capsys)
    assert code == 1 and setup.INIT_RECORD_NAME in err and "symbolic link" in err


def test_a_dangling_init_record_symlink_is_not_taken_for_a_missing_record(tmp_path):
    from bpc.server import setup

    d = tmp_path / "d"
    d.mkdir()
    (d / setup.INIT_RECORD_NAME).symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(setup.SetupError, match="symbolic link"):
        setup.read_init_record(d)


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o660, 0o620, 0o640, 0o440])
def test_an_init_record_anyone_but_the_owner_may_access_is_refused(finished, capsys, mode):
    """bpcd always writes the record 0600 itself (write_new_file / replace_file), so the reader wants owner only."""
    from bpc.server import setup

    d, pw, totp = finished
    os.chmod(d / setup.INIT_RECORD_NAME, mode)
    with pytest.raises(setup.SetupError, match=oct(mode)):
        setup.read_init_record(d)
    code, err = rerun(d, pw, totp, capsys)
    assert code == 1 and setup.INIT_RECORD_NAME in err and oct(mode) in err


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_an_init_record_only_the_owner_may_read_is_accepted(finished, capsys, mode):
    from bpc.server import setup

    d, pw, totp = finished
    os.chmod(d / setup.INIT_RECORD_NAME, mode)
    code, err = rerun(d, pw, totp, capsys)
    assert code == 0, err


def test_an_oversized_init_record_is_refused_without_reading_it_all(finished, monkeypatch):
    from bpc.server import setup

    d, _pw, _totp = finished
    path = d / setup.INIT_RECORD_NAME
    with open(path, "ab") as fh:
        fh.write(b" " * (setup.MAX_INIT_RECORD + 1))
    reads = []
    real_read = os.read
    monkeypatch.setattr(os, "read", lambda fd, n: reads.append(n) or real_read(fd, n))
    with pytest.raises(setup.SetupError, match="over"):
        setup.read_init_record(d)
    assert sum(reads) <= setup.MAX_INIT_RECORD + 1


def test_the_init_record_is_read_through_one_descriptor(finished, monkeypatch):
    from bpc.server import setup

    d, _pw, _totp = finished
    record = str(d / setup.INIT_RECORD_NAME)
    real_stat, real_open = os.stat, os.open
    opened = []

    def spy_open(p, flags, *a, **k):
        if os.fspath(p) == record:
            opened.append(flags)
        return real_open(p, flags, *a, **k)

    def no_stat(p, *a, **k):
        if os.fspath(p) == record:
            pytest.fail("stat() by path on the init record")
        return real_stat(p, *a, **k)

    monkeypatch.setattr(os, "stat", no_stat)
    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: pytest.fail(f"read_text: {self}"))
    assert setup.read_init_record(d)["admin_email"] == "admin@acme.test"
    assert len(opened) == 1 and opened[0] & os.O_NOFOLLOW and opened[0] & os.O_CLOEXEC


# ── final review finding 3: --check validates the kept init record ──────────
# The record makes the unattended init repeatable; a setup without a sound one is not complete.


def listing(d: Path) -> dict[str, tuple[int, int, int]]:
    """Every entry under d (directories included) with its mode, size and mtime."""
    out = {}
    for p in sorted(d.rglob("*")):
        st = p.lstat()
        out[str(p.relative_to(d))] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return out


def _edit_record(d: Path, change) -> None:
    import json

    from bpc.server import setup

    path = d / setup.INIT_RECORD_NAME
    body = json.loads(path.read_text())
    change(body)
    path.write_text(json.dumps(body))  # the existing 0600 file keeps its mode


def _deleted(d):
    from bpc.server import setup

    (d / setup.INIT_RECORD_NAME).unlink()


def _not_json(d):
    from bpc.server import setup

    (d / setup.INIT_RECORD_NAME).write_text("{not json")


def _world_readable(d):
    from bpc.server import setup

    os.chmod(d / setup.INIT_RECORD_NAME, 0o644)


def _symlinked(d):
    from bpc.server import setup

    _symlink_in_place(d / setup.INIT_RECORD_NAME)


def _unreadable(d):
    from bpc.server import setup

    os.chmod(d / setup.INIT_RECORD_NAME, 0o000)


DAMAGE = {
    "deleted": _deleted,
    "not json": _not_json,
    "world readable": _world_readable,
    "symlinked": _symlinked,
    "unreadable": _unreadable,
    "not an object": lambda d: (d / "bpcd.init.json").write_text("[]"),
    "empty object": lambda d: _edit_record(d, lambda b: b.clear()),
    "another ledger key": lambda d: _edit_record(d, lambda b: b.update(ledger_kid="another-key-id")),
    "no ledger key": lambda d: _edit_record(d, lambda b: b.pop("ledger_kid")),
    "no password hash": lambda d: _edit_record(d, lambda b: b.pop("admin_password_scrypt")),
    "not a scrypt hash": lambda d: _edit_record(d, lambda b: b.update(admin_password_scrypt="plain")),
    "no totp verifier": lambda d: _edit_record(d, lambda b: b.pop("totp_verifier")),
    "bad totp verifier": lambda d: _edit_record(d, lambda b: b.update(totp_verifier={"salt": 1})),
    "no admin email": lambda d: _edit_record(d, lambda b: b.pop("admin_email")),
    "settings not an object": lambda d: _edit_record(d, lambda b: b.update(config="x")),
}


@pytest.mark.parametrize("damage", sorted(DAMAGE))
def test_check_fails_when_the_init_record_is_missing_damaged_or_not_this_setups(finished, capsys, damage):
    from bpc.server import setup

    d, _pw, _totp = finished
    record = d / setup.INIT_RECORD_NAME
    DAMAGE[damage](d)
    before = listing(d)
    try:
        code, out = check(d, capsys)
        after = listing(d)
    finally:
        if record.exists() and not record.is_symlink():
            os.chmod(record, 0o600)  # so the tmp directory can be cleaned up
    assert code == 1, out
    assert "setup not complete" in out and "init record" in out and setup.INIT_RECORD_NAME in out
    assert after == before  # --check wrote, renamed, created and removed nothing


def test_check_passes_on_a_sound_record_and_writes_nothing(finished, capsys):
    d, _pw, _totp = finished
    before = listing(d)
    code, out = check(d, capsys)
    assert code == 0, out
    assert listing(d) == before
