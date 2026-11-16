"""`bpcd init` without a terminal, and finishing a setup that was killed part-way.

A container platform sets bpcd up from secret files, may kill the setup at any moment, and runs the
same command again on the next start. So every value comes from flags or files, a rerun finishes
what a killed run started, and a rerun on a finished setup does nothing and exits 0.
"""

import base64
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from bpc.core.signing import FileSigner
from bpc.server import setup
from bpc.server.auth import check_password, totp_at, verify_totp
from bpc.server.cli import main
from bpc.server.config import ServerConfig
from bpc.server.store import Store

PASSWORD = "a long admin password"
SECRET = bytes(range(1, 21))  # 20 bytes, what bpcd itself generates


def no_terminal(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("init asked the terminal for input")

    monkeypatch.setattr("getpass.getpass", refuse)
    monkeypatch.setattr("builtins.input", refuse)


@pytest.fixture
def files(tmp_path):
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    pw = secrets_dir / "admin-password"
    pw.write_text(PASSWORD + "\n")
    totp = secrets_dir / "admin-totp"
    totp.write_text(base64.b32encode(SECRET).decode().rstrip("=") + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)  # secret files may not be readable by others
    return pw, totp


def init_args(data_dir, pw, totp, *extra, origin="x.test/acme"):
    return ["--data-dir", str(data_dir), "init", "--origin", origin, "--org", "Acme",
            "--public-url", "https://x.test", "--admin-email", "admin@acme.test",
            "--admin-password-file", str(pw), "--totp-secret-file", str(totp), *extra]


def admin_row(data_dir):
    return Store(ServerConfig.load(data_dir).store_db).user_auth_row("admin@acme.test")


def snapshot(data_dir: Path) -> dict[str, bytes]:
    return {str(p.relative_to(data_dir)): p.read_bytes() for p in sorted(data_dir.rglob("*"))
            if p.is_file() and "sqlite" not in p.name and p.name != "bpcd.lock"}


def test_init_from_files_asks_the_terminal_nothing_and_prints_no_secret(tmp_path, files, monkeypatch, capsys):
    no_terminal(monkeypatch)
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    out = capsys.readouterr()
    for secret_text in (PASSWORD, totp.read_text().strip(), base64.b32encode(SECRET).decode()):
        assert secret_text not in out.out + out.err
    assert "otpauth://" not in out.out
    row = admin_row(d)
    assert check_password(PASSWORD, row["password_hash"])  # the trailing newline is not part of the password
    assert bytes(row["totp_secret"]) == SECRET
    assert verify_totp(bytes(row["totp_secret"]), totp_at(SECRET, 1_900_000_000), now=1_900_000_000,
                       last_step=None) is not None
    assert "admin" in row["roles"]
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    cfg = ServerConfig.load(d)
    assert (cfg.origin, cfg.org_name, cfg.public_url) == ("x.test/acme", "Acme", "https://x.test")
    assert main(["--data-dir", str(d), "init", "--check"]) == 0


def test_the_totp_file_may_be_unpadded_base64url_as_secret_generators_write_it(tmp_path, files, monkeypatch):
    no_terminal(monkeypatch)
    pw, totp = files
    raw = os.urandom(32)
    totp.write_text(base64.urlsafe_b64encode(raw).decode().rstrip("="))  # 43 characters, no newline
    assert main(init_args(tmp_path / "d", pw, totp, "--totp-secret-encoding", "base64url")) == 0
    assert bytes(admin_row(tmp_path / "d")["totp_secret"]) == raw


def test_base32_is_case_insensitive_and_may_be_padded(tmp_path, files, monkeypatch):
    no_terminal(monkeypatch)
    pw, totp = files
    totp.write_text(base64.b32encode(SECRET).decode().lower() + "\r\n")
    assert main(init_args(tmp_path / "d", pw, totp)) == 0
    assert bytes(admin_row(tmp_path / "d")["totp_secret"]) == SECRET


@pytest.mark.parametrize("content, encoding", [
    ("not base32 at all!", "base32"),
    (base64.b32encode(b"short").decode(), "base32"),        # 5 bytes: under the 16-byte minimum
    (base64.b32encode(b"x" * 65).decode(), "base32"),       # over 64 bytes
    ("abc+/=", "base64url"),
    ("", "base32"),
    ("AAAA\nBBBB", "base32"),                                # one line only
])
def test_a_bad_totp_file_is_refused_naming_the_file_never_the_value(tmp_path, files, capsys, content, encoding):
    pw, totp = files
    totp.write_text(content)
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp, "--totp-secret-encoding", encoding)) == 1
    err = capsys.readouterr().err
    assert str(totp) in err
    if content.strip():
        assert content.strip() not in err
    assert not (d / "bpcd.json").exists()


def test_a_short_or_missing_password_file_is_refused_naming_the_file(tmp_path, files, capsys):
    pw, totp = files
    pw.write_text("Tq9-zz\n")
    assert main(init_args(tmp_path / "d", pw, totp)) == 1
    err = capsys.readouterr().err
    assert str(pw) in err and "at least 12" in err and "Tq9-zz" not in err
    missing = tmp_path / "nope"
    assert main(init_args(tmp_path / "d", missing, totp)) == 1
    assert str(missing) in capsys.readouterr().err


def test_the_two_files_go_together(tmp_path, files):
    pw, totp = files
    args = init_args(tmp_path / "d", pw, totp)
    without_totp = args[: args.index("--totp-secret-file")]
    with pytest.raises(SystemExit) as exc:
        main(without_totp)
    assert exc.value.code == 2


def test_init_without_check_still_needs_its_settings(tmp_path, files):
    pw, totp = files
    with pytest.raises(SystemExit) as exc:
        main(["--data-dir", str(tmp_path / "d"), "init", "--admin-password-file", str(pw),
              "--totp-secret-file", str(totp)])
    assert exc.value.code == 2


def test_a_rerun_on_a_finished_setup_changes_nothing_and_exits_0(tmp_path, files, monkeypatch, capsys):
    no_terminal(monkeypatch)
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    before = snapshot(d)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 0
    assert "already initialised" in capsys.readouterr().out
    assert snapshot(d) == before
    assert admin_row(d) is not None


def test_a_rerun_with_different_settings_is_refused_naming_them(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    capsys.readouterr()
    assert main(init_args(d, pw, totp, origin="other.test/acme")) == 1
    err = capsys.readouterr().err
    assert "origin" in err
    assert ServerConfig.load(d).origin == "x.test/acme"


def test_check_exits_0_only_for_a_finished_setup_and_creates_nothing(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    assert main(["--data-dir", str(d), "init", "--check"]) == 1
    assert not d.exists()
    d.mkdir()
    assert main(["--data-dir", str(d), "init", "--check"]) == 1
    assert list(d.iterdir()) == []
    assert main(init_args(d, pw, totp)) == 0
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    os.unlink(ServerConfig.load(d).seal_cert)  # a damaged setup is not complete
    capsys.readouterr()
    assert main(["--data-dir", str(d), "init", "--check"]) == 1
    assert "seal" in capsys.readouterr().out


def listing(d: Path) -> dict[str, tuple[int, int]]:
    return {str(p.relative_to(d)): (p.stat().st_size, p.stat().st_mtime_ns) for p in sorted(d.rglob("*"))}


def init_in_subprocess(args):
    """Init in its own process, so every database connection is closed and the files are settled."""
    env = {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *args], capture_output=True, text=True, env=env,
                          timeout=120)
    assert proc.returncode == 0, proc.stderr


def test_check_cannot_create_a_ledger_key_even_if_one_vanishes_after_a_look(tmp_path, files, monkeypatch, capsys):
    pw, totp = files
    d = tmp_path / "d"
    init_in_subprocess(init_args(d, pw, totp))
    key = ServerConfig.load(d).ledger_key
    key.unlink()
    before = listing(d)
    # The key "was there" at the first look and is gone at the second: --check must still only load.
    real_exists = Path.exists
    monkeypatch.setattr(Path, "is_file", lambda self: True if self == key else real_exists(self))
    monkeypatch.setattr(Path, "exists", lambda self: False if self == key else real_exists(self))
    capsys.readouterr()
    assert main(["--data-dir", str(d), "init", "--check"]) == 1
    assert "ledger key" in capsys.readouterr().out
    monkeypatch.undo()
    assert not key.exists()
    assert listing(d) == before


def test_check_works_on_a_read_only_data_directory_and_writes_nothing(tmp_path, files):
    pw, totp = files
    d = tmp_path / "d"
    init_in_subprocess(init_args(d, pw, totp))
    before = listing(d)
    dirs = [d, d / "keys"]
    for directory in dirs:
        os.chmod(directory, 0o500)
    try:
        assert main(["--data-dir", str(d), "init", "--check"]) == 0
    finally:
        for directory in dirs:
            os.chmod(directory, 0o700)
    assert listing(d) == before


# ── killed part-way ──────────────────────────────────────────────────────────

KILLER = textwrap.dedent("""
    import os, signal, sys

    from bpc.server import setup

    where, name = sys.argv[1].split(":")
    steps = []
    for step, fn in setup.INIT_STEPS:
        if step == name:
            def fn(req, _fn=fn, _where=where):
                if _where == "before":
                    os.kill(os.getpid(), signal.SIGKILL)
                _fn(req)
                os.kill(os.getpid(), signal.SIGKILL)
        steps.append((step, fn))
    assert any(step == name for step, _ in steps), name
    setup.INIT_STEPS = tuple(steps)

    from bpc.server.cli import main

    sys.exit(main(sys.argv[2:]))
""")

MID_WRITE_KILLER = textwrap.dedent("""
    import os, signal, sys

    fn_name, nth = sys.argv[1].split(":")
    calls = {"n": 0}
    real = getattr(os, fn_name)

    def killing(*a, **k):
        calls["n"] += 1
        if calls["n"] == int(nth):
            os.kill(os.getpid(), signal.SIGKILL)  # the temporary file is written; the real name is not
        return real(*a, **k)

    setattr(os, fn_name, killing)

    from bpc.server.cli import main

    sys.exit(main(sys.argv[2:]))
""")


def run_killed(tmp_path, script, point, args):
    path = tmp_path / "killer.py"
    path.write_text(script)
    env = {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}
    proc = subprocess.run([sys.executable, str(path), point, *args], capture_output=True, text=True, env=env,
                          timeout=120)
    assert proc.returncode == -signal.SIGKILL, (point, proc.returncode, proc.stdout, proc.stderr)


def assert_finished(d: Path) -> None:
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    cfg = ServerConfig.load(d)
    FileSigner.load_or_create(cfg.ledger_key)
    from bpc.docs.seal import check_key_permissions, load_certificate
    from cryptography.hazmat.primitives import serialization

    check_key_permissions(cfg.seal_key)
    key = serialization.load_pem_private_key(cfg.seal_key.read_bytes(), password=None)
    assert load_certificate(cfg.seal_cert).public_key().public_numbers() == key.public_key().public_numbers()
    con = sqlite3.connect(f"file:{cfg.store_db}?mode=ro", uri=True)
    assert con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
    assert (d / setup.INIT_RECORD_NAME).is_file()  # kept: later reruns compare the credential files with it
    assert not [p.name for p in d.rglob("*") if p.name.endswith(".partial")]
    row = admin_row(d)
    assert check_password(PASSWORD, row["password_hash"]) and bytes(row["totp_secret"]) == SECRET


def kill_points():
    names = [name for name, _ in setup.INIT_STEPS]
    return [f"before:{names[0]}"] + [f"after:{n}" for n in names]


@pytest.mark.parametrize("point", kill_points())
def test_a_setup_killed_between_any_two_steps_is_finished_by_the_same_command(tmp_path, files, monkeypatch, point):
    pw, totp = files
    d = tmp_path / "d"
    args = init_args(d, pw, totp)
    run_killed(tmp_path, KILLER, point, args)
    killed_files = snapshot(d) if d.exists() else {}
    if point != "after:finish":
        assert main(["--data-dir", str(d), "init", "--check"]) == 1
    no_terminal(monkeypatch)
    assert main(args) == 0
    assert_finished(d)
    after = snapshot(d)
    for name in ("keys/ledger-ed25519.pem", "keys/seal-p256.pem", "keys/seal.crt"):
        if name in killed_files:  # a key made before the kill is the key the finished setup uses
            assert after[name] == killed_files[name], name
    assert main(args) == 0  # and once finished, a rerun is a no-op


@pytest.mark.parametrize("point", ["link:1", "link:2", "link:3", "link:4", "replace:1", "replace:2"])
def test_a_setup_killed_in_the_middle_of_writing_a_file_leaves_no_half_file(tmp_path, files, point):
    pw, totp = files
    d = tmp_path / "d"
    args = init_args(d, pw, totp)
    run_killed(tmp_path, MID_WRITE_KILLER, point, args)
    for p in d.rglob("*"):
        if p.is_file() and p.suffix in (".pem", ".crt"):
            assert p.read_bytes().rstrip().endswith(b"-----"), p  # a whole PEM file or none
    assert main(args) == 0
    assert_finished(d)


def test_a_rerun_with_other_settings_does_not_finish_a_killed_setup(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:seal", init_args(d, pw, totp))
    capsys.readouterr()
    assert main(init_args(d, pw, totp, origin="other.test/acme")) == 1
    assert "origin" in capsys.readouterr().err
    assert not (d / "bpcd.json").exists()


def test_a_rerun_with_another_password_does_not_take_over_the_admin_of_a_killed_setup(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:admin", init_args(d, pw, totp))
    pw.write_text("a different long password")
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert "admin@acme.test" in capsys.readouterr().err
    assert not (d / "bpcd.json").exists()


# ── review finding 1: the setup commits to its credentials ───────────────────


def write_other(path: Path, text: str) -> None:
    path.write_text(text)  # an existing 0600 file keeps its mode


def other_totp() -> str:
    return base64.b32encode(bytes(range(100, 120))).decode()


@pytest.mark.parametrize("which", ["password", "totp"])
def test_a_killed_setup_is_not_finished_with_other_credential_files(tmp_path, files, capsys, which):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:settings", init_args(d, pw, totp))
    if which == "password":
        write_other(pw, "a different long password")
    else:
        write_other(totp, other_totp())
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    err = capsys.readouterr().err
    assert ("admin password" if which == "password" else "TOTP secret") in err
    assert "a different long password" not in err and other_totp() not in err
    assert not (d / "bpcd.json").exists()
    assert setup.interrupted_admin_exists(ServerConfig(data_dir=d, origin="x.test/acme", org_name="Acme",
                                                       public_url="https://x.test"), "admin@acme.test") is False


@pytest.mark.parametrize("which", ["password", "totp"])
def test_a_finished_setup_refuses_other_credential_files(tmp_path, files, capsys, which):
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    before = snapshot(d)
    if which == "password":
        write_other(pw, "a different long password")
    else:
        write_other(totp, other_totp())
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    err = capsys.readouterr().err
    assert ("admin password" if which == "password" else "TOTP secret") in err
    assert snapshot(d) == before


def test_the_init_record_is_kept_private_and_holds_no_secret(tmp_path, files):
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    record = d / setup.INIT_RECORD_NAME
    assert stat.S_IMODE(os.stat(record).st_mode) == 0o600
    text = record.read_text()
    assert PASSWORD not in text and totp.read_text().strip() not in text
    assert base64.b64encode(SECRET).decode() not in text and SECRET.hex() not in text
    assert '"scrypt$' in text  # the same salted KDF hash the admin record holds
    assert admin_row(d)["password_hash"] in text


def test_a_password_changed_after_setup_does_not_break_the_unchanged_rerun(tmp_path, files):
    """The rerun compares the files with what init recorded, not with the live admin record."""
    from bpc.server.auth import hash_password

    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    con = sqlite3.connect(ServerConfig.load(d).store_db)
    con.execute("UPDATE users SET password_hash = ?, totp_secret = ? WHERE email = ?",
                (hash_password("changed later in the portal"), os.urandom(20), "admin@acme.test"))
    con.commit()
    con.close()
    assert main(init_args(d, pw, totp)) == 0


# ── re-review: the init record cannot be removed, corrupted or swapped ──────


def everything(d: Path) -> dict[str, bytes]:
    """Every file under the data directory with its bytes (the lock file only holds the last pid)."""
    return {str(p.relative_to(d)): p.read_bytes() for p in sorted(d.rglob("*"))
            if p.is_file() and p.name != "bpcd.lock"}


def stop_after(tmp_path, d, pw, totp, step):
    args = init_args(d, pw, totp)
    if step == "finish":
        init_in_subprocess(args)
    else:
        run_killed(tmp_path, KILLER, f"after:{step}", args)


@pytest.mark.parametrize("step", ["ledger-key", "seal", "admin", "finish"])
@pytest.mark.parametrize("files_used", ["same", "different"])
def test_a_deleted_init_record_is_refused_once_a_later_step_left_anything(tmp_path, files, capsys, step, files_used):
    pw, totp = files
    d = tmp_path / "d"
    stop_after(tmp_path, d, pw, totp, step)
    (d / setup.INIT_RECORD_NAME).unlink()
    if files_used == "different":
        write_other(pw, "a different long password")
        write_other(totp, other_totp())
    before = everything(d)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    err = capsys.readouterr().err
    assert setup.INIT_RECORD_NAME in err
    if step != "finish":
        assert "restore" in err and "start over" in err
    assert everything(d) == before


def test_a_record_deleted_right_after_the_first_step_leaves_nothing_to_protect(tmp_path, files):
    """After only the settings step the data directory holds no key, seal or admin: a fresh start is fine."""
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:settings", init_args(d, pw, totp))
    (d / setup.INIT_RECORD_NAME).unlink()
    write_other(pw, "a different long password")
    assert main(init_args(d, pw, totp)) == 0
    assert check_password("a different long password", admin_row(d)["password_hash"])


@pytest.mark.parametrize("step", ["ledger-key", "seal", "admin"])
def test_an_unreadable_init_record_is_refused_naming_the_recovery(tmp_path, files, capsys, step):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, f"after:{step}", init_args(d, pw, totp))
    (d / setup.INIT_RECORD_NAME).write_text("{not json")
    before = everything(d)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    err = capsys.readouterr().err
    assert setup.INIT_RECORD_NAME in err and "restore" in err and "start over" in err
    assert everything(d) == before


def test_an_unknown_file_in_the_data_directory_blocks_a_fresh_record(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    (d / "ledger.sqlite").write_bytes(b"someone else's ledger")
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert "ledger.sqlite" in capsys.readouterr().err
    assert not (d / setup.INIT_RECORD_NAME).exists()


@pytest.mark.parametrize("stop", ["seal", "finish"])
def test_a_record_from_another_data_directory_is_refused(tmp_path, files, capsys, stop):
    """Both setups use the same settings; only the swapped record and the other setup's files match."""
    pw, totp = files
    a, b = tmp_path / "a", tmp_path / "b"
    b_pw, b_totp = tmp_path / "secrets" / "b-pw", tmp_path / "secrets" / "b-totp"
    b_pw.write_text("the other setup's password")
    b_totp.write_text(other_totp())
    for f in (b_pw, b_totp):
        os.chmod(f, 0o600)
    stop_after(tmp_path, a, pw, totp, stop)
    stop_after(tmp_path, b, b_pw, b_totp, stop)
    (a / setup.INIT_RECORD_NAME).write_bytes((b / setup.INIT_RECORD_NAME).read_bytes())
    before = everything(a)
    capsys.readouterr()
    assert main(init_args(a, b_pw, b_totp)) == 1
    err = capsys.readouterr().err
    assert setup.INIT_RECORD_NAME in err and "ledger key" in err
    assert everything(a) == before


def test_the_record_carries_the_ledger_key_id(tmp_path, files):
    pw, totp = files
    d = tmp_path / "d"
    assert main(init_args(d, pw, totp)) == 0
    import json

    record = json.loads((d / setup.INIT_RECORD_NAME).read_text())
    assert record["ledger_kid"] == FileSigner.load(ServerConfig.load(d).ledger_key).kid


# ── the interactive path keeps working, and resumes too ──────────────────────


def test_an_interrupted_interactive_setup_resumes_with_the_password_only(tmp_path, monkeypatch, capsys):
    from bpc.server import cli

    seen = []
    real_uri = cli.totp_uri
    monkeypatch.setattr(cli, "totp_uri", lambda secret, **kw: (seen.append(secret), real_uri(secret, **kw))[1])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    import time

    monkeypatch.setattr("builtins.input", lambda prompt="": totp_at(seen[-1], int(time.time())))
    d = tmp_path / "d"
    args = ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test"]

    def killed(_req):
        raise KeyboardInterrupt

    monkeypatch.setattr(setup, "INIT_STEPS", tuple((n, killed if n == "finish" else f) for n, f in setup.INIT_STEPS))
    with pytest.raises(KeyboardInterrupt):
        main(args)
    monkeypatch.undo()
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    no_input = []
    monkeypatch.setattr("builtins.input", lambda prompt="": no_input.append(prompt) or "")
    capsys.readouterr()
    assert main(args) == 0
    assert no_input == []  # the authenticator enrolled in the first run is kept: no new code is asked for
    assert "interrupted" in capsys.readouterr().out
    assert bytes(admin_row(d)["totp_secret"]) == seen[0]
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    # Without the setup files, init on a finished setup still refuses, as it always has.
    assert main(args) == 1


def test_an_interactive_setup_killed_before_its_admin_exists_takes_the_new_enrolment(tmp_path, monkeypatch):
    """A person at the terminal chooses a password and enrols again; that replaces what was recorded.
    Only before an admin exists, and never for credential files."""
    import time

    from bpc.server import cli

    seen = []
    real_uri = cli.totp_uri
    monkeypatch.setattr(cli, "totp_uri", lambda secret, **kw: (seen.append(secret), real_uri(secret, **kw))[1])
    monkeypatch.setattr("builtins.input", lambda prompt="": totp_at(seen[-1], int(time.time())))
    d = tmp_path / "d"
    args = ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test"]
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "the first long password")

    def killed(_req):
        raise KeyboardInterrupt

    steps = setup.INIT_STEPS
    monkeypatch.setattr(setup, "INIT_STEPS", tuple((n, killed if n == "ledger-key" else f) for n, f in steps))
    with pytest.raises(KeyboardInterrupt):
        main(args)
    monkeypatch.setattr(setup, "INIT_STEPS", steps)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "the second long password")
    assert main(args) == 0
    row = admin_row(d)
    assert check_password("the second long password", row["password_hash"])
    assert bytes(row["totp_secret"]) == seen[-1] != seen[0]


def test_interactive_resume_refuses_the_wrong_password(tmp_path, files, monkeypatch, capsys):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:admin", init_args(d, pw, totp))
    from bpc.server import cli

    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "not the admin password")
    capsys.readouterr()
    assert main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "admin@acme.test"]) == 1
    assert "admin@acme.test" in capsys.readouterr().err
    assert not (d / "bpcd.json").exists()


def test_the_key_files_are_not_world_readable_while_being_written(tmp_path, files):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, MID_WRITE_KILLER, "link:2", init_args(d, pw, totp))  # the ledger key
    partial = [p for p in d.rglob("*.partial")]
    assert partial, "the killed run left its temporary key file"
    for p in partial:
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


# ── final review finding 4: killed after the admin row commits, before the WAL checkpoint ──

CHECKPOINT_KILLER = textwrap.dedent("""
    import os, signal, sys

    from bpc.server.store import Store

    def killed(self):
        os.kill(os.getpid(), signal.SIGKILL)  # the admin row is committed, but only in the write-ahead log

    Store.checkpoint_wal = killed

    from bpc.server.cli import main

    sys.exit(main(sys.argv[2:]))
""")


def kill_after_the_admin_commit(tmp_path, d, pw, totp):
    run_killed(tmp_path, CHECKPOINT_KILLER, "checkpoint", init_args(d, pw, totp))
    assert not (d / "bpcd.json").exists()
    db = ServerConfig(data_dir=d, origin="x.test/acme", org_name="Acme", public_url="https://x.test").store_db
    wal = db.with_name(db.name + "-wal")
    assert wal.is_file() and wal.stat().st_size > 0, "the kill did not land between the commit and the checkpoint"
    con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)  # the database file alone, without the WAL
    try:
        in_file = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    except sqlite3.Error:
        in_file = 0  # not even the table reached the file
    finally:
        con.close()
    assert in_file == 0, "the admin row already reached the database file"


def test_an_interactive_rerun_finishes_a_setup_killed_before_the_admin_row_reached_the_database_file(
        tmp_path, files, monkeypatch, capsys):
    """The admin exists (in the WAL): the rerun must see it, ask only for its password, keep the recorded
    credentials and finish. It must not enrol again, replace the record and then refuse at the admin step."""
    from bpc.server import cli

    pw, totp = files
    d = tmp_path / "d"
    kill_after_the_admin_commit(tmp_path, d, pw, totp)
    record_before = (d / setup.INIT_RECORD_NAME).read_bytes()
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    asked = []
    seen = []
    real_uri = cli.totp_uri
    monkeypatch.setattr(cli, "totp_uri", lambda secret, **kw: (seen.append(secret), real_uri(secret, **kw))[1])
    import time

    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or totp_at(seen[-1], int(time.time())))
    capsys.readouterr()
    code = main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "admin@acme.test"])
    out = capsys.readouterr()
    assert code == 0, out.err
    assert asked == [] and seen == []  # no new enrolment: the admin and their authenticator exist
    assert "interrupted" in out.out
    assert (d / setup.INIT_RECORD_NAME).read_bytes() == record_before  # the recorded credentials are kept
    row = admin_row(d)
    assert check_password(PASSWORD, row["password_hash"]) and bytes(row["totp_secret"]) == SECRET
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    assert main(init_args(d, pw, totp)) == 0  # and the unattended command still confirms it


def test_an_unattended_rerun_finishes_a_setup_killed_before_the_admin_row_reached_the_database_file(
        tmp_path, files, monkeypatch):
    no_terminal(monkeypatch)
    pw, totp = files
    d = tmp_path / "d"
    kill_after_the_admin_commit(tmp_path, d, pw, totp)
    init_in_subprocess(init_args(d, pw, totp))  # the rerun is its own process, as on a platform
    # --check reads the database file without its WAL (it writes nothing): the row must be in the file.
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    assert_finished(d)


def test_a_resume_killed_again_after_its_last_step_leaves_the_admin_in_the_database_file(tmp_path, files):
    """The resume finds the admin row (in the WAL) and is itself killed once bpcd.json is written: no
    connection closes, so nothing checkpoints at exit. --check and the finished-setup rerun read the
    database file without its WAL; they must still find the admin."""
    pw, totp = files
    d = tmp_path / "d"
    kill_after_the_admin_commit(tmp_path, d, pw, totp)
    run_killed(tmp_path, KILLER, "after:finish", init_args(d, pw, totp))
    assert (d / "bpcd.json").exists()
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
    assert main(init_args(d, pw, totp)) == 0


@pytest.mark.parametrize("point", [p for p in kill_points() if p != "after:finish"] + ["checkpoint"])
def test_an_interactive_rerun_finishes_a_setup_killed_at_any_point(tmp_path, files, monkeypatch, point):
    """Before the admin row exists the person enrols again (and that replaces the record); from the commit
    on, the existing admin and authenticator are kept and only the password is asked."""
    import time

    from bpc.server import cli

    pw, totp = files
    d = tmp_path / "d"
    if point == "checkpoint":
        kill_after_the_admin_commit(tmp_path, d, pw, totp)
    else:
        run_killed(tmp_path, KILLER, point, init_args(d, pw, totp))
    admin_committed = point in ("checkpoint", "after:admin")
    seen = []
    real_uri = cli.totp_uri
    monkeypatch.setattr(cli, "totp_uri", lambda secret, **kw: (seen.append(secret), real_uri(secret, **kw))[1])
    monkeypatch.setattr("builtins.input", lambda prompt="": totp_at(seen[-1], int(time.time())))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    assert main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "admin@acme.test"]) == 0
    assert (seen == []) == admin_committed
    assert bytes(admin_row(d)["totp_secret"]) == (SECRET if admin_committed else seen[-1])
    assert main(["--data-dir", str(d), "init", "--check"]) == 0


# ── the same reader everywhere: a resumed ledger-key step ────────────────────


def test_a_resume_refuses_a_group_readable_ledger_key_with_serves_message(tmp_path, files, capsys):
    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:ledger-key", init_args(d, pw, totp))
    key = ServerConfig(data_dir=d, origin="o", org_name="o", public_url="https://o").ledger_key
    os.chmod(key, 0o640)
    from bpc.core.signing import KeyringError

    with pytest.raises(KeyringError) as by_serve:
        FileSigner.load_or_create(key)  # what `bpcd serve` loads the key with
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert str(by_serve.value) in capsys.readouterr().err
    assert not (d / "bpcd.json").exists()


def test_a_resume_never_binds_the_record_to_a_symlinked_ledger_key(tmp_path, files, capsys):
    """Killed before the ledger-key step: a key planted at its name through a symlink is refused."""
    import json

    pw, totp = files
    d = tmp_path / "d"
    run_killed(tmp_path, KILLER, "after:settings", init_args(d, pw, totp))
    key = ServerConfig(data_dir=d, origin="o", org_name="o", public_url="https://o").ledger_key
    elsewhere = tmp_path / "elsewhere.pem"
    FileSigner.load_or_create(elsewhere)
    key.symlink_to(elsewhere)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert "symbolic link" in capsys.readouterr().err
    assert "ledger_kid" not in json.loads((d / setup.INIT_RECORD_NAME).read_text())


def test_the_resume_probe_writes_nothing_to_the_database(tmp_path, files):
    pw, totp = files
    d = tmp_path / "d"
    kill_after_the_admin_commit(tmp_path, d, pw, totp)
    cfg = ServerConfig(data_dir=d, origin="x.test/acme", org_name="Acme", public_url="https://x.test")
    db = cfg.store_db
    before = {p.name: p.read_bytes() for p in d.iterdir() if p.name.startswith(db.name)}
    assert setup.interrupted_admin_exists(cfg, "admin@acme.test")
    assert not setup.interrupted_admin_exists(cfg, "someone@acme.test")
    after = {p.name: p.read_bytes() for p in d.iterdir() if p.name.startswith(db.name)}
    assert after[db.name] == before[db.name] and after[db.name + "-wal"] == before[db.name + "-wal"]
