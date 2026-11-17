"""`bpcd init`: the data directory, keys, seal and first admin, in steps that a rerun can finish.

Every step either finds its work done or does it, and every file is written under a temporary name
and then linked or renamed into place, so a setup killed at any moment leaves whole files only.
Running the same `bpcd init` again finishes it. bpcd.json is written last: it marks a finished
setup, and every other bpcd command refuses to run without it.

From its first step a setup keeps an init record, bpcd.init.json (0600), and keeps it once the setup
is finished: the settings, the admin email, the admin password's scrypt hash (the same one the admin
record gets) and a salted HMAC-SHA256 verifier of the TOTP secret. Every rerun, of an interrupted or
a finished setup, is compared with it, so a setup is never finished, or confirmed, with other
settings or other credential files. A password the admin changes later does not matter: reruns
compare with what init recorded, never with the live admin record. No secret is written there.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.signing import (OWNER_ONLY_MODE, FileSigner, KeyringError, PrivateFileError, UnsafeDirectoryError,
                            data_directory_problem, directory_problem, ensure_directory, read_private_file, replace_file,
                            temporary_glob, write_new_file)
from ..docs.seal import ensure_seal
from .auth import check_password, hash_password
from .config import CONFIG_NAME, ConfigError, ServerConfig
from .store import Store, database_link_problem, established_ledger_recorded

MIN_PASSWORD = 12
INIT_RECORD_NAME = "bpcd.init.json"
MAX_INIT_RECORD = 65536  # a record is about 1 KiB: settings, an email, a scrypt hash, a verifier, a key id


class SetupError(ValueError):
    pass


@dataclass
class InitRequest:
    cfg: ServerConfig
    admin_email: str
    password: str
    # None only when resuming a setup whose admin an interrupted run already created: keep that secret.
    totp_secret: bytes | None
    # True only for an interactive run that enrolled a new authenticator before any admin exists: a person
    # at the terminal chose a password and enrolled again, so the recorded verifiers are replaced.
    renew_credentials: bool = False


def totp_verifier(secret: bytes, *, salt: bytes | None = None) -> dict[str, str]:
    """A salted, keyed check value of a TOTP secret (the secret is random, 16+ bytes, so no KDF is needed)."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    return {"salt": base64.b64encode(salt).decode("ascii"),
            "hmac_sha256": hmac.new(salt, secret, hashlib.sha256).hexdigest()}


def totp_matches(secret: bytes, verifier: Any) -> bool:
    try:
        salt = base64.b64decode(verifier["salt"], validate=True)
        want = bytes.fromhex(verifier["hmac_sha256"])
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(hmac.new(salt, secret, hashlib.sha256).digest(), want)


def recovery(data_dir: Path) -> str:
    return (f"restore {INIT_RECORD_NAME} from a backup of {data_dir}, or start over: remove {data_dir} "
            "(or empty it) and run init again")


def read_init_record(data_dir: Path) -> dict[str, Any] | None:
    """The init record, or None if nothing is at its path. Read with read_private_file: one descriptor,
    never through a symlink (a dangling one is refused, not taken for a missing record), a regular file
    of at most MAX_INIT_RECORD bytes, owner only (OWNER_ONLY_MODE). Owner only because bpcd itself always
    writes it 0600 (write_new_file and replace_file in the steps below): reader and writer agree."""
    path = data_dir / INIT_RECORD_NAME
    try:
        raw = read_private_file(path, what="init record", max_size=MAX_INIT_RECORD, forbidden_mode=OWNER_ONLY_MODE)
    except PrivateFileError as exc:
        if exc.missing:
            return None
        raise SetupError(f"{exc}; {recovery(data_dir)}") from None
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise SetupError(f"the init record {path} cannot be read; {recovery(data_dir)}") from None
    wrong = ["the whole file"] if not isinstance(body, dict) else malformed_fields(body)
    if wrong:
        raise SetupError(f"the init record {path} is not an init record (bad or missing: {', '.join(wrong)}); "
                         f"{recovery(data_dir)}")
    return body


_SCRYPT_HASH = re.compile(r"scrypt\$[1-9][0-9]*\$[1-9][0-9]*\$[1-9][0-9]*\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*")


def _is_base64(text: Any, *, min_bytes: int) -> bool:
    try:
        return isinstance(text, str) and len(base64.b64decode(text, validate=True)) >= min_bytes
    except ValueError:
        return False


def malformed_fields(body: dict[str, Any]) -> list[str]:
    """The fields of an init record that are missing or not what init writes, by name (never by value).
    Every record has them from the first step on, except ledger_kid, which the ledger-key step adds."""
    wrong = []
    if not isinstance(body.get("config"), dict):
        wrong.append("config")
    if not isinstance(body.get("admin_email"), str) or not body["admin_email"]:
        wrong.append("admin_email")
    password_hash = body.get("admin_password_scrypt")
    if not isinstance(password_hash, str) or not _SCRYPT_HASH.fullmatch(password_hash):
        wrong.append("admin_password_scrypt")
    verifier = body.get("totp_verifier")
    if not (isinstance(verifier, dict) and _is_base64(verifier.get("salt"), min_bytes=16)
            and isinstance(verifier.get("hmac_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", verifier["hmac_sha256"])):
        wrong.append("totp_verifier")
    if "ledger_kid" in body and (not isinstance(body["ledger_kid"], str) or not body["ledger_kid"]):
        wrong.append("ledger_kid")
    return wrong


_MKSTEMP_PART = "[a-z0-9_]{8}"  # tempfile's random part: 8 of abcdefghijklmnopqrstuvwxyz0123456789_


def _is_own_temporary(directory: Path, name: str, targets: tuple[str, ...]) -> bool:
    """A regular file named exactly as bpcd's temporary writer names one for a file init writes here."""
    pattern = "|".join(re.escape(t) for t in targets)
    if not re.fullmatch(rf"\.(?:{pattern})\.{_MKSTEMP_PART}\.partial", name):
        return False
    try:
        return stat.S_ISREG(os.lstat(directory / name).st_mode)
    except FileNotFoundError:
        return True  # removed meanwhile: nothing there


def later_step_artifacts(cfg: ServerConfig) -> list[str]:
    """What, besides the init record, is in the data directory: anything a later step makes, or a file init
    did not make. Only the lock file, an empty keys directory and bpcd's own temporary files may be there
    before the first step writes a fresh record."""
    found = []
    top = (CONFIG_NAME, INIT_RECORD_NAME)
    keys = (cfg.ledger_key.name, cfg.seal_key.name, cfg.seal_cert.name)
    if cfg.data_dir.is_dir():
        for entry in sorted(os.listdir(cfg.data_dir)):
            if entry in (INIT_RECORD_NAME, "bpcd.lock") or _is_own_temporary(cfg.data_dir, entry, top):
                continue
            if entry == "keys" and cfg.keys_dir.is_dir() and not cfg.keys_dir.is_symlink():
                continue
            found.append(entry)
    if cfg.keys_dir.is_dir() and not cfg.keys_dir.is_symlink():
        found += [f"keys/{e}" for e in sorted(os.listdir(cfg.keys_dir))
                  if not _is_own_temporary(cfg.keys_dir, e, keys)]
    return found  # a keys entry that is not a real directory was listed above


def binding_problem(cfg: ServerConfig, record: dict[str, Any]) -> str | None:
    """Why the record does not belong to this data directory, or None. The record carries the id of the
    ledger key from the ledger-key step on; a key whose id differs means the record came from elsewhere."""
    kid = record.get("ledger_kid")
    key_there = cfg.ledger_key.exists() or cfg.ledger_key.is_symlink()
    if kid is None:
        # Only the ledger key may exist yet: a kill between writing it and recording its id.
        beyond = [a for a in later_step_artifacts(cfg) if a != f"keys/{cfg.ledger_key.name}"]
        return f"it names no ledger key, but {', '.join(beyond)} exist" if beyond else None
    if not key_there:
        return "it names a ledger key that is missing"
    try:
        actual = FileSigner.load(cfg.ledger_key).kid
    except KeyringError as exc:
        return f"the ledger key cannot be loaded ({exc})"
    return None if hmac.compare_digest(str(kid), actual) else "it names another ledger key"


def credential_differences(record: dict[str, Any], password: str, totp_secret: bytes | None) -> list[str]:
    """Which credentials differ from what init recorded, by name (never by value)."""
    differ = []
    stored = record.get("admin_password_scrypt")
    if not isinstance(stored, str) or not check_password(password, stored):
        differ.append("admin password")
    if totp_secret is not None and not totp_matches(totp_secret, record.get("totp_verifier")):
        differ.append("TOTP secret")
    return differ


def _record(req: InitRequest, password_hash: str) -> dict[str, Any]:
    body: dict[str, Any] = {"config": req.cfg.settings(), "admin_email": req.admin_email.lower(),
                            "admin_password_scrypt": password_hash}
    if req.totp_secret is not None:
        body["totp_verifier"] = totp_verifier(req.totp_secret)
    return body


def _encode(body: dict[str, Any]) -> bytes:
    return (json.dumps(body, indent=2, sort_keys=True) + "\n").encode()


def _flat(body: dict) -> dict[str, object]:  # type: ignore[type-arg]
    config = body.get("config") if isinstance(body.get("config"), dict) else {}
    return {**config, "admin_email": body.get("admin_email")}


def _step_settings(req: InitRequest) -> None:
    path = req.cfg.data_dir / INIT_RECORD_NAME
    have = read_init_record(req.cfg.data_dir)
    if have is None:
        # A fresh record only on an empty data directory: otherwise deleting the record would let a rerun
        # finish someone's setup with other settings and credentials.
        artifacts = later_step_artifacts(req.cfg)
        if artifacts:
            raise SetupError(f"the init record {path} is missing but {', '.join(artifacts)} exist; "
                             f"{recovery(req.cfg.data_dir)}")
        if req.totp_secret is None:
            raise SetupError(f"{path} is missing, so the interrupted setup cannot be resumed; give an "
                             "authenticator secret")
        write_new_file(path, _encode(_record(req, hash_password(req.password))), mode=0o600)
        return
    problem = binding_problem(req.cfg, have)
    if problem:
        raise SetupError(f"the init record {path} does not belong to this setup: {problem}; "
                         f"{recovery(req.cfg.data_dir)}")
    old, new = _flat(have), _flat(_record(req, ""))
    differ = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
    if differ:
        raise SetupError(f"an interrupted setup in {req.cfg.data_dir} was started with other settings "
                         f"({', '.join(differ)}); rerun it with the settings it started with")
    if req.renew_credentials:
        renewed = _record(req, hash_password(req.password))
        if "ledger_kid" in have:
            renewed["ledger_kid"] = have["ledger_kid"]
        replace_file(path, _encode(renewed), mode=0o600)
        return
    differ = credential_differences(have, req.password, req.totp_secret)
    if differ:
        raise SetupError(f"an interrupted setup in {req.cfg.data_dir} was started with another "
                         f"{' and '.join(differ)} for {req.admin_email}; rerun it with the files it started with")


def _step_ledger_key(req: InitRequest) -> None:
    key = req.cfg.ledger_key
    # A key that is there (anything at its name: a symlink counts, and is refused) is read the way
    # `init --check`, binding_problem and serve read it (FileSigner.load: one descriptor, owner only).
    # Only when nothing is there is one created; write_new_file never replaces one that appears meanwhile.
    signer = FileSigner.load(key) if os.path.lexists(key) else FileSigner.load_or_create(key)
    record = read_init_record(req.cfg.data_dir)
    if record is None:
        raise SetupError(f"the init record {req.cfg.data_dir / INIT_RECORD_NAME} is missing; "
                         f"{recovery(req.cfg.data_dir)}")
    if record.get("ledger_kid") is None:  # bind the record to this data directory's ledger key
        record["ledger_kid"] = signer.kid
        replace_file(req.cfg.data_dir / INIT_RECORD_NAME, _encode(record), mode=0o600)
    elif not hmac.compare_digest(str(record["ledger_kid"]), signer.kid):
        raise SetupError(f"the init record names another ledger key; {recovery(req.cfg.data_dir)}")


def _step_seal(req: InitRequest) -> None:
    ensure_seal(req.cfg.seal_key, req.cfg.seal_cert, org_name=req.cfg.org_name)


def _step_admin(req: InitRequest) -> None:
    record = read_init_record(req.cfg.data_dir) or {}
    # SQLite follows a link at the store's name (and puts its -wal/-shm next to the target) and fails on a
    # directory or FIFO with a traceback: whatever an interrupted setup left there must be a regular file.
    problem = database_link_problem(req.cfg.store_db)
    if problem:
        raise SetupError(f"refusing the store: {problem}")
    store = Store(req.cfg.store_db)
    row = store.user_auth_row(req.admin_email)
    if row is None:
        if req.totp_secret is None:
            raise SetupError(f"there is no admin {req.admin_email} to resume with; give an authenticator secret")
        password_hash = record.get("admin_password_scrypt")
        if not isinstance(password_hash, str) or not check_password(req.password, password_hash):
            raise SetupError(f"the init record does not match the admin password for {req.admin_email}")
        store.add_user(req.admin_email, password_hash, req.totp_secret, {"admin"})  # the hash init recorded
        store.checkpoint_wal()  # into the database file, where `init --check` reads it without writing
        return
    same_secret = req.totp_secret is None or hmac.compare_digest(bytes(row["totp_secret"]), req.totp_secret)
    if "admin" not in json.loads(row["roles"]) or not check_password(req.password, row["password_hash"]) \
            or not same_secret:
        raise SetupError(f"user {req.admin_email} already exists with another password, authenticator secret or "
                         "roles; refusing to finish the setup with it")
    # A run killed between the commit and the checkpoint above left the row in the WAL only: move it into the
    # file now, before bpcd.json marks the setup finished, so a kill after this step loses nothing for the
    # readers that see the file alone (`init --check`, the finished-setup rerun).
    store.checkpoint_wal()


def _step_finish(req: InitRequest) -> None:
    req.cfg.save()
    remove_leftovers(req.cfg)


# Run in this order. Each is idempotent; a rerun after a kill between any two of them finishes the setup.
INIT_STEPS: tuple[tuple[str, Callable[[InitRequest], None]], ...] = (
    ("settings", _step_settings),
    ("ledger-key", _step_ledger_key),
    ("seal", _step_seal),
    ("admin", _step_admin),
    ("finish", _step_finish),
)


def _make_root(root: Path) -> None:
    """Create the data directory 0700, or take the one there, and make it 0700 through a descriptor opened
    without following a link: it must be a real directory of bpcd's user (ServerConfig resolved the
    operator's link, if the data directory is one, so `root` is the target). Its parents are the
    operator's and are created as the umask gives them, as before."""
    root.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.mkdir(root, 0o700)
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise SetupError(f"refusing the data directory: {data_directory_problem(root) or exc.strerror}") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            raise SetupError(f"refusing the data directory: {root} belongs to uid {st.st_uid}, not to bpcd's user "
                             f"(uid {os.geteuid()}); chown it")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def run_init(req: InitRequest) -> None:
    """Set up a new server, or finish one that was interrupted. Refuses a finished setup."""
    from .app import directory_problems, single_process_lock

    cfg = req.cfg
    if (cfg.data_dir / CONFIG_NAME).exists():
        raise SetupError(f"{cfg.data_dir} is already initialised")
    if len(req.password) < MIN_PASSWORD:
        raise SetupError(f"password must be at least {MIN_PASSWORD} characters")
    _make_root(cfg.data_dir)
    try:
        ensure_directory(cfg.keys_dir, mode=0o700)
    except UnsafeDirectoryError as exc:
        raise SetupError(f"refusing the keys directory: {exc}") from None
    problems = directory_problems(cfg)  # the check serve and init --check run: nothing is written through a link
    if problems:
        raise SetupError(f"{cfg.data_dir}: " + "; ".join(problems))
    with single_process_lock(cfg.lock_file):  # one init at a time, and never while bpcd serves
        if (cfg.data_dir / CONFIG_NAME).exists():
            raise SetupError(f"{cfg.data_dir} is already initialised")
        for _name, step in INIT_STEPS:
            step(req)


# ── inspecting a setup without changing it ───────────────────────────────────


def _read_only_store(path: Path) -> sqlite3.Connection | None:
    """The store's database file, opened so that nothing is written: not even the -shm and -wal files a
    read-only WAL connection creates. `immutable=1` reads the database file only, without the write-ahead
    log, which is why the admin step moves its row into the file (Store.checkpoint_wal)."""
    if database_link_problem(path) or not path.is_file():  # a link is reported by the check, never read
        return None
    return sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)


def interrupted_admin_exists(cfg: ServerConfig, email: str) -> bool:
    """Whether an interrupted setup already created this admin. Writes nothing to the database.

    A setup killed after the admin row committed and before the admin step's checkpoint has the row in
    the write-ahead log only, which the immutable reader (`_read_only_store`) does not see. So this reads
    through a read-only connection that does read the WAL (`mode=ro`: no page is written, and a read-only
    connection never checkpoints or removes the WAL; SQLite may create or update the -shm index). Only an
    interactive init asks this, and it writes to the data directory anyway.
    """
    # Never through a link or into a directory the check refuses: SQLite would put its -shm next to the
    # target. Such a setup is refused by run_init, which this only precedes.
    if data_directory_problem(cfg.data_dir) or database_link_problem(cfg.store_db) or not cfg.store_db.is_file():
        return False
    con = sqlite3.connect(f"file:{cfg.store_db}?mode=ro", uri=True)
    try:
        return con.execute("SELECT 1 FROM users WHERE email = ? AND disabled_ts IS NULL",
                           (email.lower(),)).fetchone() is not None
    except sqlite3.Error:
        return False
    finally:
        con.close()


def setup_problems(data_dir: Path) -> list[str]:
    """What is missing from a finished setup; empty when it is complete. Reads only; creates nothing.

    First everything `bpcd serve` refuses to start on (app.startup_problems: the same list and loaders
    serve uses, so --check passes exactly when serve can start), then what only a finished setup needs and
    serve does not load: an enabled admin and the init record that makes the unattended init repeatable."""
    from .app import startup_problems

    try:
        cfg = ServerConfig.load(data_dir)  # the loader serve uses
    except (ConfigError, OSError, ValueError, TypeError) as exc:
        return [f"configuration: {exc}"]
    problems = startup_problems(cfg)
    con = _read_only_store(cfg.store_db)
    try:
        admins = 0 if con is None else sum(
            "admin" in json.loads(r[0]) for r in con.execute("SELECT roles FROM users WHERE disabled_ts IS NULL"))
    except (sqlite3.Error, ValueError):
        admins = 0
    finally:
        if con is not None:
            con.close()
    if not admins:
        problems.append("admin: no enabled admin user")
    problems += _init_record_problems(cfg)
    return problems


def _init_record_problems(cfg: ServerConfig) -> list[str]:
    """The kept init record is what makes the unattended init repeatable: it must be there, private, whole
    and bound to this data directory's ledger key. Reads only."""
    path = cfg.data_dir / INIT_RECORD_NAME
    try:
        record = read_init_record(cfg.data_dir)  # one descriptor, no symlink, owner only, well formed
    except SetupError as exc:
        return [f"init record: {exc}"]
    if record is None:
        return [f"init record: {path} is missing, so the unattended init cannot be repeated; "
                f"restore {INIT_RECORD_NAME} from a backup of {cfg.data_dir}"]
    problem = binding_problem(cfg, record)
    if problem:
        return [f"init record: {path} does not belong to this setup: {problem}; "
                f"restore {INIT_RECORD_NAME} from a backup of {cfg.data_dir}"]
    return []


def settle_databases(cfg: ServerConfig) -> None:
    """Move committed write-ahead-log changes into the store and ledger files, under the process lock (so
    never while bpcd serves). Only the unattended rerun does this; `init --check` writes nothing and refuses
    a database whose WAL is not empty. A database whose name, -wal, -shm or -journal is not a plain file
    (database_link_problem, the check Store and Ledger run before they connect) is not opened: SQLite
    would look for a hot journal there, follow a link, block on a FIFO. It is left for the check to refuse."""
    from .app import directory_problems, single_process_lock

    if directory_problems(cfg):  # nothing is written into a directory the check refuses; it reports it
        return
    with single_process_lock(cfg.lock_file):
        for db in (cfg.store_db, cfg.ledger_db):
            if database_link_problem(db) or not db.exists():  # judged right before the connection
                continue
            con = sqlite3.connect(db)
            try:
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                con.close()


def remember_established_ledger(cfg: ServerConfig) -> None:
    """Record, in the store, the ledger a sound finished setup has, if the store remembers none: an install
    from before bpcd remembered its ledger gets the row from the unattended rerun, as it would from its next
    start (app.open_services). Under the process lock, after the setup check passed (so both databases are
    plain files with settled write-ahead logs). A setup that was never started has no ledger: nothing is
    recorded, and nothing is opened for writing. `init --check` never comes here."""
    from ..core.ledger import stored_ledger_identity
    from .app import single_process_lock

    with single_process_lock(cfg.lock_file):
        identity = stored_ledger_identity(cfg.ledger_db)
        if identity is None or established_ledger_recorded(cfg.store_db) is not None:
            return
        store = Store(cfg.store_db)
        try:
            store.establish_ledger(identity)
            store.checkpoint_wal()  # into the database file, where `init --check` and serve read it
        finally:
            store.close()


def finished_setup_differences(requested: ServerConfig, names: list[str], admin_email: str) -> list[str]:
    """The settings, among `names`, in which a finished setup differs from the requested one."""
    current = ServerConfig.load(requested.data_dir).settings()
    wanted = requested.settings()
    differ = [n for n in names if current.get(n) != wanted.get(n)]
    if database_link_problem(requested.store_db):
        return differ  # never read through a link; the setup check that follows refuses it, naming it
    con = _read_only_store(requested.store_db)
    try:
        row = None if con is None else con.execute(
            "SELECT roles FROM users WHERE email = ? AND disabled_ts IS NULL", (admin_email.lower(),)).fetchone()
    finally:
        if con is not None:
            con.close()
    if row is None or "admin" not in json.loads(row[0]):
        differ.append("admin_email")
    return differ


def remove_leftovers(cfg: ServerConfig) -> None:
    """Remove the temporary files a killed write can leave. The init record stays (later reruns use it)."""
    targets = (cfg.data_dir / CONFIG_NAME, cfg.data_dir / INIT_RECORD_NAME, cfg.ledger_key, cfg.seal_key,
               cfg.seal_cert)
    for target in targets:
        if directory_problem(target.parent) or not target.parent.is_dir():  # never remove through a link
            continue
        for stale in target.parent.glob(temporary_glob(target)):  # only temporaries bpcd itself names
            with contextlib.suppress(FileNotFoundError):
                if stat.S_ISREG(os.lstat(stale).st_mode):
                    stale.unlink()
