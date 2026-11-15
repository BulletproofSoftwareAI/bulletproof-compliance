"""`bpcd init`: the data directory, keys, seal and first admin, in steps that a rerun can finish.

Every step either finds its work done or does it, and every file is written under a temporary name
and then linked or renamed into place, so a setup killed at any moment leaves whole files only.
Running the same `bpcd init` again finishes it. bpcd.json is written last: it marks a finished
setup, and every other bpcd command refuses to run without it.

From its first step a setup keeps its settings in bpcd.init.json, so a rerun with other settings is
refused instead of finishing one setup with the keys of another. No secret is written there.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import sqlite3
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..core.signing import FileSigner, KeyringError, temporary_glob, write_new_file
from ..docs.seal import SealError, check_key_permissions, ensure_seal, load_certificate, seal_matches
from .auth import check_password, hash_password
from .config import CONFIG_NAME, ConfigError, ServerConfig
from .store import Store

MIN_PASSWORD = 12
PENDING_NAME = "bpcd.init.json"


class SetupError(ValueError):
    pass


@dataclass
class InitRequest:
    cfg: ServerConfig
    admin_email: str
    password: str
    # None only when resuming a setup whose admin an interrupted run already created: keep that secret.
    totp_secret: bytes | None


def _pending(req: InitRequest) -> dict[str, object]:
    return {"config": req.cfg.settings(), "admin_email": req.admin_email.lower()}


def _flat(body: dict) -> dict[str, object]:  # type: ignore[type-arg]
    config = body.get("config") if isinstance(body.get("config"), dict) else {}
    return {**config, "admin_email": body.get("admin_email")}


def _step_settings(req: InitRequest) -> None:
    path = req.cfg.data_dir / PENDING_NAME
    want = _pending(req)
    if not path.exists():
        write_new_file(path, (json.dumps(want, indent=2, sort_keys=True) + "\n").encode(), mode=0o600)
        return
    try:
        have = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise SetupError(f"cannot read {path}, the settings of an interrupted setup: {exc}") from None
    if not isinstance(have, dict):
        raise SetupError(f"{path} does not hold the settings of an interrupted setup")
    old, new = _flat(have), _flat(want)
    differ = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
    if differ:
        raise SetupError(f"an interrupted setup in {req.cfg.data_dir} was started with other settings "
                         f"({', '.join(differ)}); rerun it with the settings it started with")


def _step_ledger_key(req: InitRequest) -> None:
    FileSigner.load_or_create(req.cfg.ledger_key)


def _step_seal(req: InitRequest) -> None:
    ensure_seal(req.cfg.seal_key, req.cfg.seal_cert, org_name=req.cfg.org_name)


def _step_admin(req: InitRequest) -> None:
    store = Store(req.cfg.store_db)
    row = store.user_auth_row(req.admin_email)
    if row is None:
        if req.totp_secret is None:
            raise SetupError(f"there is no admin {req.admin_email} to resume with; give an authenticator secret")
        store.add_user(req.admin_email, hash_password(req.password), req.totp_secret, {"admin"})
        store.checkpoint_wal()  # into the database file, where `init --check` reads it without writing
        return
    same_secret = req.totp_secret is None or hmac.compare_digest(bytes(row["totp_secret"]), req.totp_secret)
    if "admin" not in json.loads(row["roles"]) or not check_password(req.password, row["password_hash"]) \
            or not same_secret:
        raise SetupError(f"user {req.admin_email} already exists with another password, authenticator secret or "
                         "roles; refusing to finish the setup with it")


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


def run_init(req: InitRequest) -> None:
    """Set up a new server, or finish one that was interrupted. Refuses a finished setup."""
    from .app import single_process_lock

    cfg = req.cfg
    if (cfg.data_dir / CONFIG_NAME).exists():
        raise SetupError(f"{cfg.data_dir} is already initialised")
    if len(req.password) < MIN_PASSWORD:
        raise SetupError(f"password must be at least {MIN_PASSWORD} characters")
    cfg.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(cfg.data_dir, 0o700)
    cfg.keys_dir.mkdir(exist_ok=True, mode=0o700)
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
    if not path.is_file():
        return None
    return sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)


def interrupted_admin_exists(cfg: ServerConfig, email: str) -> bool:
    """Whether an interrupted setup already created this admin (read-only; creates nothing)."""
    con = _read_only_store(cfg.store_db)
    if con is None:
        return False
    try:
        return con.execute("SELECT 1 FROM users WHERE email = ? AND disabled_ts IS NULL",
                           (email.lower(),)).fetchone() is not None
    except sqlite3.Error:
        return False
    finally:
        con.close()


def setup_problems(data_dir: Path) -> list[str]:
    """What is missing from a finished setup; empty when it is complete. Reads only; creates nothing."""
    try:
        cfg = ServerConfig.load(data_dir)
    except (ConfigError, OSError, ValueError, TypeError) as exc:
        return [f"configuration: {exc}"]
    problems = []
    try:
        FileSigner.load(cfg.ledger_key)  # load only: --check never creates a key
    except (KeyringError, OSError, ValueError) as exc:
        problems.append(f"ledger key: {exc}")
    try:
        if not (cfg.seal_key.is_file() and cfg.seal_cert.is_file()):
            raise SealError(f"{cfg.seal_key.name} or {cfg.seal_cert.name} is missing from {cfg.keys_dir}")
        check_key_permissions(cfg.seal_key)
        key = serialization.load_pem_private_key(cfg.seal_key.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not seal_matches(key, load_certificate(cfg.seal_cert)):
            raise SealError(f"{cfg.seal_cert.name} does not certify {cfg.seal_key.name}")
    except (SealError, OSError, ValueError) as exc:
        problems.append(f"seal: {exc}")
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
    return problems


def finished_setup_differences(requested: ServerConfig, names: list[str], admin_email: str) -> list[str]:
    """The settings, among `names`, in which a finished setup differs from the requested one."""
    current = ServerConfig.load(requested.data_dir).settings()
    wanted = requested.settings()
    differ = [n for n in names if current.get(n) != wanted.get(n)]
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
    """Remove what a setup killed after writing bpcd.json can leave: its settings file and temporary files."""
    with contextlib.suppress(FileNotFoundError):
        (cfg.data_dir / PENDING_NAME).unlink()
    targets = (cfg.data_dir / CONFIG_NAME, cfg.data_dir / PENDING_NAME, cfg.ledger_key, cfg.seal_key, cfg.seal_cert)
    for target in targets:
        if not target.parent.is_dir():
            continue
        for stale in target.parent.glob(temporary_glob(target)):  # only temporaries bpcd itself names
            with contextlib.suppress(FileNotFoundError):
                if stat.S_ISREG(os.lstat(stale).st_mode):
                    stale.unlink()
