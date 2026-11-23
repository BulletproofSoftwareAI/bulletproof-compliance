"""Server state that is *not* evidence: projects, credentials, users, sessions, gates.

Everything a person or system asserts goes into the ledger. This store holds
the mutable operational state around it. Credentials are stored as SHA-256
hashes; TOTP secrets are the one secret kept, because verifying a code needs
it.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.record import PROJECT_RE, matches
from ..core.signing import create_private_database, database_link_problem
from ..core.timefmt import utc_now
from .auth import INGEST_TOKEN_PREFIX, hash_token, is_token, mint_token

ROLES = frozenset({"admin", "compliance_officer", "authorised_official", "auditor", "developer"})
MAX_CI_PATTERN = 300

_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, repos TEXT NOT NULL DEFAULT '[]', created_ts TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS ingest_tokens (
        token_hash TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), label TEXT NOT NULL,
        created_ts TEXT NOT NULL, revoked_ts TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, totp_secret BLOB NOT NULL,
        totp_last_step INTEGER, roles TEXT NOT NULL, created_ts TEXT NOT NULL, disabled_ts TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), csrf TEXT NOT NULL,
        created_ts TEXT NOT NULL, expires_ts TEXT NOT NULL, mfa_ts TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS gates (
        id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), title TEXT NOT NULL,
        request_seq INTEGER NOT NULL, requested_ts TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
        decision_seq INTEGER, decided_by TEXT, decided_ts TEXT, UNIQUE (project, request_seq)
    )""",
    # A risk acceptance needs two people: one asks, another (with MFA) approves. Only the decision is a
    # ledger record; this table holds requests while they wait.
    """CREATE TABLE IF NOT EXISTS risk_requests (
        id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), control TEXT NOT NULL,
        reason TEXT NOT NULL, owner TEXT NOT NULL, expires TEXT NOT NULL, requested_by TEXT NOT NULL,
        requested_ts TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', decided_by TEXT, decision_seq INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS checkpoint_timestamps (
        size INTEGER PRIMARY KEY, root TEXT NOT NULL, token BLOB NOT NULL, gen_time TEXT NOT NULL,
        tsa TEXT NOT NULL, stored_ts TEXT NOT NULL
    )""",
    # The ledger this data directory established (ledger.ledger_identity), one row, written once, right
    # after that ledger exists. With it, a missing, empty or other ledger is refused, never replaced by a
    # new one. It is kept here, not beside the ledger: whoever removes ledger.sqlite does not remove this.
    """CREATE TABLE IF NOT EXISTS ledger_established (
        id INTEGER PRIMARY KEY CHECK (id = 1), anchor_public_key TEXT NOT NULL, anchor_not_before TEXT NOT NULL,
        recorded_ts TEXT NOT NULL
    )""",
]


class StoreError(ValueError):
    pass


def database_entry_problem(path: Path | str) -> str | None:
    """Why a database file (or its -wal/-shm) cannot be read safely without writing, or None.

    SQLite writes through a symbolic link and onto whatever the name holds, so a link or a non-regular
    entry at the database name or its -wal/-shm is refused. A non-empty -wal holds committed changes that
    are not in the database file yet: no connection can read them without writing (a read-only connection
    updates the -shm index), so a reader that must write nothing refuses rather than judge stale data.
    Stopping bpcd serve (it checkpoints on exit) or rerunning the unattended init settles it."""
    path = Path(path)
    problem = database_link_problem(path)
    if problem:
        return problem
    wal = path.with_name(path.name + "-wal")
    if wal.exists() and wal.stat().st_size > 0:
        return (f"{wal} holds changes not yet in {path.name} (bpcd is running, or stopped without a "
                "checkpoint); stop bpcd serve, or rerun the unattended init, and check again")
    return None


def store_file_problem(path: Path | str) -> str | None:
    """Why an initialised data directory's store cannot be opened, or None. Read only (`immutable`: no
    -wal/-shm file is created). `bpcd init` creates the store with the first admin, so a missing store on
    an initialised data directory means every user, token and gate is gone: refused, not recreated."""
    path = Path(path)
    problem = database_entry_problem(path)
    if problem:
        return problem
    if not path.exists():
        return f"{path} is missing (bpcd init creates it with the first admin); restore it from a backup"
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        con.execute("SELECT name FROM sqlite_master").fetchall()
    except sqlite3.Error as exc:
        return f"{path} is not a readable SQLite database ({exc})"
    finally:
        con.close()
    return None


def established_ledger_recorded(path: Path | str) -> dict[str, str] | None:
    """The ledger the store remembers this data directory established (Store.established_ledger), or None.
    Read only (`immutable`), for the startup check, which has run store_file_problem first: a store from
    before the table existed remembers none. A store whose name or sidecar is not a plain file is not
    opened (StoreError, as Store itself)."""
    problem = database_link_problem(path)
    if problem:
        raise StoreError(f"refusing the store: {problem}")
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger_established'"
                           ).fetchall():
            return None
        row = con.execute("SELECT anchor_public_key, anchor_not_before FROM ledger_established").fetchone()
    finally:
        con.close()
    return None if row is None else {"anchor_public_key": row[0], "anchor_not_before": row[1]}


@dataclass(frozen=True)
class User:
    id: str
    email: str
    roles: frozenset[str]

    def has(self, *roles: str) -> bool:
        return bool(self.roles & set(roles)) or "admin" in self.roles


class Store:
    def __init__(self, path: Path | str) -> None:
        # It holds password hashes and TOTP secrets: a new store is created 0600 whatever the umask, and
        # SQLite gives its -wal, -shm and -journal the same mode whenever it creates them.
        problem = database_link_problem(path)  # every command comes through here: a link is never followed
        if problem:
            raise StoreError(f"refusing the store: {problem}")
        create_private_database(path)
        self._con = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self._con.row_factory = sqlite3.Row
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("PRAGMA foreign_keys=ON")
        self._lock = threading.RLock()
        for stmt in _SCHEMA:
            self._con.execute(stmt)
        # Added after the first release: the per-project CI trust policy (see oidc.policy_problem).
        if "ci_policy" not in {r["name"] for r in self._con.execute("PRAGMA table_info(projects)")}:
            self._con.execute("ALTER TABLE projects ADD COLUMN ci_policy TEXT NOT NULL DEFAULT '{}'")

    def checkpoint_wal(self) -> None:
        """Move everything in the write-ahead log into the database file (for readers that cannot use it)."""
        with self._lock:
            self._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        self._con.close()

    # ── the ledger this data directory established ──────────────────────────

    def established_ledger(self) -> dict[str, str] | None:
        rows = self._q("SELECT anchor_public_key, anchor_not_before FROM ledger_established")
        return {"anchor_public_key": rows[0][0], "anchor_not_before": rows[0][1]} if rows else None

    def establish_ledger(self, identity: dict[str, str]) -> bool:
        """Remember the ledger, once: True if this call recorded it, False if one is remembered already
        (it is never replaced). Call it only after that ledger exists."""
        with self._lock:
            cur = self._con.execute(
                "INSERT OR IGNORE INTO ledger_established (id, anchor_public_key, anchor_not_before, recorded_ts) "
                "VALUES (1, ?, ?, ?)", (identity["anchor_public_key"], identity["anchor_not_before"], utc_now()))
            return cur.rowcount == 1

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._con.execute(sql, args).fetchall()

    # ── projects and ingest tokens ──────────────────────────────────────────

    def add_project(self, project_id: str, name: str, repos: list[str] | None = None) -> None:
        if not matches(PROJECT_RE, project_id):
            raise StoreError(f"invalid project id {project_id!r}")
        if project_id.startswith("bpc."):
            raise StoreError("project ids starting with bpc. are reserved (bpc.org holds organisation records)")
        for repo in repos or []:
            if not isinstance(repo, str) or repo.count("/") != 1 or not all(repo.split("/")):
                raise StoreError(f"repository must look like owner/name, got {repo!r}")
        try:
            self._q("INSERT INTO projects (id, name, repos, created_ts) VALUES (?, ?, ?, ?)",
                    (project_id, name, json.dumps(sorted(repos or [])), utc_now()))
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"project {project_id!r} already exists") from exc

    def projects(self) -> list[dict[str, Any]]:
        return [{"id": r["id"], "name": r["name"], "repos": json.loads(r["repos"])}
                for r in self._q("SELECT * FROM projects ORDER BY id")]

    def project(self, project_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM projects WHERE id = ?", (project_id,))
        return {"id": rows[0]["id"], "name": rows[0]["name"], "repos": json.loads(rows[0]["repos"])} if rows else None

    def project_for_repo(self, repo: str) -> str | None:
        for p in self.projects():
            if repo in p["repos"]:
                return p["id"]
        return None

    def ci_policy(self, project_id: str) -> dict[str, Any]:
        """{"refs": [...], "workflows": [...], "repository_ids": {repo: id}}; empty lists mean the defaults."""
        rows = self._q("SELECT ci_policy FROM projects WHERE id = ?", (project_id,))
        stored = json.loads(rows[0]["ci_policy"]) if rows else {}
        return {"refs": list(stored.get("refs", [])), "workflows": list(stored.get("workflows", [])),
                "repository_ids": dict(stored.get("repository_ids", {}))}

    def _write_ci_policy(self, project_id: str, policy: dict[str, Any]) -> None:
        self._con.execute("UPDATE projects SET ci_policy = ? WHERE id = ?",
                          (json.dumps(policy, sort_keys=True), project_id))

    def set_ci_policy(self, project_id: str, *, refs: list[str] | None = None, workflows: list[str] | None = None,
                      forget_repository_ids: bool = False) -> dict[str, Any]:
        """Replace the trusted ref and/or workflow patterns (None leaves that list as it is)."""
        for patterns in (refs, workflows):
            for pattern in patterns or []:
                if not isinstance(pattern, str) or not 0 < len(pattern) <= MAX_CI_PATTERN or pattern.strip() != pattern:
                    raise StoreError(f"CI policy patterns are 1-{MAX_CI_PATTERN} characters with no surrounding "
                                     f"space, got {pattern!r}")
        with self._lock:
            if self.project(project_id) is None:
                raise StoreError(f"no project {project_id!r}")
            policy = self.ci_policy(project_id)
            if refs is not None:
                policy["refs"] = sorted(set(refs))
            if workflows is not None:
                policy["workflows"] = sorted(set(workflows))
            if forget_repository_ids:
                policy["repository_ids"] = {}
            self._write_ci_policy(project_id, policy)
            return policy

    def bind_repository_id(self, project_id: str, repo: str, repository_id: str) -> None:
        """Remember the GitHub id first seen for a connected repository, so a later repository that only
        reuses the name is refused (oidc.policy_problem). An id already recorded is never overwritten."""
        with self._lock:
            policy = self.ci_policy(project_id)
            if repo not in policy["repository_ids"]:
                policy["repository_ids"][repo] = repository_id
                self._write_ci_policy(project_id, policy)

    def mint_ingest_token(self, project_id: str, label: str) -> str:
        if self.project(project_id) is None:
            raise StoreError(f"no project {project_id!r}")
        token = mint_token("bpci")
        self._q("INSERT INTO ingest_tokens (token_hash, project, label, created_ts) VALUES (?, ?, ?, ?)",
                (hash_token(token), project_id, label, utc_now()))
        return token

    def register_ingest_token(self, project_id: str, label: str, token: str) -> bool:
        """Register a token minted elsewhere (`bpcd token generate`); only its hash is kept.

        True if it was added, False if it is already registered for this project. A token registered for
        another project, or revoked, is refused: registering never moves or revives a token.
        """
        if not is_token(token, INGEST_TOKEN_PREFIX):
            raise StoreError(f"not an ingest token: expected {INGEST_TOKEN_PREFIX}_ and 43 base64url characters")
        with self._lock:
            if self.project(project_id) is None:
                raise StoreError(f"no project {project_id!r}")
            rows = self._con.execute("SELECT project, revoked_ts FROM ingest_tokens WHERE token_hash = ?",
                                     (hash_token(token),)).fetchall()
            if rows and rows[0]["project"] != project_id:
                raise StoreError("this ingest token is already registered for another project")
            if rows and rows[0]["revoked_ts"] is not None:
                raise StoreError("this ingest token was revoked; generate a new one")
            if rows:
                return False
            self._con.execute("INSERT INTO ingest_tokens (token_hash, project, label, created_ts) VALUES (?, ?, ?, ?)",
                              (hash_token(token), project_id, label, utc_now()))
            return True

    def project_for_ingest_token(self, token: str) -> str | None:
        rows = self._q("SELECT project FROM ingest_tokens WHERE token_hash = ? AND revoked_ts IS NULL",
                       (hash_token(token),))
        return rows[0]["project"] if rows else None

    def revoke_ingest_token(self, token: str) -> None:
        self._q("UPDATE ingest_tokens SET revoked_ts = ? WHERE token_hash = ?", (utc_now(), hash_token(token)))

    # ── users and sessions ──────────────────────────────────────────────────

    def add_user(self, email: str, password_hash: str, totp_secret: bytes, roles: set[str]) -> User:
        bad = set(roles) - ROLES
        if bad or not roles:
            raise StoreError(f"roles must be a non-empty subset of {sorted(ROLES)}")
        uid = uuid.uuid4().hex
        try:
            self._q("INSERT INTO users (id, email, password_hash, totp_secret, roles, created_ts)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (uid, email.lower(), password_hash, totp_secret, json.dumps(sorted(roles)), utc_now()))
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"user {email!r} already exists") from exc
        return User(uid, email.lower(), frozenset(roles))

    def user_auth_row(self, email: str) -> sqlite3.Row | None:
        rows = self._q("SELECT * FROM users WHERE email = ? AND disabled_ts IS NULL", (email.lower(),))
        return rows[0] if rows else None

    def user(self, user_id: str) -> User | None:
        rows = self._q("SELECT * FROM users WHERE id = ? AND disabled_ts IS NULL", (user_id,))
        if not rows:
            return None
        return User(rows[0]["id"], rows[0]["email"], frozenset(json.loads(rows[0]["roles"])))

    def accept_totp_step(self, user_id: str, step: int) -> bool:
        """Record a used TOTP step; False if it was already used (replay)."""
        with self._lock:
            cur = self._con.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
                (step, user_id, step))
            return cur.rowcount == 1

    def create_session(self, user_id: str, *, expires_ts: str, session_id: str, csrf: str) -> None:
        now = utc_now()
        self._q("INSERT INTO sessions (id_hash, user_id, csrf, created_ts, expires_ts, mfa_ts) VALUES (?, ?, ?, ?, ?, ?)",
                (hash_token(session_id), user_id, csrf, now, expires_ts, now))

    def session(self, session_id: str) -> sqlite3.Row | None:
        rows = self._q("SELECT * FROM sessions WHERE id_hash = ? AND expires_ts > ?", (hash_token(session_id), utc_now()))
        return rows[0] if rows else None

    def trim_sessions(self, user_id: str, *, keep: int) -> None:
        """Delete every expired session, and all but the `keep` newest live ones of this user."""
        now = utc_now()
        self._q("DELETE FROM sessions WHERE expires_ts <= ?", (now,))
        self._q("DELETE FROM sessions WHERE user_id = ? AND id_hash NOT IN (SELECT id_hash FROM sessions "
                "WHERE user_id = ? ORDER BY created_ts DESC, rowid DESC LIMIT ?)", (user_id, user_id, keep))

    def refresh_mfa(self, session_id: str) -> None:
        self._q("UPDATE sessions SET mfa_ts = ? WHERE id_hash = ?", (utc_now(), hash_token(session_id)))

    def delete_session(self, session_id: str) -> None:
        self._q("DELETE FROM sessions WHERE id_hash = ?", (hash_token(session_id),))

    # ── checkpoint timestamps ───────────────────────────────────────────────

    def add_timestamp(self, size: int, root: str, token: bytes, *, gen_time: str, tsa: str) -> None:
        self._q("INSERT OR IGNORE INTO checkpoint_timestamps (size, root, token, gen_time, tsa, stored_ts)"
                " VALUES (?, ?, ?, ?, ?, ?)", (size, root, token, gen_time, tsa, utc_now()))

    def timestamps(self) -> dict[int, bytes]:
        """Every stored TSA token, by the size of the global checkpoint it covers."""
        return {r["size"]: bytes(r["token"]) for r in self._q("SELECT size, token FROM checkpoint_timestamps")}

    def timestamp_for(self, size: int) -> sqlite3.Row | None:
        rows = self._q("SELECT * FROM checkpoint_timestamps WHERE size = ?", (size,))
        return rows[0] if rows else None

    # ── gates ───────────────────────────────────────────────────────────────

    def open_gate(self, project: str, title: str, request_seq: int) -> str:
        """Open the gate for a gate_request record; a replayed request returns the existing gate."""
        with self._lock:
            rows = self._con.execute("SELECT id FROM gates WHERE project = ? AND request_seq = ?",
                                     (project, request_seq)).fetchall()
            if rows:
                return rows[0]["id"]
            gid = uuid.uuid4().hex
            self._con.execute(
                "INSERT INTO gates (id, project, title, request_seq, requested_ts) VALUES (?, ?, ?, ?, ?)",
                (gid, project, title, request_seq, utc_now()))
            return gid

    def gate(self, gate_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM gates WHERE id = ?", (gate_id,))
        return dict(rows[0]) if rows else None

    def gates(self, *, status: str | None = None, project: str | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM gates WHERE 1=1", []
        if status:
            sql += " AND status = ?"
            args.append(status)
        if project:
            sql += " AND project = ?"
            args.append(project)
        return [dict(r) for r in self._q(sql + " ORDER BY requested_ts", tuple(args))]

    def request_risk(self, project: str, control: str, *, reason: str, owner: str, expires: str,
                     requested_by: str) -> str:
        rid = uuid.uuid4().hex
        with self._lock:
            self._con.execute(
                "INSERT INTO risk_requests (id, project, control, reason, owner, expires, requested_by, requested_ts)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rid, project, control, reason, owner, expires, requested_by, utc_now()))
        return rid

    def risk_request(self, request_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM risk_requests WHERE id = ?", (request_id,))
        return dict(rows[0]) if rows else None

    def risk_requests(self, project: str, *, status: str | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM risk_requests WHERE project = ?", [project]
        if status:
            sql, args = sql + " AND status = ?", [*args, status]
        return [dict(r) for r in self._q(sql + " ORDER BY requested_ts", tuple(args))]

    def decide_risk(self, request_id: str, *, status: str, decision_seq: int, decided_by: str) -> bool:
        if status not in ("approved", "rejected"):
            raise StoreError("status must be approved or rejected")
        with self._lock:
            cur = self._con.execute(
                "UPDATE risk_requests SET status = ?, decision_seq = ?, decided_by = ? WHERE id = ? AND status = 'open'",
                (status, decision_seq, decided_by, request_id))
            return cur.rowcount == 1

    def decide_gate(self, gate_id: str, *, status: str, decision_seq: int, decided_by: str) -> bool:
        if status not in ("approved", "rejected"):
            raise StoreError("status must be approved or rejected")
        with self._lock:
            cur = self._con.execute(
                "UPDATE gates SET status = ?, decision_seq = ?, decided_by = ?, decided_ts = ? WHERE id = ? AND status = 'open'",
                (status, decision_seq, decided_by, utc_now(), gate_id))
            return cur.rowcount == 1
