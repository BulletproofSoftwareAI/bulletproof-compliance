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
from ..core.timefmt import utc_now
from .auth import hash_token, mint_token

ROLES = frozenset({"admin", "compliance_officer", "authorised_official", "auditor", "developer"})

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
]


class StoreError(ValueError):
    pass


@dataclass(frozen=True)
class User:
    id: str
    email: str
    roles: frozenset[str]

    def has(self, *roles: str) -> bool:
        return bool(self.roles & set(roles)) or "admin" in self.roles


class Store:
    def __init__(self, path: Path | str) -> None:
        self._con = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self._con.row_factory = sqlite3.Row
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("PRAGMA foreign_keys=ON")
        self._lock = threading.RLock()
        for stmt in _SCHEMA:
            self._con.execute(stmt)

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

    def mint_ingest_token(self, project_id: str, label: str) -> str:
        if self.project(project_id) is None:
            raise StoreError(f"no project {project_id!r}")
        token = mint_token("bpci")
        self._q("INSERT INTO ingest_tokens (token_hash, project, label, created_ts) VALUES (?, ?, ?, ?)",
                (hash_token(token), project_id, label, utc_now()))
        return token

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
