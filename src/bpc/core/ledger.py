"""The evidence ledger: per-project hash chains in SQLite, payload blobs on disk.

Guarantees, and how each is enforced:

- Append-only: every table holding chained data has BEFORE UPDATE/DELETE
  triggers that abort. The triggers only stop bugs and casual edits; someone
  with the file can drop them. What stops them is that every record is
  hash-chained, every checkpoint is signed, and global checkpoints are
  published to an external witness (see verify.py).
- One writer per project at a time: appends run under BEGIN IMMEDIATE, which
  takes SQLite's write lock before reading the chain head.
- Idempotent ingest: (project, idempotency_key) is unique. A replay of the
  same request returns the original record; a different request under the same
  key raises IdempotencyConflict.
- Erasable payloads: a payload is stored as salt || bytes in its own blob and
  the record carries sha256(domain || salt || bytes). Erasure deletes the blob
  and its salt and appends an `erasure` record; the chain still verifies and
  the commitment can no longer be linked to the erased data.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import sqlite3
import stat
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes
from .merkle import leaf_hash, root_hash
from .note import Checkpoint, global_origin, project_origin, sign_checkpoint
from .record import (
    ACTOR_KINDS,
    ASSURANCE_LEVELS,
    CLASSIFICATIONS,
    GENESIS,
    MAX_IDEMPOTENCY_KEY,
    PROJECT_RE,
    RECORD_VERSION,
    RESERVED_TYPES,
    TYPE_RE,
    attrs_problem,
    matches,
    payload_commit,
    record_hash,
    record_leaf,
)
from .signing import (
    Signer,
    UnsafeDirectoryError,
    UnsafeNameError,
    b64url,
    b64url_decode,
    create_private_database,
    database_link_problem,
    dsse_sign,
    kid_for,
    child_path,
    directory_problem,
    ensure_directory,
    revocation_statement,
    rotation_statement,
)
from .timefmt import check_ts, utc_now

type_of = type  # the `type` keyword argument shadows the builtin inside methods

__all__ = ["GENESIS", "AppendResult", "CheckpointResult", "IdempotencyConflict", "Ledger", "LedgerError"]

RECEIPT_TYPE = "application/vnd.bpc.receipt.v1+json"
SALT_BYTES = 32

# Record types whose payload is itself the record of truth rather than evidence
# about someone: a document.issued payload is the signed manifest, and erasing
# it would leave the document unverifiable. Retention never selects them.
PERMANENT_PAYLOAD_TYPES = frozenset({"document.issued"})

_APPEND_ONLY = ("meta", "ledger", "checkpoints", "global_log", "key_events")

# One row per (record, holder): a record cited by two documents stays held until both release it.
_HOLDS_TABLE = """CREATE TABLE IF NOT EXISTS holds (
    project TEXT NOT NULL, seq INTEGER NOT NULL, holder TEXT NOT NULL, reason TEXT NOT NULL,
    placed_ts TEXT NOT NULL, PRIMARY KEY (project, seq, holder)
)"""
LEGACY_HOLDER = "legacy"  # holds placed before per-citation holds, by any document

_SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS ledger (
        project TEXT NOT NULL,
        seq INTEGER NOT NULL,
        hash TEXT NOT NULL,
        received_ts TEXT NOT NULL,
        type TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        record TEXT NOT NULL,
        PRIMARY KEY (project, seq),
        UNIQUE (project, idempotency_key)
    ) WITHOUT ROWID""",
    "CREATE INDEX IF NOT EXISTS ix_ledger_type ON ledger(project, type)",
    """CREATE TABLE IF NOT EXISTS checkpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL CHECK (kind IN ('project', 'global')),
        project TEXT,
        size INTEGER NOT NULL,
        root TEXT NOT NULL,
        ts TEXT NOT NULL,
        note TEXT NOT NULL
    )""",
    "CREATE TABLE IF NOT EXISTS global_log (idx INTEGER PRIMARY KEY, leaf TEXT NOT NULL, entry TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS key_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, envelope TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS actors (
        ref TEXT PRIMARY KEY, identity TEXT UNIQUE, created_ts TEXT NOT NULL, erased_ts TEXT
    )""",
    _HOLDS_TABLE,
] + [
    f"""CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t}
        BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END"""
    for t in _APPEND_ONLY
    for op in ("UPDATE", "DELETE")
]


class LedgerError(ValueError):
    """The request is invalid or the ledger refuses it."""


class IdempotencyConflict(LedgerError):
    """The idempotency key was already used for a different request: `existing` is the record that has it."""

    def __init__(self, message: str, existing: dict[str, Any]) -> None:
        super().__init__(message)
        self.existing = existing


@dataclass(frozen=True)
class AppendResult:
    record: dict[str, Any]
    receipt: dict[str, Any]
    replayed: bool = False


@dataclass(frozen=True)
class CheckpointResult:
    kind: str
    project: str | None
    size: int
    root: bytes
    time: str
    note: str


class Ledger:
    def __init__(self, db_path: Path | str, blob_dir: Path | str, *, signer: Signer, origin: str,
                 established: dict[str, str] | None = None) -> None:
        """`established` is the identity (ledger_identity) of the ledger this place is known to have had
        already, or None when none is known. With it, only that ledger is opened: a missing or empty
        database is refused instead of initialised, and so is another ledger (_established_problem)."""
        if not origin or any(c.isspace() for c in origin):
            raise LedgerError("origin must be a non-empty string without whitespace")
        self.db_path = Path(db_path)
        self.blob_dir = Path(blob_dir)
        self.origin = origin
        self._signer = signer
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.blob_dir.parent.mkdir(parents=True, exist_ok=True)
        try:  # payloads are never written through a linked or shared directory
            ensure_directory(self.blob_dir, mode=0o700)
        except UnsafeDirectoryError as exc:
            raise LedgerError(f"refusing the blob directory: {exc}") from None
        problem = database_link_problem(self.db_path)  # every command comes through here
        if problem:
            raise LedgerError(f"refusing the ledger: {problem}")
        if established is not None and not self.db_path.exists():  # refused before anything is created
            raise LedgerError(_established_problem(self.db_path, None, established))
        create_private_database(self.db_path)  # 0600 whatever the umask; SQLite gives its sidecars that mode
        self._con = sqlite3.connect(self.db_path, isolation_level=None, check_same_thread=False, timeout=30)
        if established is not None:
            # Before anything is written (switching an empty file to WAL writes its first page). Read through
            # this connection, not `immutable`: a ledger still in its write-ahead log is there.
            tables = self._con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'")
            problem = _established_problem(self.db_path, self.meta() if tables.fetchall() else None, established)
            if problem:
                self._con.close()  # the refused database is left as it was found
                raise LedgerError(problem)
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("PRAGMA synchronous=FULL")
        self._con.execute("PRAGMA busy_timeout=30000")
        with self._lock:
            self._con.execute("BEGIN IMMEDIATE")
            try:
                self._migrate_holds()
                for stmt in _SCHEMA:
                    self._con.execute(stmt)
                self._init_meta()
                self._con.execute("COMMIT")
            except BaseException:
                self._con.execute("ROLLBACK")
                raise
        self._check_signer_is_current()

    # ── setup ────────────────────────────────────────────────────────────────

    def _migrate_holds(self) -> None:
        """Ledgers from before per-citation holds keyed holds by record only; keep them as one legacy holder."""
        cols = [r[1] for r in self._con.execute("PRAGMA table_info(holds)")]
        if not cols or "holder" in cols:
            return
        self._con.execute("ALTER TABLE holds RENAME TO holds_v1")
        self._con.execute(_HOLDS_TABLE)
        self._con.execute("INSERT INTO holds (project, seq, holder, reason, placed_ts) "
                          "SELECT project, seq, ?, reason, placed_ts FROM holds_v1", (LEGACY_HOLDER,))
        self._con.execute("DROP TABLE holds_v1")

    def _init_meta(self) -> None:
        meta = dict(self._con.execute("SELECT key, value FROM meta").fetchall())
        if not meta:
            now = utc_now()
            for k, v in (
                ("format", "bpc.ledger.v1"),
                ("origin", self.origin),
                ("anchor_public_key", b64url(self._signer.public_key)),
                ("anchor_not_before", now),
            ):
                self._con.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (k, v))
        elif problem := _origin_problem(meta, self.origin):
            raise LedgerError(problem)

    def _check_signer_is_current(self) -> None:
        problem = _signer_problem(self.current_kid(), self._signer.kid)
        if problem:
            raise LedgerError(problem)

    def meta(self) -> dict[str, str]:
        return dict(self._con.execute("SELECT key, value FROM meta").fetchall())

    def identity(self) -> dict[str, str]:
        return ledger_identity(self.meta())

    def current_kid(self) -> str:
        return _current_kid(self.meta(), self.key_events())

    # ── appends ──────────────────────────────────────────────────────────────

    def append(
        self,
        project: str,
        *,
        type: str,  # noqa: A002 - mirrors the record field name
        actor_kind: str,
        assurance: str,
        idempotency_key: str,
        actor: str | None = None,
        classification: str = "internal",
        payload: bytes | None = None,
        client_ts: str | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> AppendResult:
        if type_of(type) is not str:
            raise LedgerError("type must be a str")
        if type in RESERVED_TYPES:
            raise LedgerError(f"record type {type!r} is written only by the ledger itself")
        return self._append(project, type=type, actor_kind=actor_kind, assurance=assurance,
                            idempotency_key=idempotency_key, actor=actor, classification=classification,
                            payload=payload, client_ts=client_ts, attrs=attrs)

    def _append(self, project: str, **fields: Any) -> AppendResult:
        """Validate, then append in its own transaction."""
        fields = self._prepared(project, **fields)
        with self._lock:
            con = self._con
            con.execute("BEGIN IMMEDIATE")
            blob_path: Path | None = None
            try:
                result, blob_path = self._append_in_tx(project, **fields)
                con.execute("ROLLBACK" if result.replayed else "COMMIT")
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                if blob_path is not None:
                    _unlink(blob_path)
                raise
        return result

    def _prepared(
        self,
        project: str,
        *,
        type: str,  # noqa: A002 - mirrors the record field name
        actor_kind: str,
        assurance: str,
        idempotency_key: str,
        actor: str | None = None,
        classification: str = "internal",
        payload: bytes | None = None,
        client_ts: str | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        attrs = {} if attrs is None else attrs
        self._validate(project, type, actor_kind, assurance, classification, idempotency_key, client_ts, attrs)
        if actor is not None and (type_of(actor) is not str or not actor or not actor.isprintable() or len(actor) > 320):
            raise LedgerError("actor must be 1-320 printable characters")
        if payload is not None and type_of(payload) is not bytes:
            raise LedgerError("payload must be bytes")
        return {"type": type, "actor_kind": actor_kind, "assurance": assurance,
                "idempotency_key": idempotency_key, "actor": actor, "classification": classification,
                "payload": payload, "client_ts": client_ts, "attrs": attrs}

    def _append_in_tx(self, project: str, **f: Any) -> tuple[AppendResult, Path | None]:
        """Append inside a transaction the caller already holds. Returns the blob written, for cleanup."""
        con = self._con
        row = con.execute(
            "SELECT record FROM ledger WHERE project = ? AND idempotency_key = ?", (project, f["idempotency_key"])
        ).fetchone()
        if row:
            existing = json.loads(row[0])
            if not self._same_request(existing, f["type"], f["actor"], f["actor_kind"], f["assurance"],
                                      f["classification"], f["client_ts"], f["attrs"], f["payload"]):
                raise IdempotencyConflict(
                    f"idempotency key {f['idempotency_key']!r} was already used for a different request", existing
                )
            return AppendResult(existing, self._receipt(existing), replayed=True), None
        head = con.execute(
            "SELECT seq, hash, received_ts FROM ledger WHERE project = ? ORDER BY seq DESC LIMIT 1", (project,)
        ).fetchone()
        seq, prev_hash, last_ts = (head[0] + 1, head[1], head[2]) if head else (1, GENESIS, "")
        received_ts = max(utc_now(), last_ts)
        actor_ref = self._actor_ref(f["actor"]) if f["actor"] is not None else None
        commit = ref = None
        blob_path: Path | None = None
        if f["payload"] is not None:
            salt = os.urandom(SALT_BYTES)
            ref = uuid.uuid4().hex
            commit = payload_commit(salt, f["payload"])
            blob_path = self._write_blob(project, ref, salt + f["payload"])
        try:
            body = {
                "v": RECORD_VERSION,
                "project": project,
                "seq": seq,
                "client_ts": f["client_ts"],
                "received_ts": received_ts,
                "type": f["type"],
                "actor_ref": actor_ref,
                "actor_kind": f["actor_kind"],
                "assurance": f["assurance"],
                "classification": f["classification"],
                "attrs": f["attrs"],
                "payload_commit": commit,
                "payload_ref": ref,
                "idempotency_key": f["idempotency_key"],
                "prev_hash": prev_hash,
            }
            record = {**body, "hash": record_hash(body)}
            con.execute(
                "INSERT INTO ledger (project, seq, hash, received_ts, type, idempotency_key, record)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project, seq, record["hash"], received_ts, f["type"], f["idempotency_key"],
                 canonical_bytes(record).decode("utf-8")),
            )
        except BaseException:
            if blob_path is not None:
                _unlink(blob_path)
            raise
        return AppendResult(record, self._receipt(record)), blob_path

    @staticmethod
    def _validate(project, type_, actor_kind, assurance, classification, key, client_ts, attrs) -> None:
        # Exact built-in str only: a str subclass can override __eq__/__hash__ and
        # slip past set-membership checks such as the reserved-type guard.
        for name, value in (("project", project), ("type", type_), ("actor_kind", actor_kind),
                            ("assurance", assurance), ("classification", classification),
                            ("idempotency_key", key)):
            if type_of(value) is not str:
                raise LedgerError(f"{name} must be a str")
        if not matches(PROJECT_RE, project):
            raise LedgerError(f"invalid project id {project!r}: lower-case letters, digits, . _ - (max 63)")
        if not matches(TYPE_RE, type_):
            raise LedgerError(f"invalid record type {type_!r}")
        if actor_kind not in ACTOR_KINDS:
            raise LedgerError(f"actor_kind must be one of {sorted(ACTOR_KINDS)}")
        if assurance not in ASSURANCE_LEVELS:
            raise LedgerError(f"assurance must be one of {sorted(ASSURANCE_LEVELS)}")
        if classification not in CLASSIFICATIONS:
            raise LedgerError(f"classification must be one of {sorted(CLASSIFICATIONS)}")
        if not 0 < len(key) <= MAX_IDEMPOTENCY_KEY or not key.isprintable():
            raise LedgerError("idempotency_key must be 1-128 printable characters")
        if client_ts is not None:
            check_ts(client_ts, "client_ts")
        problem = attrs_problem(attrs)
        if problem:
            raise LedgerError(f"attrs: {problem}")

    def _same_request(self, rec, type_, actor, actor_kind, assurance, classification, client_ts, attrs, payload):
        if (rec["type"], rec["actor_kind"], rec["assurance"], rec["classification"], rec["client_ts"]) != (
            type_, actor_kind, assurance, classification, client_ts
        ):
            return False
        if canonical_bytes(rec["attrs"]) != canonical_bytes(attrs):
            return False
        if (actor is None) != (rec["actor_ref"] is None):
            return False
        if actor is not None and self.actor_identity(rec["actor_ref"]) != actor:
            return False
        if (payload is None) != (rec["payload_ref"] is None):
            return False
        if payload is not None:
            blob = self.read_blob(rec["project"], rec["payload_ref"])
            if blob is None:  # erased: the original can no longer be compared
                return False
            # The stored bytes themselves: a damaged file is not this payload, whatever the record's commitment says.
            return blob[SALT_BYTES:] == payload and payload_commit(blob[:SALT_BYTES], payload) == rec["payload_commit"]
        return True

    def _receipt(self, record: dict[str, Any]) -> dict[str, Any]:
        body = {
            "project": record["project"],
            "seq": record["seq"],
            "hash": record["hash"],
            "received_ts": record["received_ts"],
            "idempotency_key": record["idempotency_key"],
        }
        return dsse_sign([self._signer], RECEIPT_TYPE, canonical_bytes(body))

    # ── actors ───────────────────────────────────────────────────────────────

    def _actor_ref(self, identity: str) -> str:
        if not isinstance(identity, str) or not identity or not identity.isprintable() or len(identity) > 320:
            raise LedgerError("actor must be 1-320 printable characters")
        row = self._con.execute("SELECT ref FROM actors WHERE identity = ?", (identity,)).fetchone()
        if row:
            return row[0]
        ref = uuid.uuid4().hex
        self._con.execute(
            "INSERT INTO actors (ref, identity, created_ts) VALUES (?, ?, ?)", (ref, identity, utc_now())
        )
        return ref

    def actor_identity(self, ref: str) -> str | None:
        row = self._con.execute("SELECT identity FROM actors WHERE ref = ?", (ref,)).fetchone()
        return row[0] if row else None

    def erase_actor(self, ref: str) -> None:
        with self._lock:
            self._con.execute(
                "UPDATE actors SET identity = NULL, erased_ts = ? WHERE ref = ?", (utc_now(), ref)
            )

    # ── blobs ────────────────────────────────────────────────────────────────

    def blob_path(self, project: str, ref: str) -> Path:
        if not matches(PROJECT_RE, project) or len(ref) != 32 or any(c not in "0123456789abcdef" for c in ref):
            raise LedgerError("invalid blob reference")
        try:
            return child_path(self.blob_dir, project, ref)  # and never outside blobs/, whatever the rules allow
        except UnsafeNameError:
            raise LedgerError("invalid blob reference") from None

    def _project_blob_dir(self, project: str, *, create: bool) -> Path:
        """blobs/<project>, created if asked, and refused unless it is a real directory of bpcd's user that
        only that user can write (blobs/ itself was checked when the ledger opened)."""
        try:
            path = child_path(self.blob_dir, project)
        except UnsafeNameError as exc:
            raise LedgerError(f"refusing the blob directory: {exc}") from None
        try:
            if create:
                return ensure_directory(path, mode=0o700)
            problem = directory_problem(path)
            if problem:
                raise UnsafeDirectoryError(problem)
        except UnsafeDirectoryError as exc:
            raise LedgerError(f"refusing the blob directory of {project}: {exc}") from None
        return path

    def _write_blob(self, project: str, ref: str, data: bytes) -> Path:
        path = self.blob_path(project, ref)
        self._project_blob_dir(project, create=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # O_EXCL: never through a link
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
                os.fchmod(fh.fileno(), 0o400)  # read only and owner only, on what was written, never by name
        except BaseException:
            _unlink(path)
            raise
        return path

    def read_blob(self, project: str, ref: str) -> bytes | None:
        """A stored blob (salt and payload) as it is on disk, or None if there is none. Opened once, without
        following a link and without blocking, and refused unless it is a regular file in a project
        directory that passes the directory rule: a planted link is never read, exported or served."""
        path = self.blob_path(project, ref)
        self._project_blob_dir(project, create=False)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        except OSError as exc:
            what = "a symbolic link" if exc.errno == errno.ELOOP else (exc.strerror or type(exc).__name__)
            raise LedgerError(f"refusing the blob {path}: {what}") from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise LedgerError(f"refusing the blob {path}: not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                return fh.read()
        finally:
            os.close(fd)

    def read_payload(self, project: str, seq: int) -> bytes | None:
        """The payload bytes, or None if the record has none or it was erased. Raises if tampered."""
        rec = self.get(project, seq)
        if rec is None:
            raise LedgerError(f"no record {project}#{seq}")
        if rec["payload_ref"] is None:
            return None
        blob = self.read_blob(project, rec["payload_ref"])
        if blob is None:
            return None
        if payload_commit(blob[:SALT_BYTES], blob[SALT_BYTES:]) != rec["payload_commit"]:
            raise LedgerError(f"payload of {project}#{seq} does not match its commitment")
        return blob[SALT_BYTES:]

    # ── erasure and legal holds ──────────────────────────────────────────────

    def _system_append_in_tx(self, project: str, type_: str, key: str, attrs: dict[str, Any]) -> AppendResult:
        fields = self._prepared(project, type=type_, actor_kind="system", assurance="system",
                                idempotency_key=key, attrs=attrs)
        result, _ = self._append_in_tx(project, **fields)
        return result

    def _in_tx(self, fn):
        """Run fn() inside one BEGIN IMMEDIATE transaction under the instance lock."""
        with self._lock:
            con = self._con
            con.execute("BEGIN IMMEDIATE")
            try:
                out = fn()
                con.execute("COMMIT")
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
        return out

    def place_hold(self, project: str, seq: int, *, holder: str, reason: str,
                   by: str | None = None) -> AppendResult | None:
        """Hold a record's payload for `holder` (e.g. a document version). None if that holder already holds it."""
        if not holder or holder == LEGACY_HOLDER:
            raise LedgerError("a hold needs a holder name")

        def run() -> AppendResult | None:
            if self.get(project, seq) is None:
                raise LedgerError(f"no record {project}#{seq}")
            cur = self._con.execute(
                "INSERT OR IGNORE INTO holds (project, seq, holder, reason, placed_ts) VALUES (?, ?, ?, ?, ?)",
                (project, seq, holder, reason, utc_now()),
            )
            if cur.rowcount == 0:
                return None
            return self._system_append_in_tx(project, "legal_hold.placed", uuid.uuid4().hex,
                                             {"target_seq": seq, "holder": holder, "reason": reason,
                                              **({"by": by} if by else {})})
        return self._in_tx(run)

    def release_hold(self, project: str, seq: int, *, holder: str, by: str | None = None) -> AppendResult:
        """Release one holder's hold. The record stays held while any other holder remains."""
        def run() -> AppendResult:
            cur = self._con.execute("DELETE FROM holds WHERE project = ? AND seq = ? AND holder = ?",
                                    (project, seq, holder))
            if cur.rowcount == 0:
                raise LedgerError(f"{project}#{seq} is not held by {holder!r}")
            return self._system_append_in_tx(project, "legal_hold.released", uuid.uuid4().hex,
                                             {"target_seq": seq, "holder": holder, **({"by": by} if by else {})})
        return self._in_tx(run)

    def is_held(self, project: str, seq: int) -> bool:
        return self._con.execute(
            "SELECT 1 FROM holds WHERE project = ? AND seq = ?", (project, seq)
        ).fetchone() is not None

    def holds(self, project: str | None = None, *, holder: str | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT project, seq, holder, reason, placed_ts FROM holds WHERE 1=1", []
        if project is not None:
            sql, args = sql + " AND project = ?", [*args, project]
        if holder is not None:
            sql, args = sql + " AND holder = ?", [*args, holder]
        rows = self._con.execute(sql + " ORDER BY project, seq, holder", args).fetchall()
        return [dict(zip(("project", "seq", "holder", "reason", "placed_ts"), r)) for r in rows]

    def retention_candidates(self, project: str, *, received_before: str) -> list[int]:
        """Records whose payload is still stored, received before the cut-off, not under any hold,
        and not of a type whose payload is permanent (PERMANENT_PAYLOAD_TYPES)."""
        check_ts(received_before, "received_before")
        held = {h["seq"] for h in self.holds(project)}
        erased = {r["attrs"]["target_seq"] for r in self.records(project) if r["type"] == "erasure"}
        return [r["seq"] for r in self.records(project)
                if r["payload_ref"] is not None and r["received_ts"] < received_before
                and r["type"] not in PERMANENT_PAYLOAD_TYPES
                and r["seq"] not in held and r["seq"] not in erased]

    def erase(self, project: str, seq: int, *, reason: str, legal_basis: str) -> AppendResult:
        """Delete a record's payload and record why. The chained record itself stays.

        The hold check and the erasure record share one write transaction, so a
        hold placed concurrently (by any connection) either lands first and
        blocks the erasure, or lands after the erasure is recorded.
        """
        def run() -> tuple[AppendResult, dict[str, Any]]:
            rec = self.get(project, seq)
            if rec is None:
                raise LedgerError(f"no record {project}#{seq}")
            if rec["payload_ref"] is None:
                raise LedgerError(f"{project}#{seq} has no payload to erase")
            if self.is_held(project, seq):
                raise LedgerError(f"{project}#{seq} is under legal hold and cannot be erased")
            result = self._system_append_in_tx(project, "erasure", f"erasure:{seq}",
                                               {"target_seq": seq, "reason": reason, "legal_basis": legal_basis})
            return result, rec

        result, rec = self._in_tx(run)
        # Record first, then delete: a crash in between leaves a recorded erasure
        # with a leftover blob (retried here on the next call), never a silently
        # missing payload. Never through a linked blob directory: that would delete someone else's file.
        self._project_blob_dir(project, create=False)
        _unlink(self.blob_path(project, rec["payload_ref"]))
        return result

    # ── reads ────────────────────────────────────────────────────────────────

    def get(self, project: str, seq: int) -> dict[str, Any] | None:
        row = self._con.execute(
            "SELECT record FROM ledger WHERE project = ? AND seq = ?", (project, seq)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def records(self, project: str) -> Iterator[dict[str, Any]]:
        cur = self._con.execute("SELECT record FROM ledger WHERE project = ? ORDER BY seq", (project,))
        for (raw,) in cur:
            yield json.loads(raw)

    def size(self, project: str) -> int:
        row = self._con.execute("SELECT MAX(seq) FROM ledger WHERE project = ?", (project,)).fetchone()
        return row[0] or 0

    def projects(self) -> list[str]:
        return [r[0] for r in self._con.execute("SELECT DISTINCT project FROM ledger ORDER BY project")]

    def checkpoints(self) -> list[dict[str, Any]]:
        cur = self._con.execute("SELECT kind, project, size, root, ts, note FROM checkpoints ORDER BY id")
        return [dict(zip(("kind", "project", "size", "root", "ts", "note"), r)) for r in cur]

    def global_log(self) -> list[dict[str, Any]]:
        return [json.loads(r[0]) for r in self._con.execute("SELECT entry FROM global_log ORDER BY idx")]

    def global_leaves(self) -> list[bytes]:
        """The global log's Merkle leaves, in order (what global checkpoints sign over)."""
        return [bytes.fromhex(r[0]) for r in self._con.execute("SELECT leaf FROM global_log ORDER BY idx")]

    def key_events(self) -> list[dict[str, Any]]:
        return [json.loads(r[0]) for r in self._con.execute("SELECT envelope FROM key_events ORDER BY id")]

    # ── checkpoints and keys ─────────────────────────────────────────────────

    def _global_append(self, entry: dict[str, Any]) -> None:
        idx = self._con.execute("SELECT COUNT(*) FROM global_log").fetchone()[0]
        data = canonical_bytes(entry)
        self._con.execute(
            "INSERT INTO global_log (idx, leaf, entry) VALUES (?, ?, ?)",
            (idx, leaf_hash(data).hex(), data.decode("utf-8")),
        )

    def checkpoint(self) -> list[CheckpointResult]:
        """Sign a checkpoint for every project with new records, then a global checkpoint over them."""
        made: list[CheckpointResult] = []
        with self._lock:
            con = self._con
            con.execute("BEGIN IMMEDIATE")
            try:
                ts = utc_now()
                for project in self.projects():
                    size = self.size(project)
                    last = con.execute(
                        "SELECT MAX(size) FROM checkpoints WHERE kind = 'project' AND project = ?", (project,)
                    ).fetchone()[0] or 0
                    if size <= last:
                        continue
                    leaves = [record_leaf(json.loads(r[0])) for r in con.execute(
                        "SELECT record FROM ledger WHERE project = ? AND seq <= ? ORDER BY seq", (project, size)
                    )]
                    made.append(self._sign("project", project, project_origin(self.origin, project), leaves, ts))
                    self._global_append(
                        {"kind": "project_checkpoint", "project": project, "size": size,
                         "root": made[-1].root.hex(), "time": ts}
                    )
                gsize = con.execute("SELECT COUNT(*) FROM global_log").fetchone()[0]
                glast = con.execute(
                    "SELECT MAX(size) FROM checkpoints WHERE kind = 'global'"
                ).fetchone()[0] or 0
                if gsize > glast:
                    leaves = [bytes.fromhex(r[0]) for r in con.execute("SELECT leaf FROM global_log ORDER BY idx")]
                    made.append(self._sign("global", None, global_origin(self.origin), leaves, ts))
                con.execute("COMMIT")
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
        return made

    def _sign(self, kind: str, project: str | None, origin: str, leaves: list[bytes], ts: str) -> CheckpointResult:
        root = root_hash(leaves)
        cp = Checkpoint(origin=origin, size=len(leaves), root=root, extensions=[f"time {ts}"])
        note = sign_checkpoint(cp, self._signer, name=self.origin)
        self._con.execute(
            "INSERT INTO checkpoints (kind, project, size, root, ts, note) VALUES (?, ?, ?, ?, ?, ?)",
            (kind, project, len(leaves), root.hex(), ts, note),
        )
        return CheckpointResult(kind, project, len(leaves), root, ts, note)

    def rotate_key(self, new_signer: Signer, *, effective_at: str | None = None) -> dict[str, Any]:
        """Hand signing over to new_signer. The statement is signed by both keys and logged globally."""
        with self._lock:
            ts = effective_at or utc_now()
            env = rotation_statement(self._signer, new_signer, effective_at=ts)
            self._log_key_event(env, ts)
            self._signer = new_signer
        return env

    def revoke_key(self, kid: str, *, revoked_at: str, reason: str) -> dict[str, Any]:
        """Revoke an earlier key (for example after a compromise). Signed by the current key."""
        if kid == self._signer.kid:
            raise LedgerError("rotate away from a key before revoking it")
        with self._lock:
            issued_at = utc_now()
            env = revocation_statement(self._signer, kid, revoked_at=revoked_at, reason=reason, issued_at=issued_at)
            self._log_key_event(env, issued_at)
        return env

    def _log_key_event(self, env: dict[str, Any], ts: str) -> None:
        con = self._con
        con.execute("BEGIN IMMEDIATE")
        try:
            raw = canonical_bytes(env).decode("utf-8")
            con.execute("INSERT INTO key_events (ts, envelope) VALUES (?, ?)", (ts, raw))
            self._global_append(
                {"kind": "key_event", "envelope_sha256": hashlib.sha256(raw.encode()).hexdigest(), "time": ts}
            )
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self._con.close()


def _dsse_payload(env: dict[str, Any]) -> bytes:
    return base64.b64decode(env["payload"])


def _origin_problem(meta: dict[str, str], origin: str) -> str | None:
    return None if meta.get("origin") == origin else f"ledger origin is {meta.get('origin')!r}, not {origin!r}"


def _signer_problem(current_kid: str, signer_kid: str) -> str | None:
    return None if current_kid == signer_kid else f"signer {signer_kid} is not the ledger's current key {current_kid}"


def _current_kid(meta: dict[str, str], key_events: list[dict[str, Any]]) -> str:
    current = kid_for(b64url_decode(meta["anchor_public_key"]))
    for env in key_events:
        stmt = json.loads(_dsse_payload(env))
        if "new_kid" in stmt:
            current = stmt["new_kid"]
    return current


# What tells one ledger from another made for the same origin with the same key: the anchor key and the
# moment the ledger was created (to the microsecond), both written once into the append-only meta table.
# A backup of the same ledger, of any age, has the same identity.
IDENTITY_KEYS = ("anchor_public_key", "anchor_not_before")


def ledger_identity(meta: dict[str, str]) -> dict[str, str]:
    return {key: meta[key] for key in IDENTITY_KEYS}


def _established_problem(db_path: Path | str, meta: dict[str, str] | None,
                         established: dict[str, str] | None) -> str | None:
    """Why the ledger at `db_path` (its meta rows; None or empty when it is missing or has none) is not
    the one `established` names, or None. With nothing established, nothing is wrong: the first open
    creates the ledger. Ledger and ledger_file_problem both use this, with these fixed messages."""
    if established is None:
        return None
    path = Path(db_path)
    since = established.get("anchor_not_before")
    way_out = (f"restore {path.name} from a backup, or, to start over on purpose with no history, remove the "
               f"whole data directory {path.parent} and run bpcd init again")
    if not meta:
        return (f"{path} is missing or empty, but this data directory has had a ledger since {since}: bpcd "
                f"does not start a new ledger in its place; {way_out}")
    if any(meta.get(key) != established.get(key) for key in IDENTITY_KEYS):
        return (f"{path} is not the ledger this data directory established ({since}): it was created "
                f"{meta.get('anchor_not_before')}; {way_out}")
    return None


def stored_ledger_identity(db_path: Path | str) -> dict[str, str] | None:
    """The identity of the ledger in the database file, or None if there is no file or no ledger in it. Read
    only (`immutable`), like ledger_file_problem, which the caller has run: a write-ahead log with changes
    was refused there. A database whose name or sidecar is not a plain file is not opened."""
    if database_link_problem(db_path) or not Path(db_path).is_file():
        return None
    con = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True)
    try:
        if not con.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'meta'").fetchall():
            return None
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        return ledger_identity(meta) if meta else None
    except (sqlite3.Error, KeyError):
        return None
    finally:
        con.close()


def ledger_file_problem(db_path: Path | str, *, origin: str, signer_kid: str | None,
                        established: dict[str, str] | None = None) -> str | None:
    """What Ledger(db_path, ..., origin=origin, established=established) would refuse in the ledger
    database, or None. Read only: opened `immutable` (no -wal/-shm file is created). The established-ledger,
    origin and current-key checks are the ones Ledger runs when it opens (_established_problem,
    _origin_problem, _signer_problem). A database that is missing or has no tables is one Ledger
    initialises, so nothing is wrong with it unless a ledger was established here already. `signer_kid`
    None skips the key check (no key to compare)."""
    if not Path(db_path).exists():
        return _established_problem(db_path, None, established)
    con = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True)
    try:
        if not con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            return _established_problem(db_path, None, established)
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        events = [json.loads(r[0]) for r in con.execute("SELECT envelope FROM key_events ORDER BY id")]
        if not meta:
            return _established_problem(db_path, None, established)
        problem = _established_problem(db_path, meta, established) or _origin_problem(meta, origin)
        if problem is None and signer_kid is not None:
            problem = _signer_problem(_current_kid(meta, events), signer_kid)
        return problem
    except (sqlite3.Error, ValueError, KeyError) as exc:
        return f"the ledger database {db_path} cannot be read ({type(exc).__name__}: {exc})"
    finally:
        con.close()


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
