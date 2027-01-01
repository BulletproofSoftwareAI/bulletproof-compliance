"""bpcd: the central compliance server.

One process. The ledger, background jobs and session store assume a single
writer, so startup takes an exclusive lock on the data directory and refuses
to run a second copy (for example under `uvicorn --workers 2`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import stat
import threading
import time
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from ..controls.engine import ControlSet, default_controls, evaluate, load_controls, requirement_status
from ..controls.frameworks import FRAMEWORKS
from ..core.canonical import canonical_bytes
from ..core.ledger import IdempotencyConflict, Ledger, LedgerError
from ..core.signing import FileSigner, Signer, data_directory_problem, directory_problem, public_jwk
from ..core.merkle import consistency_proof
from ..docs.issue import Seal, issued_documents, stored_output
from ..core.timefmt import utc_now
from .config import ConfigError, ServerConfig, SingleProcessError
from .github import GitHubSync, SyncReport
from .frame import FrameSettings, NewSessionCookie
from .headers import SecurityHeadersMiddleware
from .auth import SUMMARY_TOKEN_PREFIX, hash_token
from .secretfile import SecretFileError, read_token_file
from .integrity import checkpoint_signature_ok
from .oidc import GitHubOidc, OidcError, ci_attrs, policy_problem
from .ratelimit import Throttle, TokenBucket, retry_after_header
from .retention import RetentionReport, run_retention
from .stepup import STEP_UP_LIMIT, STEP_UP_WINDOW_S
from .store import Store
from .trust import CREDENTIALS, TrustError, authorise
from .tsa import TsaError, http_stamper, timestamp
from .tsa import verify as verify_timestamp

log = logging.getLogger("bpcd")

# Keys that can be worked out beforehand: `gha:` is action/ingest's, `gh:` the GitHub sync's. Whoever used one first with
# another credential would keep the real record out.
RESERVED_KEYS = {"ingest": ("gha:", "gh:"), "github_oidc": ("gh:",)}
INGEST_FIELDS = frozenset({"type", "idempotency_key", "actor", "classification", "client_ts", "attrs",
                           "payload_b64"})
SERVER_SET_FIELDS = frozenset({"assurance", "actor_kind"})
MAX_GATE_TITLE = 200


__all__ = ["SingleProcessError", "create_app", "directory_problems", "open_services", "run_sync_once",
           "single_process_lock", "startup_problems"]


class ApiError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None,
                 more: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = headers
        self.more = more or {}


@dataclass
class Services:
    cfg: ServerConfig
    ledger: Ledger
    store: Store
    signer: Signer
    seal: Seal
    oidc: GitHubOidc
    github_client_factory: Any = None
    tsa_stamper: Any = None
    controls: ControlSet | None = None
    ingest_limiter: TokenBucket | None = None
    issue_lock: threading.Lock = field(default_factory=threading.Lock)
    # failed TOTP step-up codes per user (stepup.py)
    step_up_throttle: Throttle = field(default_factory=lambda: Throttle(STEP_UP_LIMIT, STEP_UP_WINDOW_S))
    last_sync: dict[str, Any] = field(default_factory=dict)
    # health/v1: the outcome of the last timestamping attempt, "" until one ran (checkpoint_job)
    tsa_last: str = ""

    def close(self) -> None:
        """Close both databases. Only when no thread uses them any more."""
        try:
            self.ledger.close()
        finally:
            self.store.close()


def open_services(cfg: ServerConfig, *, oidc: GitHubOidc | None = None,
                  github_client_factory: Any = None, tsa_stamper: Any = None) -> Services:
    # The store remembers the ledger this data directory established. With one remembered, Ledger opens
    # that ledger only: a missing, empty or other ledger is refused, never replaced by a new one. The
    # ledger first, the row second: a kill between the two leaves a ledger and no row, which the next open
    # records, never a row without a ledger. The row goes into the database file at once, where the
    # startup check (startup_problems) reads it without writing.
    store = Store(cfg.store_db)
    ledger: Ledger | None = None
    try:
        established = store.established_ledger()
        # The first start creates the key before the ledger, so a ledger without its key has lost it.
        had_ledger = established is not None or os.path.lexists(cfg.ledger_db)
        if had_ledger and not os.path.lexists(cfg.ledger_key):
            raise LedgerError(f"the ledger signing key {cfg.ledger_key} is missing, and this data directory already "
                              "has a ledger signed with it; no new key was created. Restore the key from a backup")
        signer = FileSigner.load_or_create(cfg.ledger_key)
        if had_ledger and not os.path.lexists(cfg.blob_dir):  # Ledger creates it again, empty
            log.warning("the evidence directory %s was missing and is created again, empty: evidence recorded "
                        "before cannot be opened until the directory is restored from a backup", cfg.blob_dir)
        ledger = Ledger(cfg.ledger_db, cfg.blob_dir, signer=signer, origin=cfg.origin, established=established)
        if store.establish_ledger(ledger.identity()):
            store.checkpoint_wal()
        # Only the first document creates documents/, so its absence is a loss only when one was issued.
        if not os.path.lexists(cfg.docs_dir) and any(issued_documents(ledger, p) for p in ledger.projects()):
            log.warning("the documents directory %s is missing: documents issued before cannot be opened until it "
                        "is restored from a backup", cfg.docs_dir)
        return Services(
            cfg=cfg,
            ledger=ledger,
            store=store,
            signer=signer,
            seal=Seal(cfg.seal_key, cfg.seal_cert),
            oidc=oidc or GitHubOidc(cfg.oidc_audience),
            github_client_factory=github_client_factory,
            tsa_stamper=tsa_stamper if tsa_stamper is not None
            else (http_stamper(cfg.tsa_url) if cfg.tsa_url else None),
            controls=configured_controls(cfg),
            ingest_limiter=TokenBucket(rate_per_s=cfg.ingest_rate_per_min / 60, burst=max(1, cfg.ingest_burst))
            if cfg.ingest_rate_per_min > 0 else None,
        )
    except BaseException:
        if ledger is not None:
            ledger.close()
        store.close()
        raise


def latest_global(ledger: Ledger) -> dict[str, Any] | None:
    cps = [c for c in ledger.checkpoints() if c["kind"] == "global"]
    return max(cps, key=lambda c: c["size"]) if cps else None


def stamp_latest(svc: Services) -> bool:
    """Get an RFC 3161 token for the newest global checkpoint if it has none. True if one was stored."""
    cp = latest_global(svc.ledger)
    if svc.tsa_stamper is None or cp is None or svc.store.timestamp_for(cp["size"]) is not None:
        return False
    note = cp["note"].encode("utf-8")
    token = timestamp(note, stamper=svc.tsa_stamper)
    status = verify_timestamp(token, note)  # imprint and signature; trust is the auditor's call
    if not (status.intact and status.valid):
        raise TsaError("the TSA returned a token that does not verify")
    svc.store.add_timestamp(cp["size"], cp["root"], token, gen_time=status.gen_time, tsa=status.tsa)
    return True


def checkpoint_job(svc: Services) -> None:
    svc.ledger.checkpoint()
    try:
        if stamp_latest(svc):
            svc.tsa_last = "ok"
    except TsaError:
        svc.tsa_last = "failed"
        log.exception("timestamping the global checkpoint failed; it stays unstamped and is retried")


HEALTH_NAME = "compliance-server"  # the catalog's name (bulletproof-marketplace catalog/services.json)
_HEALTH_RANK = {"ok": 0, "degraded": 1, "down": 2}


def server_version() -> str:
    try:
        return _pkg_version("bulletproof-compliance")
    except PackageNotFoundError:
        return "0.0.0"


def health_checks(svc: Services) -> list[dict[str, str]]:
    """health/v1 checks (bulletproof-marketplace contracts/health-v1.md). The ledger is required: one
    read of its metadata, no signature check (that is /readyz). Timestamping is optional and reported
    from in-process state only: the TSA is never called here. No detail names a project, path or URL."""
    try:
        origin_ok = svc.ledger.meta().get("origin") == svc.cfg.origin
        ledger = ({"name": "ledger", "status": "ok", "detail": "readable"} if origin_ok else
                  {"name": "ledger", "status": "down", "detail": "origin is not the configured one"})
    except (sqlite3.Error, LedgerError) as exc:
        ledger = {"name": "ledger", "status": "down", "detail": f"unreadable ({type(exc).__name__})"}
    if svc.tsa_stamper is None:
        tsa = {"name": "timestamping", "status": "off", "detail": "not configured"}
    elif svc.tsa_last == "failed":
        tsa = {"name": "timestamping", "status": "degraded", "detail": "last timestamp request failed"}
    elif svc.tsa_last == "ok":
        tsa = {"name": "timestamping", "status": "ok", "detail": "last timestamp stored"}
    else:
        tsa = {"name": "timestamping", "status": "ok", "detail": "no timestamp requested yet"}
    return [ledger, tsa]


def health_overall(checks: list[dict[str, str]]) -> str:
    """The worst check status; `off` never counts."""
    worst = "ok"
    for c in checks:
        if c["status"] != "off" and _HEALTH_RANK[c["status"]] > _HEALTH_RANK[worst]:
            worst = c["status"]
    return worst


class ProcessLock:
    """The held lock on bpcd.lock, as single_process_lock yields it. Leaving the `with` releases it, unless
    keep_until was called: then it is released when the callback it registered runs, or by the OS when the
    process exits, whichever comes first. `released` is set once the descriptor is closed."""

    def __init__(self, fd: int) -> None:
        self._fd: int | None = fd
        self._mutex = threading.Lock()
        self.kept = False
        self.released = threading.Event()

    def release(self) -> None:
        """Close the descriptor (which releases the flock). Safe to call from any thread, more than once."""
        with self._mutex:
            if self._fd is None:
                return
            fd, self._fd = self._fd, None
            os.close(fd)
            self.released.set()

    def keep_until(self, register) -> None:  # type: ignore[no-untyped-def]
        """Keep the lock past the end of the `with`: `register(self.release)` arranges the release."""
        self.kept = True
        register(self.release)


@contextlib.contextmanager
def single_process_lock(path: Path):  # type: ignore[no-untyped-def]
    if int(os.environ.get("WEB_CONCURRENCY", "1")) > 1:
        raise SingleProcessError("bpcd runs as exactly one worker; unset WEB_CONCURRENCY or set it to 1")
    # The data directory is never created here (init makes it): it must be there, real, ours, ours to write.
    problem = data_directory_problem(path.parent) or (None if path.parent.is_dir() else f"{path.parent} is missing")
    if problem:
        raise SingleProcessError(f"refusing the lock file {path}: {problem}")
    # Never through a symlink, never blocking on a FIFO; then the descriptor itself is judged before anything
    # is written: a regular file of ours, with one name, owner only. Nothing is truncated before the lock.
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        what = "a symbolic link" if exc.errno == errno.ELOOP else (exc.strerror or type(exc).__name__)
        raise SingleProcessError(f"refusing the lock file {path}: {what}; remove it") from None
    lock = ProcessLock(fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 \
                or stat.S_IMODE(st.st_mode) & 0o077:
            raise SingleProcessError(f"refusing the lock file {path}: not a private regular file of this user "
                                     "with one name; remove it")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SingleProcessError(f"another bpcd process holds {path}; bpcd runs as exactly one worker") from exc
        os.ftruncate(fd, 0)
        os.write(fd, str(os.getpid()).encode())
        yield lock
    finally:
        if not lock.kept:  # kept: work of this process still uses the data directory (see ProcessLock)
            lock.release()


# ── background jobs ──────────────────────────────────────────────────────────


def run_sync_once(svc: Services) -> list[SyncReport]:
    factory = svc.github_client_factory
    if factory is None:
        token = svc.cfg.github_token()
        if not token:
            return []
        import httpx

        def factory():  # type: ignore[no-untyped-def]
            return httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=20, follow_redirects=False)
    reports = []
    with factory() as client:
        sync = GitHubSync(svc.ledger, client=client, api=svc.cfg.github_api)
        for project in svc.store.projects():
            for repo in project["repos"]:
                rep = SyncReport()
                try:
                    sync.sync_repo(project["id"], repo, rep)
                except Exception as exc:  # one repo failing must not stop the others
                    rep.errors.append(f"{repo}: {type(exc).__name__}: {exc}")
                reports.append(rep)
                svc.last_sync[repo] = {"appended": rep.appended, "errors": rep.errors[:5]}
    return reports


def retention_job(svc: Services) -> RetentionReport:
    projects = [p["id"] for p in svc.store.projects()]
    report = run_retention(svc.ledger, projects, days=svc.cfg.retention_days)
    if report.erased or report.errors:
        log.info("retention: erased %d payloads (cut-off %s), %d kept under hold, %d errors",
                 len(report.erased), report.cutoff, report.held, len(report.errors))
    return report


SHUTDOWN_WAIT_S = 10  # at shutdown, how long to wait for ledger work still running in worker threads


class WorkerThreads:
    """Work that runs in a worker thread and can outlive whoever awaited it: a summary computation
    abandoned after its deadline, a periodic job whose task is cancelled at shutdown. Cancelling the
    awaiting task does not stop the thread, so the lifespan waits for these before it closes the ledger.

    Two records of the same work: the futures (on the event loop, which the lifespan awaits) and a count of
    calls handed to a worker that have not returned yet, kept under a lock and decremented by the worker
    thread itself. The count does not need the event loop, so it stays true after the loop has stopped:
    `idle()` and `when_idle()` read it, and the lifespan uses them to decide when the process lock may go.
    A call counts from the moment it is handed over, so work that has not started yet is never missed."""

    def __init__(self) -> None:
        self._running: set[asyncio.Future] = set()  # type: ignore[type-arg]
        self._mutex = threading.Lock()
        self._active = 0
        self._on_idle: list[Any] = []

    async def run(self, fn):  # type: ignore[no-untyped-def]
        """run_in_threadpool(fn), tracked until the thread returns even if this await is cancelled."""
        def tracked():  # type: ignore[no-untyped-def]
            try:
                return fn()
            finally:
                self._returned()

        with self._mutex:
            self._active += 1
        try:
            fut = asyncio.ensure_future(run_in_threadpool(tracked))
        except BaseException:
            self._returned()
            raise
        self._running.add(fut)
        fut.add_done_callback(self._running.discard)
        return await asyncio.shield(fut)

    def _returned(self) -> None:
        with self._mutex:
            self._active -= 1
            callbacks, self._on_idle = (self._on_idle, []) if self._active == 0 else ([], self._on_idle)
        for callback in callbacks:
            try:
                callback()
            except Exception:  # a failing callback must not turn the work's own result into an error
                log.exception("a callback for idle worker threads failed")

    def running(self) -> list[asyncio.Future]:  # type: ignore[type-arg]
        return list(self._running)

    def idle(self) -> bool:
        """True if every call handed to a worker thread has returned."""
        with self._mutex:
            return self._active == 0

    def when_idle(self, callback) -> None:  # type: ignore[no-untyped-def]
        """Call `callback` once every call handed to a worker has returned: now, or in the thread of the last
        one to return. Called once."""
        with self._mutex:
            if self._active:
                self._on_idle.append(callback)
                return
        callback()


async def _wait_for_workers(pending, timeout: float) -> bool:  # type: ignore[no-untyped-def]
    """Wait at most `timeout` s for the futures in `pending` to finish. True if none is still running."""
    pending = [f for f in pending if not f.done()]
    if not pending:
        return True
    _done, still = await asyncio.wait(pending, timeout=timeout)
    return not still


async def _every(seconds: int, fn, name: str, workers: WorkerThreads) -> None:  # type: ignore[no-untyped-def]
    while True:
        try:
            await workers.run(fn)
        except Exception:
            log.exception("job %s failed", name)
        await asyncio.sleep(seconds)


# ── ingest ───────────────────────────────────────────────────────────────────


async def _read_json(request: Request, limit: int) -> dict[str, Any]:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise ApiError(413, f"request body over {limit} bytes")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise ApiError(413, f"request body over {limit} bytes")
        chunks.append(chunk)
    try:
        body = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(422, "body must be JSON") from exc
    if not isinstance(body, dict):
        raise ApiError(422, "body must be a JSON object")
    return body


def _credential(svc: Services, request: Request, project: str) -> tuple[str, dict[str, Any] | None]:
    """Return (credential class, OIDC claims or None) for the request, checked against the project."""
    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "missing bearer credential")
    if token.startswith("bpci_"):
        owner = svc.store.project_for_ingest_token(token)
        if owner is None:
            raise ApiError(401, "unknown or revoked ingest token")
        if owner != project:
            raise ApiError(403, "this ingest token belongs to a different project")
        return "ingest", None
    if token.count(".") == 2:
        try:
            claims = svc.oidc.verify(token)
        except OidcError as exc:
            raise ApiError(401, f"GitHub OIDC token rejected: {exc}") from exc
        owner = svc.store.project_for_repo(claims["repository"])
        if owner != project:
            raise ApiError(403, f"repository {claims['repository']} is not connected to project {project}")
        # The signature proves a workflow in the repository ran, not that it is one the project trusts.
        problem = policy_problem(claims, svc.store.ci_policy(project))
        if problem:
            raise ApiError(403, f"GitHub OIDC token refused: {problem}")
        if isinstance(claims.get("repository_id"), str) and claims["repository_id"]:
            svc.store.bind_repository_id(project, claims["repository"], claims["repository_id"])
        return "github_oidc", claims
    raise ApiError(401, "unrecognised credential")


def _rate_limit(svc: Services, request: Request, project: str, credential: str,
                claims: dict[str, Any] | None) -> None:
    """Spend a token from this credential's bucket; only authenticated callers reach it."""
    if svc.ingest_limiter is None:
        return
    if credential == "ingest":
        key = "ingest:" + hash_token(request.headers["authorization"].partition(" ")[2])
    else:
        key = f"oidc:{project}:{(claims or {}).get('repository')}"
    wait = svc.ingest_limiter.take(key)
    if wait is not None:
        raise ApiError(429, "ingest rate limit reached for this credential; retry later",
                       headers={"Retry-After": retry_after_header(wait)})


def _already_stored(svc: Services, rec: dict[str, Any], rtype: str, classification: Any, client_ts: str | None,
                    attrs: dict[str, Any], payload: bytes | None) -> bool:
    """Whether `rec`, which has the caller's key, is the caller's evidence: the same content, sent by the same run on the
    same commit, and made when the caller says, if it says so."""
    theirs, ours = rec["attrs"].get("ci"), attrs["ci"]
    if rec["assurance"] != "ci_verified" or type(theirs) is not dict or not all(
            ours.get(k) and theirs.get(k) == ours[k] for k in ("repository", "run_id", "sha")):
        return False
    if (rec["type"], rec["classification"]) != (rtype, classification) or \
            canonical_bytes({**rec["attrs"], "ci": None}) != canonical_bytes({**attrs, "ci": None}):
        return False
    if client_ts is not None and rec["client_ts"] != client_ts:
        return False
    if (rec["payload_ref"] is None) != (payload is None):
        return False
    try:
        return svc.ledger.read_payload(rec["project"], rec["seq"]) == payload
    except LedgerError:  # the stored file was changed, so it is not the caller's
        return False


def ingest(svc: Services, project: str, credential: str, claims: dict[str, Any] | None,
           body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    forced = SERVER_SET_FIELDS & set(body)
    if forced:
        raise ApiError(403, f"{', '.join(sorted(forced))} cannot be supplied: the server sets them from your credential")
    unknown = set(body) - INGEST_FIELDS
    if unknown:
        raise ApiError(422, f"unknown fields: {sorted(unknown)}")
    rtype = body.get("type")
    if type(rtype) is not str:
        raise ApiError(422, "type must be a string")
    try:
        assurance = authorise(credential, rtype)
    except TrustError as exc:
        raise ApiError(403, str(exc)) from exc
    attrs = {} if body.get("attrs") is None else body["attrs"]
    if type(attrs) is not dict:
        raise ApiError(422, "attrs must be an object")
    key = body.get("idempotency_key")
    if type(key) is str and key.startswith(RESERVED_KEYS.get(credential, ())):
        raise ApiError(403, f"an idempotency_key that starts with {key.partition(':')[0]}: is kept for the records of "
                            + ("the GitHub sync" if key.startswith("gh:") else "GitHub Actions runs"))
    actor = body.get("actor")
    if credential == "github_oidc":
        if "ci" in attrs or actor is not None:
            raise ApiError(422, "attrs.ci and actor are set by the server from the OIDC token")
        attrs = {**attrs, "ci": ci_attrs(claims or {})}
        actor = f"github-actions:{claims['workflow_ref']}"[:320] if claims else None
    payload = None
    if body.get("payload_b64") is not None:
        if type(body["payload_b64"]) is not str:
            raise ApiError(422, "payload_b64 must be a string")
        try:
            payload = base64.b64decode(body["payload_b64"], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ApiError(422, "payload_b64 is not valid base64") from exc
    if rtype == "gate_request":
        title = attrs.get("title")
        if type(title) is not str or not 0 < len(title.strip()) <= MAX_GATE_TITLE:
            raise ApiError(422, f"gate_request needs attrs.title (1-{MAX_GATE_TITLE} characters)")
    try:
        res = svc.ledger.append(
            project, type=rtype, actor=actor, actor_kind=CREDENTIALS[credential].actor_kind, assurance=assurance,
            idempotency_key=body.get("idempotency_key"), classification=body.get("classification", "internal"),
            payload=payload, client_ts=body.get("client_ts"), attrs=attrs,
        )
    except IdempotencyConflict as exc:
        more = {"already_stored": _already_stored(svc, exc.existing, rtype, body.get("classification", "internal"),
                                                  body.get("client_ts"), attrs, payload)} if credential == "github_oidc" else None
        raise ApiError(409, str(exc), more=more) from exc
    except ValueError as exc:  # LedgerError and timestamp/shape errors from the core
        raise ApiError(422, str(exc)) from exc
    out: dict[str, Any] = {"record": res.record, "receipt": res.receipt, "replayed": res.replayed}
    if rtype == "gate_request":
        out["gate_id"] = svc.store.open_gate(project, attrs["title"].strip(), res.record["seq"])
    return (200 if res.replayed else 201), out


# ── the read-only cross-project summary ──────────────────────────────────────

SUMMARY_STATUSES = ("satisfied", "risk_accepted", "stale", "failing", "no_population")
_NO_SUMMARY = hashlib.sha256(b"summary credential not configured").digest()  # compared against when off


def summary_token_digest(cfg: ServerConfig) -> bytes | None:
    """SHA-256 of the token in cfg.summary_token_file, or None when the summary credential is off."""
    if not cfg.summary_token_file:
        return None
    try:
        token = read_token_file(cfg.summary_token_file, prefix=SUMMARY_TOKEN_PREFIX)
    except SecretFileError as exc:
        raise ConfigError(f"summary_token_file: {exc}") from None
    return hashlib.sha256(token.encode("ascii")).digest()


def configured_controls(cfg: ServerConfig) -> ControlSet:
    """The internal controls serve evaluates: cfg.controls_file, or the packaged default set."""
    return load_controls(cfg.controls_file) if cfg.controls_file else default_controls()


MAX_DIRECTORY_PROBLEMS = 20  # a tree of bad directories is reported by its first few, then counted


def _tree_problems(top: Path, depth: int, found: list[str], *, files_below: bool) -> None:
    """The `depth` levels below `top` (a checked directory) are directory-only: every entry at them, whatever
    it is (a link, a regular file, a FIFO, a socket, a device), must pass directory_problem (lstat: nothing is
    followed or opened), and only an accepted directory is descended into. With `files_below`, the level
    beneath those is file-only (blobs, document files): every entry there must be a regular file, judged by
    its lstat type (from the directory listing; nothing is opened, so a FIFO cannot block the check)."""
    if depth <= 0:
        if files_below:
            _file_level_problems(top, found)
        return
    try:
        entries = sorted(os.scandir(top), key=lambda e: e.name)
    except FileNotFoundError:  # removed since it was checked: nothing beneath it to judge
        return
    except OSError as exc:
        found.append(f"directory: {top} cannot be listed ({exc.strerror or type(exc).__name__})")
        return
    for entry in entries:
        problem = directory_problem(entry.path)  # None: a sound directory, or nothing there any more
        if problem:
            found.append(f"directory: {problem}")
        else:
            _tree_problems(Path(entry.path), depth - 1, found, files_below=files_below)


def _file_level_problems(directory: Path, found: list[str]) -> None:
    try:
        entries = sorted(os.scandir(directory), key=lambda e: e.name)
    except FileNotFoundError:
        return
    except OSError as exc:
        found.append(f"directory: {directory} cannot be listed ({exc.strerror or type(exc).__name__})")
        return
    for entry in entries:
        try:
            regular = entry.is_file(follow_symlinks=False)
        except FileNotFoundError:  # removed meanwhile
            continue
        if not regular:
            found.append(f"file: {entry.path} is not a regular file (a symbolic link, a directory, a FIFO or "
                         "another entry); bpcd keeps only regular files at this level: remove or restore it")


def directory_problems(cfg: ServerConfig) -> list[str]:
    """Every entry bpcd must refuse in the directory tree beneath the data directory, or []. Reads only.

    The data directory (resolved once, in ServerConfig: it may be the operator's link), keys/, blobs/ and
    documents/ (when there), every entry in blobs/, and every entry at documents/<project>/<type>/<id>: each
    must be a real directory (checked without following a link), owned by bpcd's user, that the group and
    others cannot write (signing.directory_problem), and the data directory itself must give the group and
    others no access at all (signing.data_directory_problem: it holds the credential store and the keys,
    whatever mode SQLite gave an older database); a file, FIFO or socket at one of those names is refused
    like a link. Beneath those, every entry in blobs/<project>/ and in documents/<p>/<type>/<id>/ (blobs and
    document files) must be a regular file, judged by lstat type without opening it. init, `init --check`,
    serve and every other command run this one check. A missing keys/, blobs/ or documents/ is no problem
    here (the files in keys/ are checked by their own loaders; serve and the first document create the others).
    """
    root = cfg.data_dir
    problem = data_directory_problem(root) or (None if root.is_dir() else f"{root} is missing")
    if problem:
        return [f"directory: {problem}"]
    found: list[str] = []
    # keys/ holds only files its loaders judge; blobs/<project>/<ref> and documents/<p>/<type>/<id>/<file>
    # are the file-only levels beneath the directory-only ones.
    for top, depth, files_below in ((cfg.keys_dir, 0, False), (cfg.blob_dir, 1, True), (cfg.docs_dir, 3, True)):
        problem = directory_problem(top)
        if problem:
            found.append(f"directory: {problem}")
        elif top.is_dir():
            _tree_problems(top, depth, found, files_below=files_below)
    shown = found[:MAX_DIRECTORY_PROBLEMS]  # each labelled "directory:" or "file:"
    if len(found) > MAX_DIRECTORY_PROBLEMS:
        shown.append(f"directory: and {len(found) - MAX_DIRECTORY_PROBLEMS} more like these")
    return shown


def startup_problems(cfg: ServerConfig) -> list[str]:
    """Everything that stops `bpcd serve` from starting on an initialised data directory, or []. Reads only.

    `bpcd serve` runs this before it listens and refuses to start on any problem; `bpcd init --check`
    reports the same list. First the directories (directory_problems, which every command runs), then
    each item with the loader serve itself uses: the summary token
    (summary_token_digest, as create_app), the controls (configured_controls, as open_services), the ledger
    key (FileSigner.load, which load_or_create uses for an existing key; on an initialised data directory a
    missing key is refused, never replaced), the ledger database (the established-ledger, origin and
    current-key checks Ledger runs when it opens: once the store remembers a ledger, a missing, empty or
    other one is refused), the seal key and certificate (the reader seal_pdf uses, so a broken seal stops the
    server at start rather than at the first document) and the store (store_file_problem).
    """
    from ..docs.seal import SealError, load_certificate, load_seal_key, seal_matches
    from ..controls.engine import ControlError
    from ..core.ledger import ledger_file_problem
    from ..core.signing import KeyringError
    from .store import database_entry_problem, established_ledger_recorded, store_file_problem

    problems = directory_problems(cfg)  # first: the files below are only meaningful in sound directories
    try:  # what single_process_lock refuses, judged without opening it (that would create or lock it)
        st = os.lstat(cfg.lock_file)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 \
                or stat.S_IMODE(st.st_mode) & 0o077:
            problems.append(f"lock: refusing the lock file {cfg.lock_file}: not a private regular file of this "
                            "user with one name; remove it")
    except FileNotFoundError:
        pass
    try:
        summary_token_digest(cfg)
    except ConfigError as exc:
        problems.append(str(exc))
    try:
        configured_controls(cfg)
    except ControlError as exc:
        problems.append(f"controls_file: {exc}")
    signer_kid = None
    try:
        signer_kid = FileSigner.load(cfg.ledger_key).kid
    except KeyringError as exc:
        problems.append(f"ledger key: {exc}")
    store_problem = store_file_problem(cfg.store_db)
    established = None  # the ledger the store remembers; a store that cannot be read is reported below
    if store_problem is None:
        try:
            established = established_ledger_recorded(cfg.store_db)
        except sqlite3.Error as exc:
            store_problem = f"{cfg.store_db} is not a readable SQLite database ({exc})"
    problem = database_entry_problem(cfg.ledger_db)  # no link, no unreadable WAL: SQLite would write there
    if problem:
        problems.append(f"ledger: {problem}")
    else:  # a ledger that is not there yet is created by the first start; one lost after it is refused
        problem = ledger_file_problem(cfg.ledger_db, origin=cfg.origin, signer_kid=signer_kid,
                                      established=established)
        if problem:
            problems.append(f"ledger: {problem}")
    try:
        key = load_seal_key(cfg.seal_key)  # one descriptor, never a symlink: what is checked is what is read
        # The certificate is public (a link to it is accepted): its kind, its presence and its key matter.
        if not os.path.lexists(cfg.seal_cert):
            raise SealError(f"{cfg.seal_cert.name} is missing from {cfg.keys_dir}")
        if not seal_matches(key, load_certificate(cfg.seal_cert)):
            raise SealError(f"{cfg.seal_cert.name} does not certify {cfg.seal_key.name}")
    except (SealError, OSError, ValueError) as exc:
        problems.append(f"seal: {exc}")
    if store_problem:
        problems.append(f"store: {store_problem}")
    return problems


def _check_summary_credential(request: Request, digest: bytes | None) -> None:
    """Accept only `Authorization: Bearer <the summary token>`. Hashes are compared in constant time, and the
    presented value is never logged or echoed."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    presented = hashlib.sha256(token.encode("utf-8", "surrogateescape")).digest()
    matches = hmac.compare_digest(presented, digest if digest is not None else _NO_SUMMARY)
    if digest is None or scheme.lower() != "bearer" or not matches:
        raise ApiError(401, "missing or unknown summary credential")


def _monotonic() -> float:
    return time.monotonic()


SUMMARY_RETRY_AFTER_S = 5
SUMMARY_COMPUTE_TIMEOUT_S = 120  # after this a computation is abandoned and its caller gets a 503
SUMMARY_MIN_STALE_S = 60


class SummaryCache:
    """One computation of the summary in flight at a time, at most once per `ttl_s` seconds, and no caller
    ever waits for it in a worker thread.

    Runs on the event loop, so deciding who computes needs no lock. The computation runs in one worker
    thread. The caller that starts it awaits the result without holding a worker, for at most
    SUMMARY_COMPUTE_TIMEOUT_S; a computation still running after that is abandoned (its late result is
    discarded) and the next caller starts a new one. Callers that arrive meanwhile get the previous result
    marked `"stale": true` if it is younger than `max_stale_s` (10 x ttl, at least 60 s), otherwise 503
    with Retry-After. Other routes keep their workers, so /readyz and ingest stay responsive. An abandoned
    computation stays tracked in `workers` until its thread returns, so shutdown does not close the
    ledger under it.

    With ttl 0 nothing is cached and nothing old is served: every call starts a computation unless one
    is already running, and a call that arrives while one runs gets 503 with Retry-After.
    """

    def __init__(self, ttl_s: int, workers: WorkerThreads | None = None) -> None:
        self.workers = workers or WorkerThreads()  # every computation, abandoned ones too, until it returns
        self.ttl_s = max(0, ttl_s)
        self.max_stale_s = max(10 * self.ttl_s, SUMMARY_MIN_STALE_S) if self.ttl_s else 0
        self._value: dict[str, Any] | None = None
        self._at = 0.0
        self._task: asyncio.Future | None = None  # type: ignore[type-arg]
        self._task_started = 0.0
        self._generation = 0

    def _age(self) -> float:
        return _monotonic() - self._at

    def _out(self, *, stale: bool) -> dict[str, Any]:
        return {**self._value, "stale": stale}  # type: ignore[dict-item]

    async def _refresh(self, compute, generation: int) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
        try:
            value = await self.workers.run(compute)
        except Exception as exc:  # the caller gets a 503; a background refresh keeps the previous value
            log.warning("summary: computing it failed (%s)", type(exc).__name__)
            value = None
        if generation != self._generation:
            return None  # abandoned after its deadline: a newer computation owns the cache
        self._task = None
        if value is not None:
            self._value, self._at = value, _monotonic()
        return value

    def _start(self, compute) -> asyncio.Future | None:  # type: ignore[no-untyped-def,type-arg]
        """Start a computation unless one runs; return it if this call started it."""
        if self._task is not None and _monotonic() - self._task_started >= SUMMARY_COMPUTE_TIMEOUT_S:
            log.warning("summary: a computation ran past %s s and was abandoned", SUMMARY_COMPUTE_TIMEOUT_S)
            self._task = None
        if self._task is not None:
            return None
        self._generation += 1
        self._task_started = _monotonic()
        self._task = asyncio.ensure_future(self._refresh(compute, self._generation))
        return self._task

    async def get(self, compute) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        if self._value is not None and self.ttl_s and self._age() < self.ttl_s:
            return self._out(stale=False)
        busy = ApiError(503, "the summary is being computed; retry shortly",
                        headers={"Retry-After": str(SUMMARY_RETRY_AFTER_S)})
        started = self._start(compute)
        if self._value is not None and self.max_stale_s and self._age() < self.max_stale_s:
            return self._out(stale=True)
        if started is None:
            raise busy
        try:
            value = await asyncio.wait_for(asyncio.shield(started), SUMMARY_COMPUTE_TIMEOUT_S)
        except TimeoutError:
            value = None
            if self._task is started:  # abandon it now: its late result must never reach the cache
                self._generation += 1
                self._task = None
                log.warning("summary: a computation ran past %s s and was abandoned", SUMMARY_COMPUTE_TIMEOUT_S)
        if value is None:
            raise busy
        return {**value, "stale": False}


def cross_project_summary(svc: Services) -> dict[str, Any]:
    """Per project and in total: records, open gates, and controls by status as evaluated now."""
    def zero() -> dict[str, int]:
        return {"total": 0, "with_current_evidence": 0, **{s: 0 for s in SUMMARY_STATUSES}}

    totals = {"projects": 0, "records": 0, "open_gates": 0, "controls": zero()}
    projects = []
    for p in svc.store.projects():
        controls = zero()
        for result in evaluate(svc.ledger, p["id"], svc.controls):
            controls["total"] += 1
            controls[result.status] = controls.get(result.status, 0) + 1
        controls["with_current_evidence"] = controls["satisfied"]
        entry = {"id": p["id"], "name": p["name"], "records": svc.ledger.size(p["id"]),
                 "open_gates": len(svc.store.gates(status="open", project=p["id"])), "controls": controls}
        projects.append(entry)
        totals["projects"] += 1
        totals["records"] += entry["records"]
        totals["open_gates"] += entry["open_gates"]
        for k, v in controls.items():
            totals["controls"][k] = totals["controls"].get(k, 0) + v
    return {"as_of": utc_now(), "controls_version": svc.controls.version, "projects": projects, "totals": totals}


# ── app ──────────────────────────────────────────────────────────────────────


def create_app(cfg: ServerConfig, *, oidc: GitHubOidc | None = None, github_client_factory: Any = None,
               tsa_stamper: Any = None, run_jobs: bool = True, frame: FrameSettings | None = None) -> FastAPI:
    frame = frame or FrameSettings()
    summary_digest = summary_token_digest(cfg)  # a bad token file stops the server here, before it listens
    workers = WorkerThreads()  # ledger work that can outlive its caller; shutdown waits for it
    summary_cache = SummaryCache(cfg.summary_cache_seconds, workers)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        with single_process_lock(cfg.lock_file) as lock:
            app.state.process_lock = lock
            svc = open_services(cfg, oidc=oidc, github_client_factory=github_client_factory,
                                tsa_stamper=tsa_stamper)
            if frame.identity_mode:
                row = svc.store.user_auth_row(frame.identity_user)
                admin = svc.store.user(row["id"]) if row is not None else None
                if admin is None or "admin" not in admin.roles:
                    svc.close()
                    raise ConfigError(f"--identity-user {frame.identity_user} is not an active admin account here")
            app.state.svc = svc
            tasks = []
            if run_jobs:
                if cfg.checkpoint_interval_s > 0:
                    tasks.append(asyncio.create_task(_every(cfg.checkpoint_interval_s,
                                                            lambda: checkpoint_job(svc), "checkpoint", workers)))
                if cfg.sync_interval_s > 0:
                    tasks.append(asyncio.create_task(_every(cfg.sync_interval_s, lambda: run_sync_once(svc),
                                                            "github-sync", workers)))
                if cfg.retention_days > 0 and cfg.retention_interval_s > 0:
                    tasks.append(asyncio.create_task(_every(cfg.retention_interval_s, lambda: retention_job(svc),
                                                            "retention", workers)))
            try:
                yield
            finally:
                for t in tasks:
                    t.cancel()  # stops the loops; a job body already in a thread runs on and is waited for
                try:
                    await _wait_for_workers(workers.running(), SHUTDOWN_WAIT_S)
                    # Safe beside a reader still running: it is what the periodic checkpoint does beside requests.
                    svc.ledger.checkpoint()
                finally:  # also when the checkpoint fails or the wait is cancelled: decided by what still runs
                    if workers.idle():
                        svc.close()
                    else:
                        # Closing the connection under a thread still using it can crash the process, and
                        # releasing the lock would let a second bpcd open the ledger beside that thread. Both
                        # are kept: the lock until the last such thread returns (or the process exits).
                        log.warning("shutdown: ledger work still running in a worker thread after %s s; the "
                                    "ledger connection is left open for process exit, not closed under it, and "
                                    "the lock on %s is kept until that work ends (another bpcd is refused until "
                                    "then)", SHUTDOWN_WAIT_S, cfg.lock_file)
                        lock.keep_until(workers.when_idle)

    app = FastAPI(title="bpcd", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.frame = frame
    if frame.identity_mode:
        app.add_middleware(NewSessionCookie, frame=frame, secure=cfg.cookie_secure, max_age=cfg.session_hours * 3600)
    app.add_middleware(SecurityHeadersMiddleware, frame_ancestors=frame.frame_ancestors)

    @app.exception_handler(ApiError)
    async def api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse({"error": exc.message, **exc.more}, status_code=exc.status, headers=exc.headers)

    def svc_of(request: Request) -> Services:
        return request.app.state.svc

    @app.get("/healthz")
    def healthz(request: Request) -> dict[str, Any]:
        svc = svc_of(request)
        return {"ok": True, "origin": svc.cfg.origin}

    @app.get("/health")
    def health(request: Request) -> JSONResponse:
        """health/v1, public like /healthz (which stays as it is). 503 only when the ledger is down."""
        checks = health_checks(svc_of(request))
        status = health_overall(checks)
        body = {"contract": "health/v1", "name": HEALTH_NAME, "version": server_version().lstrip("v"),
                "status": status, "checks": checks}
        return JSONResponse(body, status_code=503 if status == "down" else 200,
                            headers={"Cache-Control": "no-store"})

    @app.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        """Health that reads the ledger: its metadata and the newest global checkpoint, whose signature is
        checked. 503 if either fails. No credential, so nothing about projects (the global checkpoint size is
        public in /v1/checkpoints/latest already)."""
        svc = svc_of(request)
        try:
            if svc.ledger.meta().get("origin") != svc.cfg.origin:
                raise LedgerError("the ledger's origin is not the configured one")
            cp = latest_global(svc.ledger)
            checkpoint = None
            if cp is not None:  # the signature check reads the ledger's keys too
                checkpoint = {"size": cp["size"],
                              "signature": "valid" if checkpoint_signature_ok(svc.ledger, cp) else "invalid"}
        except (sqlite3.Error, LedgerError) as exc:
            log.warning("readiness: the ledger cannot be read (%s)", type(exc).__name__)
            return JSONResponse({"ok": False, "ledger": "unreadable"}, status_code=503)
        ok = checkpoint is None or checkpoint["signature"] == "valid"
        return JSONResponse({"ok": ok, "origin": svc.cfg.origin, "ledger": "readable", "checkpoint": checkpoint,
                             "timestamping": "off" if svc.tsa_stamper is None else "on"},
                            status_code=200 if ok else 503)

    @app.get("/.well-known/jwks.json")
    def jwks(request: Request) -> dict[str, Any]:
        svc = svc_of(request)
        return {"keys": [{**public_jwk(svc.signer.public_key), "use": "sig", "alg": "EdDSA"}]}

    @app.get("/v1/checkpoints/latest")
    def latest_checkpoints(request: Request) -> dict[str, Any]:
        # No credential is asked for here, so only the global checkpoint is returned. A project's own
        # checkpoint is in /v1/projects/{project}/status, which takes that project's credential.
        cp = latest_global(svc_of(request).ledger)
        latest: dict[str, Any] = {}
        if cp is not None:
            latest["global"] = {"size": cp["size"], "root": cp["root"], "time": cp["ts"], "note": cp["note"]}
            ts = svc_of(request).store.timestamp_for(latest["global"]["size"])
            latest["global"]["timestamp"] = {"gen_time": ts["gen_time"], "tsa": ts["tsa"]} if ts else None
        return latest

    @app.get("/v1/proofs/global/consistency")
    def global_consistency(request: Request, old: int) -> dict[str, Any]:
        """Proof that the latest global checkpoint extends the one of size `old` (for witnesses)."""
        ledger = svc_of(request).ledger
        cp = latest_global(ledger)
        if cp is None:
            raise ApiError(404, "no global checkpoint yet")
        if not 0 < old <= cp["size"]:
            raise ApiError(400, f"old must be between 1 and {cp['size']}")
        leaves = ledger.global_leaves()[: cp["size"]]
        proof = [] if old == cp["size"] else consistency_proof(leaves, old)
        return {"old_size": old, "new_size": cp["size"], "new_root": cp["root"], "note": cp["note"],
                "proof": [p.hex() for p in proof]}

    @app.get("/v1/checkpoints/global/{size}/timestamp")
    def global_timestamp(size: int, request: Request) -> Response:
        row = svc_of(request).store.timestamp_for(size)
        if row is None:
            raise ApiError(404, "no timestamp for that checkpoint")
        return Response(row["token"], media_type="application/timestamp-reply")

    @app.get("/v1/projects/{project}/status")
    def project_status(project: str, request: Request) -> dict[str, Any]:
        svc = svc_of(request)
        _credential(svc, request, project)
        cps = [c for c in svc.ledger.checkpoints() if c["kind"] == "project" and c["project"] == project]
        cp = max(cps, key=lambda c: c["size"]) if cps else None
        return {
            "project": project,
            "records": svc.ledger.size(project),
            "checkpoint": {"size": cp["size"], "root": cp["root"], "time": cp["ts"]} if cp else None,
            "open_gates": [{"id": g["id"], "title": g["title"], "requested_ts": g["requested_ts"]}
                           for g in svc.store.gates(status="open", project=project)],
            "documents": [{"doc_id": r["attrs"]["doc_id"], "doc_type": r["attrs"]["doc_type"],
                           "subject": r["attrs"]["subject"], "version": r["attrs"]["version"],
                           "checks": r["attrs"].get("checks", {}), "issued": r["received_ts"]}
                          for r in issued_documents(svc.ledger, project)],
        }

    @app.get("/v1/projects/{project}/controls")
    def project_controls(project: str, request: Request, framework: str | None = None) -> dict[str, Any]:
        """Control results now, with each framework's requirements rolled up (all of them for `framework`)."""
        svc = svc_of(request)
        _credential(svc, request, project)
        if framework is not None and framework not in FRAMEWORKS:
            raise ApiError(400, f"unknown framework; one of {', '.join(sorted(FRAMEWORKS))}")
        results = evaluate(svc.ledger, project, svc.controls)
        frameworks = {}
        for fw in ([framework] if framework else sorted(FRAMEWORKS)):
            reqs = requirement_status(results, svc.controls, fw)
            counts: dict[str, int] = {}
            for r in reqs:
                counts[r["status"]] = counts.get(r["status"], 0) + 1
            law = FRAMEWORKS[fw].law
            frameworks[fw] = {"title": FRAMEWORKS[fw].title, "counts": counts,
                              **({"text_version": law.text_version, "checked": law.checked, "notes": law.notes}
                                 if law else {}),
                              **({"requirements": reqs} if framework else {})}
        return {"project": project, "controls_version": svc.controls.version,
                "controls": [r.to_dict() for r in results], "frameworks": frameworks}

    @app.get("/v1/summary")
    async def summary(request: Request) -> dict[str, Any]:
        """Every project's counts, for a dashboard. Only the read-only summary credential opens it."""
        _check_summary_credential(request, summary_digest)  # cheap: hashes only, before any ledger work
        svc = svc_of(request)
        return await summary_cache.get(lambda: cross_project_summary(svc))

    @app.get("/v1/projects/{project}/documents/{doc_id}/markdown")
    def document_markdown(project: str, doc_id: str, request: Request) -> Response:
        svc = svc_of(request)
        _credential(svc, request, project)
        rec = next((r for r in issued_documents(svc.ledger, project) if r["attrs"].get("doc_id") == doc_id), None)
        if rec is None:
            raise ApiError(404, "no such document")
        path = stored_output(svc.cfg.docs_dir, project, rec["attrs"], "md")  # never a link, in sound directories
        if path is None:
            raise ApiError(410, "document file is missing from storage")
        return Response(path.read_bytes(), media_type="text/markdown; charset=utf-8")

    @app.post("/v1/projects/{project}/records")
    async def post_record(project: str, request: Request) -> JSONResponse:
        svc = svc_of(request)
        credential, claims = await run_in_threadpool(_credential, svc, request, project)
        _rate_limit(svc, request, project, credential, claims)
        body = await _read_json(request, svc.cfg.max_body_bytes)
        status, out = await run_in_threadpool(ingest, svc, project, credential, claims, body)
        return JSONResponse(out, status_code=status)

    @app.get("/v1/projects/{project}/gates/{gate_id}")
    def gate_status(project: str, gate_id: str, request: Request) -> dict[str, Any]:
        svc = svc_of(request)
        _credential(svc, request, project)  # authorises the caller for this project
        gate = svc.store.gate(gate_id)
        if gate is None or gate["project"] != project:
            raise ApiError(404, "no such gate")
        return {k: gate[k] for k in ("id", "project", "title", "status", "request_seq", "decision_seq",
                                     "requested_ts", "decided_ts")}

    from .portal import mount_portal

    mount_portal(app)
    return app
