"""The offline spool: evidence is written locally first, then flushed to the server.

Hooks must never slow an agent down or fail because the server is away, so they
only append a line here. `bpc flush` (run in the background by the hooks, or by
hand) sends the lines in order. Each line carries its own idempotency key, so
re-sending after a crash is harmless. The server's signed receipt for every
record is kept in receipts/<project>.jsonl; `bpc audit-receipts` later proves
from them that the server kept every record it acknowledged.
"""

from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path

TYPE_CHECKING = False  # hooks import this module: keep typing off the startup path
if TYPE_CHECKING:
    from typing import Any

from .config import Connection, state_dir

RECEIPT_TYPE = "application/vnd.bpc.receipt.v1+json"
MAX_LINE_BYTES = 8 * 1024 * 1024


class FlushReport:
    def __init__(self) -> None:
        self.sent = 0
        self.replayed = 0
        self.rejected: list[str] = []
        self.pending = 0
        self.unreachable: str | None = None
        self.unverified_receipts = 0


def _new_key() -> str:
    return f"bpc:{os.urandom(16).hex()}"


def _project_dir(kind: str) -> Path:
    d = state_dir() / kind
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _safe(project: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in project)


def spool_path(project: str) -> Path:
    return _project_dir("spool") / f"{_safe(project)}.jsonl"


def receipts_path(project: str) -> Path:
    return _project_dir("receipts") / f"{_safe(project)}.jsonl"


def rejected_path(project: str) -> Path:
    return _project_dir("rejected") / f"{_safe(project)}.jsonl"


@contextmanager
def _locked(path: Path):  # type: ignore[no-untyped-def]
    fd = os.open(path.with_suffix(path.suffix + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _append(path: Path, obj: dict[str, Any]) -> None:
    line = json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def enqueue(conn: Connection, body: dict[str, Any]) -> str:
    """Add a record to the spool. Returns its idempotency key."""
    body = dict(body)
    body.setdefault("idempotency_key", _new_key())
    entry = {"server": conn.server, "project": conn.project, "body": body}
    if len(json.dumps(entry)) > MAX_LINE_BYTES:
        raise ValueError("record too large for the spool")
    path = spool_path(conn.project)
    with _locked(path):
        _append(path, entry)
    return body["idempotency_key"]


def pending(project: str) -> int:
    path = spool_path(project)
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text().splitlines() if line.strip())


def receipt_ok(receipt: dict[str, Any], record: dict[str, Any], anchor_keys: list[str]) -> bool:
    """The receipt is signed by a pinned server key and names this exact record."""
    from ..core.signing import Keyring, b64url_decode, dsse_verify  # lazy: keeps hooks fast

    ring = Keyring()
    for k in anchor_keys:
        ring.add_anchor(b64url_decode(k), not_before="1970-01-01T00:00:00.000000Z")
    try:
        ptype, payload = dsse_verify(receipt, ring, at=record["received_ts"])
        body = json.loads(payload)
    except Exception:
        return False
    return ptype == RECEIPT_TYPE and all(body.get(k) == record.get(k) for k in ("project", "seq", "hash"))


def send_now(conn: Connection, body: dict[str, Any], *, timeout: float = 5.0) -> tuple[int, Any]:
    """POST one record immediately (used when the caller needs the answer, e.g. a gate id)."""
    from .transport import request  # lazy: hooks only enqueue and must start fast

    body = {**body, "idempotency_key": body.get("idempotency_key") or _new_key()}
    status, out = request("POST", f"{conn.server}/v1/projects/{conn.project}/records", token=conn.token,
                          body=body, timeout=timeout)
    if status in (200, 201) and isinstance(out, dict):
        _store_receipt(conn, out)
    return status, out


def _store_receipt(conn: Connection, out: dict[str, Any]) -> bool:
    ok = receipt_ok(out["receipt"], out["record"], conn.anchor_keys)
    _append(receipts_path(conn.project), {"receipt": out["receipt"], "seq": out["record"]["seq"],
                                          "hash": out["record"]["hash"], "verified": ok})
    return ok


def flush(conn: Connection, *, timeout: float = 5.0) -> FlushReport:
    """Send spooled records in order; stop at the first network failure and keep the rest."""
    from .transport import TransportError, request

    report = FlushReport()
    path = spool_path(conn.project)
    if not path.exists():
        return report
    with _locked(path):
        lines = [line for line in path.read_text().splitlines() if line.strip()]
        remaining: list[str] = []
        for i, line in enumerate(lines):
            try:
                entry = json.loads(line)
            except ValueError:
                _append(rejected_path(conn.project), {"line": line[:2000], "error": "unreadable spool line"})
                report.rejected.append("unreadable spool line")
                continue
            if entry.get("server") != conn.server or entry.get("project") != conn.project:
                remaining.append(line)  # belongs to another connection
                continue
            try:
                status, out = request("POST", f"{conn.server}/v1/projects/{conn.project}/records",
                                      token=conn.token, body=entry["body"], timeout=timeout)
            except TransportError as exc:
                report.unreachable = str(exc)
                remaining.extend(lines[i:])
                break
            if status in (200, 201):
                report.sent += status == 201
                report.replayed += status == 200
                if not _store_receipt(conn, out):
                    report.unverified_receipts += 1
            elif status >= 500 or status == 429:
                report.unreachable = f"server answered {status}"
                remaining.extend(lines[i:])
                break
            else:  # 4xx: this record will never be accepted as sent; keep it for inspection
                error = out.get("error") if isinstance(out, dict) else str(out)[:200]
                _append(rejected_path(conn.project), {"entry": entry, "status": status, "error": error})
                report.rejected.append(f"{entry['body'].get('type')}: {status} {error}")
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("".join(f"{line}\n" for line in remaining))
        os.replace(tmp, path)
        report.pending = len(remaining)
    return report


def load_receipts(project: str) -> list[dict[str, Any]]:
    path = receipts_path(project)
    if not path.exists():
        return []
    return [json.loads(line)["receipt"] for line in path.read_text().splitlines() if line.strip()]
