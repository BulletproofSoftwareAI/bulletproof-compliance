"""Portal drill-down: one ledger record, its assurance, its payload state, and its proof.

Anyone signed in may look, auditors included. The proof is computed and
checked here with the same RFC 6962 functions offline verification uses: the
record's leaf is shown to be in the newest project checkpoint that covers it,
that checkpoint's entry in the global log is shown to be in the newest global
checkpoint, each signature is checked against the ledger's keys, and the
global checkpoint's RFC 3161 token, if any, is checked against its note. This
is what the portal shows; the trust root is still an offline `bpc verify` of
an exported bundle against an independently pinned key.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..controls.engine import ORG_PROJECT
from ..core.canonical import canonical_bytes
from ..core.ledger import Ledger, LedgerError
from ..core.merkle import inclusion_proof, leaf_hash, verify_inclusion
from ..core.record import record_leaf
from .integrity import checkpoint_signature_ok
from .tsa import TsaError
from .tsa import verify as verify_timestamp

# What each assurance level means, from the credential trust matrix (trust.py).
ASSURANCE_MEANING = {
    "declared": "Declared by an agent or tool with its project ingest token. Nothing checked it independently.",
    "ci_verified": "Sent by CI with a GitHub-signed OIDC token for a repository connected to the project, from a "
                   "ref and workflow the project's CI policy trusts (by default a workflow file of that repository "
                   "on its main or master branch). The commit is the one named in the signed token. Records "
                   "stored before the CI policy existed were checked for the repository only.",
    "platform_verified": "Read by bpcd from GitHub itself, not reported by the project.",
    "human_mfa": "Decided by a person in the portal with a fresh authenticator code.",
    "system": "Written by bpcd itself (documents, legal holds, erasures, samples).",
}


def _payload_state(ledger: Ledger, rec: dict[str, Any], erasure: dict[str, Any] | None) -> dict[str, Any]:
    """none, present (with size and sha256), erased, missing (gone with no erasure recorded) or tampered."""
    if rec["payload_ref"] is None:
        return {"state": "none"}
    if erasure is not None:
        return {"state": "erased", "by_seq": erasure["seq"], "reason": erasure["attrs"].get("reason"),
                "legal_basis": erasure["attrs"].get("legal_basis")}
    try:
        payload = ledger.read_payload(rec["project"], rec["seq"])
    except LedgerError:
        return {"state": "tampered"}
    if payload is None:
        return {"state": "missing"}
    return {"state": "present", "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}


def _newest_covering(rows: list[dict[str, Any]], size: int) -> tuple[int, dict[str, Any]] | None:
    """The newest checkpoint row with at least `size` leaves, and its 1-based number among `rows`."""
    covering = [(n, row) for n, row in enumerate(rows, 1) if row["size"] >= size]
    return max(covering, key=lambda c: c[1]["size"]) if covering else None


def _inclusion(leaves: list[bytes], index: int, leaf: bytes, row: dict[str, Any]) -> dict[str, Any]:
    """Inclusion proof of `leaf` at `index` in the first row["size"] leaves, checked against the row's root."""
    size = row["size"]
    path = inclusion_proof(leaves[:size], index) if len(leaves) >= size else []
    included = len(leaves) >= size and verify_inclusion(leaf, index, size, path, bytes.fromhex(row["root"]))
    return {"size": size, "root": row["root"], "time": row["ts"], "path": [p.hex() for p in path],
            "included": included}


def _global_proof(svc, row: dict[str, Any]) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
    """Anchor a project checkpoint in the newest global checkpoint covering its global log entry."""
    ledger = svc.ledger
    want = {"kind": "project_checkpoint", "project": row["project"], "size": row["size"], "root": row["root"],
            "time": row["ts"]}
    entries = ledger.global_log()
    index = next((i for i, e in enumerate(entries) if e == want), None)
    if index is None:
        return None
    globals_ = [c for c in ledger.checkpoints() if c["kind"] == "global"]
    found = _newest_covering(globals_, index + 1)
    if found is None:
        return None
    number, grow = found
    proof = _inclusion(ledger.global_leaves(), index, leaf_hash(canonical_bytes(entries[index])), grow)
    proof.update(number=number, index=index, signature=checkpoint_signature_ok(ledger, grow),
                 tsa=_tsa(svc, grow))
    return proof


def _tsa(svc, grow: dict[str, Any]) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
    """The stored RFC 3161 token for a global checkpoint, checked against that checkpoint's note."""
    row = svc.store.timestamp_for(grow["size"])
    if row is None:
        return None
    if row["root"] != grow["root"]:
        return {"ok": False, "problem": "the token was stored for a different root"}
    try:
        status = verify_timestamp(row["token"], grow["note"].encode("utf-8"))
    except TsaError as exc:
        return {"ok": False, "problem": str(exc)}
    return {"ok": status.intact and status.valid, "gen_time": status.gen_time, "tsa": status.tsa,
            "problem": None if status.intact and status.valid else "the token's signature does not verify"}


def record_proof(svc, project: str, rec: dict[str, Any],  # type: ignore[no-untyped-def]
                 leaves: list[bytes]) -> dict[str, Any] | None:
    """The record's inclusion proof in its newest covering checkpoint, or None if no checkpoint covers it yet."""
    ledger = svc.ledger
    rows = [c for c in ledger.checkpoints() if c["kind"] == "project" and c["project"] == project]
    found = _newest_covering(rows, rec["seq"])
    if found is None:
        return None
    number, row = found
    proof = _inclusion(leaves, rec["seq"] - 1, record_leaf(rec), row)
    proof.update(number=number, signature=checkpoint_signature_ok(ledger, row), anchor=_global_proof(svc, row))
    return proof


def mount_records(app: FastAPI, *, svc_of: Callable, session: Callable, page: Callable, checked_form: Callable,
                  forbidden: Callable, refresh_mfa: Callable) -> None:

    @app.get("/projects/{project}/records/{seq}", response_class=HTMLResponse)
    def record_page(project: str, seq: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        svc = svc_of(request)
        proj = svc.store.project(project) if project != ORG_PROJECT else {"id": ORG_PROJECT, "name": "Organisation"}
        if proj is None:
            return forbidden(request, "No such project.", 404)
        rec = svc.ledger.get(project, int(seq)) if seq.isascii() and seq.isdigit() and len(seq) <= 18 else None
        if rec is None:
            return forbidden(request, "No such record.", 404)
        leaves: list[bytes] = []
        erasure = None
        for r in svc.ledger.records(project):
            leaves.append(record_leaf(r))
            if r["type"] == "erasure" and r["attrs"].get("target_seq") == rec["seq"]:
                erasure = r
        identity = svc.ledger.actor_identity(rec["actor_ref"]) if rec["actor_ref"] is not None else None
        return page(request, "record.html", {
            "project": proj, "is_org": project == ORG_PROJECT, "rec": rec,
            "actor": identity, "actor_erased": rec["actor_ref"] is not None and identity is None,
            "assurance_meaning": ASSURANCE_MEANING.get(rec["assurance"], ""),
            "attrs_json": json.dumps(rec["attrs"], indent=2, sort_keys=True, ensure_ascii=False),
            "payload": _payload_state(svc.ledger, rec, erasure),
            "holds": [h for h in svc.ledger.holds(project) if h["seq"] == rec["seq"]],
            "proof": record_proof(svc, project, rec, leaves),
        }, s)
