"""bp-chain v1: the trail format for tools that keep no tamper evidence of their own.

Design §2 (docs/design/2026-12-11-per-build-audit-view-design.md). A row is one JSON
object with v, chain, seq, ts, build_id, session_id, tool_use_id, type, prev_hash and
hash, where hash = SHA-256("bp.chain.v1" 0x00 || canonical(row without hash)) over this
ledger's canonical JSON. A checkpoint is a C2SP signed note over the RFC 6962 root of
rows 1..n, origin "<origin>/chain/<chain>". This module reads an export of one chain
(its rows in seq order, then its checkpoint lines) and verifies all of it.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..core.canonical import CanonicalError, canonical_bytes
from ..core.merkle import leaf_hash, root_hash
from ..core.note import Checkpoint, NoteError, open_checkpoint, parse_checkpoint_body
from ..core.signing import Keyring
from .model import KINDS, SUMMARY_MAX, Event, SourceResult, clip, plain
from .sources import _KERNEL_REFUSALS, Ids, _fail, _governance_kind, _jsonl, _missing, _Stamp, hit

DOMAIN = b"bp.chain.v1\x00"
GENESIS = "0" * 64
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
_EPOCH = "1970-01-01T00:00:00.000000Z"


def row_hash(row: dict[str, Any]) -> str:
    return hashlib.sha256(DOMAIN + canonical_bytes({k: v for k, v in row.items() if k != "hash"})).hexdigest()


def _kind(row: dict[str, Any]) -> str:
    if row.get("kind") in KINDS:
        return str(row["kind"])
    rtype = str(row.get("type") or "")
    if rtype in _KERNEL_REFUSALS:
        return "refusal"
    if rtype == "phase_transition":
        return "phase"
    outcome = row.get("outcome")
    return _governance_kind(rtype, outcome if isinstance(outcome, str) else None)


def _links(rows: list[dict[str, Any]]) -> str | None:
    """Why the rows do not form a bp-chain v1 chain, or None."""
    prev = GENESIS
    for i, row in enumerate(rows, start=1):
        h = row.get("hash")
        if type(row.get("seq")) is not int or row.get("seq") != i:  # true and 1.0 are not 1
            return f"row {i}: seq {row.get('seq')!r} (deleted, inserted or reordered)"
        if row.get("prev_hash") != prev:
            return f"row {i}: prev_hash does not match the previous row"
        if not (isinstance(h, str) and _HEX64.fullmatch(h)):
            return f"row {i}: hash is not 64 hex digits"
        if not row.get("elided"):
            if row.get("v") != 1:
                return f"row {i}: unsupported version {row.get('v')!r}"
            try:
                if row_hash(row) != h:
                    return f"row {i}: content does not match its hash (edited)"
            except CanonicalError as exc:
                return f"row {i}: not canonical JSON ({exc})"
        prev = h
    return None


def _checkpoints(chain: str, rows: list[dict[str, Any]], checkpoints: list[dict[str, Any]],
                 public: Ed25519PublicKey | None, result: SourceResult) -> tuple[str | None, int]:
    """(problem or None, rows anchored by a verified signed checkpoint)."""
    leaves = [leaf_hash(bytes.fromhex(r["hash"])) for r in rows]
    ring = None
    if public is not None:
        ring = Keyring()
        ring.add_anchor(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
                        not_before=_EPOCH)
    anchored = 0
    for k, line in enumerate(checkpoints, start=1):
        note = line.get("note")
        try:
            if not isinstance(note, str) or "\n\n" not in note:
                raise NoteError("not a signed note")
            cp: Checkpoint = parse_checkpoint_body(note[: note.index("\n\n") + 1])
            if not cp.origin.endswith(f"/chain/{chain}"):
                return f"checkpoint {k}: origin {cp.origin!r} is not this chain", anchored
            if ring is not None:  # the signer's key name is the origin the chain sits under
                cp = open_checkpoint(note, ring, name=cp.origin[: -len(f"/chain/{chain}")])
        except NoteError as exc:
            if ring is not None:
                return f"checkpoint {k}: {exc}", anchored
            result.warnings.append(f"checkpoint {k} unreadable: {exc}")
            continue
        if cp.size > len(rows):
            return f"checkpoint {k}: covers {cp.size} rows but only {len(rows)} exist (rows removed)", anchored
        if root_hash(leaves[: cp.size]) != cp.root:
            return f"checkpoint {k}: rows 1..{cp.size} do not match its root (history changed)", anchored
        if ring is not None:
            anchored = max(anchored, cp.size)
    return None, anchored


def read_chain(path: Path, ids: Ids, *, public: Ed25519PublicKey | None = None,
               heads: dict[str, str] | None = None, redact: bool = False) -> SourceResult:
    """One chain's export. A row of another build may be elided to {"seq", "prev_hash",
    "hash", "elided": true}: its link and Merkle leaf still count. With the signer's
    public key, rows a verified checkpoint covers are `verified`, later rows `chained`.
    Rows cut from the end together with their checkpoints leave a shorter chain that
    still verifies: `heads` maps a chain name to the hash of its newest row (from the
    tool's `audit verify`) so that is caught too; without it the result says so."""
    result = SourceResult("bp-chain", str(path))
    if _missing(result, path):
        return result
    rows: list[dict[str, Any]] = []
    checkpoints: list[dict[str, Any]] = []
    try:
        for n, value in _jsonl(path):
            if not isinstance(value, dict):
                return _fail(result, f"line {n} is not a JSON object")
            (checkpoints if value.get("kind") == "chain" and "seq" not in value else rows).append(value)
    except OSError as exc:
        return _fail(result, f"cannot read: {exc}")
    result.scanned = len(rows)
    names = {r.get("chain") for r in rows if not r.get("elided")}
    if len(names) > 1 or not all(isinstance(x, str) and _NAME.fullmatch(x) for x in names):
        return _fail(result, "one export must hold one chain with a valid name")
    chain = str(next(iter(names), "bp-chain"))
    result.name = chain
    bad = _links(rows)
    anchored = 0
    if bad is None:
        bad, anchored = _checkpoints(chain, rows, checkpoints, public, result)
    if not bad and public is not None and rows and not anchored:
        bad = "the checkpoints: a key was given but no checkpoint it signed covers any row (stripped?)"
    head = (heads or {}).get(chain)
    last = rows[-1].get("hash") if rows else None
    if not bad and head is not None and any(r.get("elided") for r in rows[anchored:]):
        # An elided row's hash is not recomputed, so past the last verified checkpoint it could
        # stand in for any number of cut rows and still end at the real head.
        bad = ("the end: elided rows after the last verified signed checkpoint, so the head proves nothing "
               "(sign a checkpoint covering them, or audit a full export)")
    elif not bad and head is not None and last != head:
        bad = f"the end: the newest row's hash is {last!r}, not the expected {head!r} (rows cut from the end?)"
    if not bad and head is None:
        result.warnings.append(f"rows cut from the end (with their checkpoints) cannot be detected without the "
                               f"chain head (--chain-head {chain}=HASH)")
    if bad:
        result.integrity, result.detail = "failed", f"chain broken at {bad}"
    elif public is not None and anchored:
        result.integrity = "verified"
        result.detail = f"hash chain intact; rows 1..{anchored} covered by a verified signed checkpoint"
        if anchored < len(rows):
            result.warnings.append(f"{len(rows) - anchored} row(s) after the last signed checkpoint are not anchored")
    else:
        result.integrity = "chained"
        result.detail = "hash chain intact; " + ("no signed checkpoint covers it" if public is not None else
                                                 f"{len(checkpoints)} checkpoint(s), signatures not checked (no key)")
    elided = sum(1 for r in rows if r.get("elided"))
    # An elided row's hash cannot be recomputed, so nothing binds it to its prev_hash: the rows
    # before the last elided row are bound only by a verified signed checkpoint that covers them.
    last_elided = max((i for i, r in enumerate(rows, start=1) if r.get("elided")), default=0)
    if elided and not bad:
        result.warnings.append(f"{elided} row(s) are elided: a scoped export cannot show that none of them "
                               "belonged to this build, and their hashes cannot be recomputed, so rows before an "
                               "elided row that no verified checkpoint covers are `unverified`; audit a full export")
    stamp = _Stamp(result)
    for i, row in enumerate(rows, start=1):
        if row.get("elided") or not hit(ids, row.get("build_id"), row.get("session_id")):
            continue
        rtype = str(row.get("type") or "")
        summary = row.get("summary") if isinstance(row.get("summary"), str) and not redact else None
        if summary is None:
            summary = rtype + (f" outcome={row['outcome']}" if isinstance(row.get("outcome"), str) else "")
        if bad:
            integrity = "failed"
        elif result.integrity == "verified" and i <= anchored:
            integrity = "verified"
        elif i < last_elided:
            integrity = "unverified"
        else:
            integrity = "chained"
        attrs = row.get("attrs") if isinstance(row.get("attrs"), dict) and not redact else {}
        result.events.append(Event(
            ts=stamp(row.get("ts")), source=chain, source_seq=i, kind=_kind(row),
            summary=clip(summary, SUMMARY_MAX), ref=f"{chain}#{i} {str(row.get('hash'))[:16]}", integrity=integrity,
            session_id=row.get("session_id") if isinstance(row.get("session_id"), str) else None,
            tool_use_id=row.get("tool_use_id") if isinstance(row.get("tool_use_id"), str) else None,
            attrs=plain({"type": rtype, **attrs})))
    stamp.close()
    result.status = "ok"
    return result
