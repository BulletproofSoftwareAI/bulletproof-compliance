"""Ledger record schema, hashing and payload commitments.

A record is the permanent, chained part of a piece of evidence. It holds no
personal data: the payload lives in a separate blob and the record carries
only a salted commitment to it, and the actor is an opaque reference resolved
through an erasable table. `attrs` is for small, non-personal, permanent
metadata (a PR number, an erasure's target and legal basis) and is part of
the hash.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .canonical import CanonicalError, canonical_bytes
from .merkle import leaf_hash
from .timefmt import is_ts

RECORD_VERSION = 1
GENESIS = "0" * 64

ACTOR_KINDS = frozenset({"human", "agent", "ci", "system"})
ASSURANCE_LEVELS = frozenset({"declared", "ci_verified", "platform_verified", "human_mfa", "system"})
CLASSIFICATIONS = frozenset({"public", "internal", "confidential", "restricted"})

PROJECT_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
TYPE_RE = re.compile(r"[a-z][a-z0-9_.]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_REF_RE = re.compile(r"[0-9a-f]{32}")
MAX_IDEMPOTENCY_KEY = 128

# Record types only the ledger itself may write. Accepting them from callers
# would let a client forge an erasure (bypassing legal holds) or a hold release.
RESERVED_TYPES = frozenset({"erasure", "legal_hold.placed", "legal_hold.released"})


def matches(pattern: re.Pattern[str], value: object) -> bool:
    """Whole-string match. re.match with `$` would accept a trailing newline."""
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _member(value: object, allowed: frozenset[str]) -> bool:
    return isinstance(value, str) and value in allowed


MAX_ATTRS_DEPTH = 8
MAX_ATTRS_BYTES = 8192


def attrs_problem(attrs: object) -> str | None:
    """Why attrs is unacceptable, or None. Bounded depth and size keep every record
    verifiable without deep recursion, so one project cannot sink another's audit."""
    if not isinstance(attrs, dict):
        return "must be an object"
    stack: list[tuple[object, int]] = [(attrs, 1)]
    while stack:
        value, depth = stack.pop()
        if depth > MAX_ATTRS_DEPTH:
            return f"nested deeper than {MAX_ATTRS_DEPTH} levels"
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
    try:
        size = len(canonical_bytes(attrs))
    except CanonicalError as exc:
        return str(exc)
    if size > MAX_ATTRS_BYTES:
        return f"larger than {MAX_ATTRS_BYTES} bytes"
    return None

FIELDS = (
    "v", "project", "seq", "client_ts", "received_ts", "type", "actor_ref", "actor_kind",
    "assurance", "classification", "attrs", "payload_commit", "payload_ref",
    "idempotency_key", "prev_hash", "hash",
)

_RECORD_DOMAIN = b"bpc.record.v1\x00"
_PAYLOAD_DOMAIN = b"bpc.payload.v1\x00"


def record_hash(body: dict[str, Any]) -> str:
    """Hash of a record without its `hash` field. prev_hash is inside, which chains it."""
    return hashlib.sha256(_RECORD_DOMAIN + canonical_bytes(body)).hexdigest()


def record_leaf(record: dict[str, Any]) -> bytes:
    """The RFC 6962 leaf hash a record contributes to its project's Merkle tree."""
    return leaf_hash(bytes.fromhex(record["hash"]))


def payload_commit(salt: bytes, payload: bytes) -> str:
    return hashlib.sha256(_PAYLOAD_DOMAIN + salt + payload).hexdigest()


def shape_errors(record: Any) -> list[str]:
    """Every way `record` departs from the schema; empty means well-formed."""
    if not isinstance(record, dict):
        return ["record is not an object"]
    errs: list[str] = []
    if set(record) != set(FIELDS):
        missing, extra = set(FIELDS) - set(record), set(record) - set(FIELDS)
        errs.append(f"fields differ from schema (missing {sorted(missing)}, extra {sorted(extra)})")
        return errs
    r = record
    if r["v"] != RECORD_VERSION:
        errs.append(f"unsupported record version {r['v']!r}")
    if not matches(PROJECT_RE, r["project"]):
        errs.append("invalid project id")
    if not isinstance(r["seq"], int) or isinstance(r["seq"], bool) or r["seq"] < 1:
        errs.append("seq must be a positive integer")
    if r["client_ts"] is not None and not is_ts(r["client_ts"]):
        errs.append("invalid client_ts")
    if not is_ts(r["received_ts"]):
        errs.append("invalid received_ts")
    if not matches(TYPE_RE, r["type"]):
        errs.append("invalid type")
    if r["actor_ref"] is not None and not matches(_REF_RE, r["actor_ref"]):
        errs.append("invalid actor_ref")
    if not _member(r["actor_kind"], ACTOR_KINDS):
        errs.append("invalid actor_kind")
    if not _member(r["assurance"], ASSURANCE_LEVELS):
        errs.append("invalid assurance")
    if not _member(r["classification"], CLASSIFICATIONS):
        errs.append("invalid classification")
    problem = attrs_problem(r["attrs"])
    if problem:
        errs.append(f"attrs {problem}")
    if (r["payload_commit"] is None) != (r["payload_ref"] is None):
        errs.append("payload_commit and payload_ref must both be set or both be null")
    if r["payload_commit"] is not None and not matches(_HEX64, r["payload_commit"]):
        errs.append("invalid payload_commit")
    if r["payload_ref"] is not None and not matches(_REF_RE, r["payload_ref"]):
        errs.append("invalid payload_ref")
    key = r["idempotency_key"]
    if not isinstance(key, str) or not 0 < len(key) <= MAX_IDEMPOTENCY_KEY or not key.isprintable():
        errs.append("invalid idempotency_key")
    for f in ("prev_hash", "hash"):
        if not matches(_HEX64, r[f]):
            errs.append(f"invalid {f}")
    if not errs:
        try:
            canonical_bytes(r)
        except CanonicalError as exc:
            errs.append(f"not canonically encodable: {exc}")
    return errs
