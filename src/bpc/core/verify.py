"""Offline verification of a ledger bundle.

The verifier trusts nothing in the bundle except what it can check against
the pinned anchor key, and optionally a witness checkpoint and the client's
signed receipts. It reports every problem it finds rather than stopping at the
first, so an auditor sees the full extent of any damage. It fails closed: any
unexpected condition becomes an error finding, never a crash.

What each external input adds:

- anchor key: checkpoints and receipts were signed by the ledger's keys
  (the anchor, or keys it rotated to).
- witness checkpoint: the history in the bundle extends what an independent
  party already saw. This is what catches a server operator who rewrites
  history and re-signs it, since they hold the signing key.
- receipts: records the client was told were stored are still present and
  unchanged. This catches records dropped after the last checkpoint.
- TSA tokens (timestamps/ in the bundle) and TSA trust roots: each token must
  cover a global checkpoint note in the bundle that the ledger's keys signed,
  and be signed by the TSA; with trust roots, by a TSA chaining to one of
  them. This bounds when the checkpoint existed by a clock bpcd does not own.
  Checking tokens needs pyHanko (the `[tsa]` extra); without it they are
  reported as not checked, never as checked.

Records after a project's latest checkpoint are *unanchored*: nothing signed
covers them, so anyone who can edit the bundle can append them. By default
(strict) they are errors; export_bundle checkpoints first, so a genuine bundle
has none. With strict=False (checking a live ledger) they are warnings, and they
never count as evidence: an unanchored erasure cannot excuse a missing payload.

Issued documents are checked through their `document.issued` records. The
record's payload is the DSSE-signed manifest; the record's attrs repeat its key
fields so a listing needs no blob. A manifest must be signed by a ledger key
valid when the record was received, hash to the digest the record commits to,
agree with the attrs, name a signed checkpoint, and cite records that exist
with the hashes it gives. When the bundle carries the document files
(documents/), each must hash to what the manifest says. A manifest whose
payload was erased or not exported cannot be checked, which is a warning: the
payload checks above already decide whether its absence is legitimate.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .bundle import ISSUED_TYPE, Bundle, BundleError, document_files, load_bundle
from .canonical import CanonicalError, canonical_bytes
from .ledger import RECEIPT_TYPE, SALT_BYTES
from .merkle import leaf_hash, root_hash
from .note import NoteError, global_origin, open_checkpoint, project_origin
from .record import GENESIS, payload_commit, record_hash, record_leaf, shape_errors
from .signing import (
    REVOCATION_TYPE,
    ROTATION_TYPE,
    DsseError,
    Keyring,
    KeyringError,
    b64url_decode,
    dsse_verify,
)
from . import tsa
from .timefmt import is_ts

# These mirror bpc.docs.issue (MANIFEST_TYPE, the manifest's _type) and
# bpc.controls.engine.ORG_PROJECT. The core must not import either package.
MANIFEST_TYPE = "application/vnd.bpc.document-manifest.v1+json"
MANIFEST_SCHEMA = "bpc.document.manifest.v1"
ORG_CHAIN = "bpc.org"


@dataclass
class Finding:
    code: str
    message: str
    project: str | None = None
    seq: int | None = None

    def __str__(self) -> str:
        where = f"{self.project}#{self.seq}" if self.seq is not None else (self.project or "ledger")
        return f"[{self.code}] {where}: {self.message}"


@dataclass
class Report:
    errors: list[Finding] = field(default_factory=list)
    warnings: list[Finding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors

    def error(self, code: str, message: str, project: str | None = None, seq: int | None = None) -> None:
        self.errors.append(Finding(code, message, project, seq))

    def warn(self, code: str, message: str, project: str | None = None, seq: int | None = None) -> None:
        self.warnings.append(Finding(code, message, project, seq))

    def codes(self) -> set[str]:
        return {f.code for f in self.errors}


def _loads(line: bytes) -> Any:
    """json.loads that turns every parse failure, including absurd nesting, into ValueError."""
    try:
        return json.loads(line)
    except RecursionError as exc:
        raise ValueError("JSON nested too deeply") from exc


def verify_bundle(
    source: Path | str | Bundle,
    *,
    anchor_public_key: bytes | None = None,
    trust_bundle_anchor: bool = False,
    witness_note: str | None = None,
    receipts: list[dict[str, Any]] | None = None,
    strict: bool = True,
    allow_missing_payloads: bool = False,
    allow_partial: bool = False,
    tsa_roots: list[Path] | None = None,
) -> Report:
    """Verify a bundle. Nothing in bundle.json can relax the verdict by itself:
    a bundle without payloads, or without some projects, fails unless the
    caller explicitly allows it (allow_missing_payloads / allow_partial)."""
    report = Report()
    opts = {"strict": strict, "allow_missing_payloads": allow_missing_payloads, "allow_partial": allow_partial,
            "tsa_roots": list(tsa_roots or [])}
    try:
        _verify(source, anchor_public_key, trust_bundle_anchor, witness_note, receipts, opts, report)
    except Exception as exc:  # noqa: BLE001 - fail closed on anything unforeseen
        report.error("verifier_internal", f"verification aborted on unexpected input: {_describe(exc)}")
    return report


def _describe(exc: BaseException) -> str:
    try:
        return f"{type(exc).__name__}: {exc}"
    except Exception:  # noqa: BLE001 - an exception whose __str__ itself fails
        return type(exc).__name__


def _verify(source, anchor_public_key, trust_bundle_anchor, witness_note, receipts, opts, report: Report) -> None:
    try:
        bundle = source if isinstance(source, Bundle) else load_bundle(source)
    except BundleError as exc:
        report.error("bundle", str(exc))
        return
    origin = bundle.meta.get("origin")
    if not isinstance(origin, str) or not origin:
        report.error("bundle", "bundle.json has no origin")
        return

    ring = _keyring(bundle, anchor_public_key, trust_bundle_anchor, report)
    if ring is None:
        return
    global_entries, global_leaves = _global_log(bundle, report)
    _key_events(bundle, ring, global_entries, report)

    _time_order(bundle, global_entries, report)

    records: dict[str, list[dict[str, Any]]] = {}
    for p, lines in bundle.record_lines.items():
        records[p] = _guarded(p, report, lambda p=p, lines=lines: _records(p, lines, report), [])
    signed: dict[str, set[tuple[int, str]]] = {}
    anchored = _checkpoints(bundle, origin, ring, records, global_entries, global_leaves, opts["strict"], report,
                            signed)
    if bundle.meta.get("payloads_included") is not True:
        if opts["allow_missing_payloads"]:
            report.warn("payloads_not_checked", "bundle has no payloads; only payloads present were checked")
        else:
            report.error("payloads_not_included", "bundle was exported without payloads (pass allow_missing_payloads "
                         "to accept that)")
    for project, recs in records.items():
        _guarded(project, report, lambda project=project, recs=recs: (
            _payloads(project, recs, bundle, anchored.get(project, 0), report), _erasures(project, recs, report)))
    _documents(bundle, origin, ring, records, signed, report)
    timestamps_checked = _timestamps(bundle, origin, ring, opts["tsa_roots"], report)

    if witness_note is not None:
        _witness(witness_note, origin, ring, global_leaves, report)
    else:
        report.warn("no_witness", "no witness checkpoint supplied: a rewritten, re-signed history would not be detected")
    if receipts:
        _receipts(receipts, ring, records, report)
    omitted = sorted({str(e.get("project")) for e in global_entries if e.get("kind") == "project_checkpoint"}
                     - set(records))
    if omitted:
        flag = report.warn if opts["allow_partial"] else report.error
        flag("partial_bundle", f"{len(omitted)} project(s) in the global log are not in this bundle "
             "(pass allow_partial to accept a scoped bundle)")

    report.stats = {
        "projects": len(records),
        "records": sum(len(r) for r in records.values()),
        "anchored_records": sum(min(anchored.get(p, 0), len(r)) for p, r in records.items()),
        "checkpoints": len(bundle.checkpoint_lines),
        "global_log_entries": len(global_entries),
        "key_events": len(bundle.key_event_lines),
        "receipts_checked": len(receipts or []),
        "timestamps_checked": timestamps_checked,
    }


def _guarded(project: str, report: Report, fn, default=None):
    """Run one project's checks; a failure there is that project's error, not everyone's."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        report.error("project_unverifiable", f"checks aborted: {_describe(exc)}", project)
        return default


def _time_order(bundle: Bundle, global_entries: list[dict[str, Any]], report: Report) -> None:
    """Global log times never go backwards, and each key event is logged at its own time.

    This is what stops a retired or revoked key from producing new evidence: a
    checkpoint it signs must carry a time inside its validity window, and that
    time must also fit the order of the global log, which the witness fixes.
    """
    prev = ""
    for i, e in enumerate(global_entries):
        t = e.get("time")
        if not is_ts(t):
            report.error("global_time", f"global log entry {i} has no valid time")
            continue
        if t < prev:
            report.error("global_time_regression", f"global log entry {i} is dated before entry {i - 1}")
        prev = max(prev, t)
    key_entry_times = [e.get("time") for e in global_entries if e.get("kind") == "key_event"]
    for i, line in enumerate(bundle.key_event_lines):
        try:
            env = _loads(line)
            stmt = _loads(base64.b64decode(env["payload"]))
            own = stmt.get("effective_at") or stmt.get("issued_at")
        except (ValueError, KeyError, TypeError, AttributeError, binascii.Error):
            continue  # reported by _key_events
        if i < len(key_entry_times) and own != key_entry_times[i]:
            report.error("key_event_time", f"key event {i} is logged at {key_entry_times[i]!r} but dated {own!r}")


# ── keys ────────────────────────────────────────────────────────────────────


def _keyring(bundle: Bundle, anchor: bytes | None, trust_bundle: bool, report: Report) -> Keyring | None:
    meta_anchor = bundle.meta.get("anchor")
    if not isinstance(meta_anchor, dict):
        report.error("anchor", "bundle.json anchor must be an object")
        return None
    try:
        bundle_key = b64url_decode(meta_anchor.get("public_key", ""))
    except (binascii.Error, ValueError):
        bundle_key = b""
    not_before = meta_anchor.get("not_before")
    if not is_ts(not_before):
        report.error("anchor", "bundle.json anchor has no valid not_before")
        return None
    if anchor is None:
        if not trust_bundle:
            report.error("no_trust_anchor", "pin the ledger's anchor key (or explicitly trust the bundle's)")
            return None
        report.warn("anchor_from_bundle", "anchor key taken from the bundle itself, not independently pinned")
        anchor = bundle_key
    elif anchor != bundle_key:
        report.error("anchor_mismatch", "the bundle's anchor key is not the pinned anchor key")
        return None
    ring = Keyring()
    try:
        ring.add_anchor(anchor, not_before=not_before)
    except KeyringError as exc:
        report.error("anchor", str(exc))
        return None
    return ring


def _key_events(bundle: Bundle, ring: Keyring, global_entries: list[dict[str, Any]], report: Report) -> None:
    logged = [e.get("envelope_sha256") for e in global_entries if e.get("kind") == "key_event"]
    for i, line in enumerate(bundle.key_event_lines):
        digest = hashlib.sha256(line).hexdigest()
        if i >= len(logged) or logged[i] != digest:
            report.error("key_event_unlogged", f"key event {i} is not in the global log in order")
        try:
            env = _loads(line)
            if not isinstance(env, dict):
                raise ValueError("not an object")
            ptype = env.get("payloadType")
            if ptype == ROTATION_TYPE:
                ring.apply_rotation(env)
            elif ptype == REVOCATION_TYPE:
                ring.apply_revocation(env)
            else:
                report.error("key_event_invalid", f"key event {i} has unknown type {ptype!r}")
        except (ValueError, KeyringError) as exc:
            report.error("key_event_invalid", f"key event {i}: {exc}")
    if len(logged) > len(bundle.key_event_lines):
        report.error("key_event_missing", "the global log references key events the bundle does not contain")


# ── records ─────────────────────────────────────────────────────────────────


def _records(project: str, lines: list[bytes], report: Report) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prev_hash, prev_ts = GENESIS, ""
    keys: set[str] = set()
    for i, line in enumerate(lines):
        expected_seq = i + 1
        try:
            rec = _loads(line)
        except ValueError:
            report.error("malformed", f"line {expected_seq} is not JSON", project)
            continue
        problems = shape_errors(rec)
        if problems:
            seq = rec.get("seq") if isinstance(rec, dict) and isinstance(rec.get("seq"), int) else None
            report.error("malformed", "; ".join(problems), project, seq)
            continue
        seq = rec["seq"]
        try:
            if canonical_bytes(rec) != line:
                report.error("noncanonical", "record bytes are not in canonical form", project, seq)
        except CanonicalError as exc:
            report.error("noncanonical", str(exc), project, seq)
        if rec["project"] != project:
            report.error("wrong_project", f"record belongs to {rec['project']!r}", project, seq)
        if seq != expected_seq:
            report.error("sequence", f"expected seq {expected_seq}, found {seq} (deleted, inserted or reordered)",
                         project, seq)
        if rec["prev_hash"] != prev_hash:
            report.error("broken_link", "prev_hash does not match the previous record's hash", project, seq)
        body = {k: v for k, v in rec.items() if k != "hash"}
        if record_hash(body) != rec["hash"]:
            report.error("hash_mismatch", "record content does not match its hash", project, seq)
        if rec["received_ts"] < prev_ts:
            report.error("time_regression", "received_ts is earlier than the previous record's", project, seq)
        if rec["idempotency_key"] in keys:
            report.error("duplicate_idempotency_key", "idempotency key used twice", project, seq)
        keys.add(rec["idempotency_key"])
        prev_hash, prev_ts = rec["hash"], rec["received_ts"]
        out.append(rec)
    return out


def _target(rec: dict[str, Any]) -> int | None:
    t = rec["attrs"].get("target_seq")
    return t if isinstance(t, int) and not isinstance(t, bool) else None


def _payloads(project: str, recs: list[dict[str, Any]], bundle: Bundle, anchored: int, report: Report) -> None:
    included = bundle.meta.get("payloads_included") is True
    # An erasure excuses a missing payload only once a checkpoint covers it.
    # Unanchored records can be appended by anyone who can edit the bundle.
    erased = {_target(r): r["seq"] for r in recs if r["type"] == "erasure" and r["seq"] <= anchored}
    for r in recs:
        if r["payload_ref"] is None:
            continue
        blob = bundle.blobs.get((project, r["payload_ref"]))
        if blob is None:
            if included and r["seq"] not in erased:
                report.error("payload_missing", "payload is missing and no anchored erasure was recorded",
                             project, r["seq"])
            continue
        if r["seq"] in erased:
            report.warn("erasure_incomplete", "payload was recorded as erased but is still present", project, r["seq"])
        if len(blob) < SALT_BYTES or payload_commit(blob[:SALT_BYTES], blob[SALT_BYTES:]) != r["payload_commit"]:
            report.error("payload_mismatch", "payload does not match its commitment", project, r["seq"])


def _erasures(project: str, recs: list[dict[str, Any]], report: Report) -> None:
    by_seq = {r["seq"]: r for r in recs}
    held: dict[int, set[str]] = {}  # target -> holders; a record is held while any holder remains
    for r in recs:
        target = _target(r)
        holder = r["attrs"].get("holder")
        if r["type"] == "legal_hold.placed" and target is not None:
            held.setdefault(target, set()).add(holder if isinstance(holder, str) else "legacy")
        elif r["type"] == "legal_hold.released" and target is not None:
            if isinstance(holder, str):
                held.get(target, set()).discard(holder)
            else:  # before per-citation holds, one release cleared the record's only hold
                held.pop(target, None)
        elif r["type"] == "erasure":
            t = by_seq.get(target) if target is not None else None
            if t is None or target >= r["seq"] or t["payload_ref"] is None:
                report.error("erasure_invalid",
                             f"erasure targets {r['attrs'].get('target_seq')!r}, which is not an earlier record "
                             "with a payload", project, r["seq"])
            elif held.get(target):
                report.error("erasure_under_hold",
                             f"erased #{target} while it was under legal hold for {', '.join(sorted(held[target]))}",
                             project, r["seq"])


# ── checkpoints, global log, witness ────────────────────────────────────────


def _global_log(bundle: Bundle, report: Report) -> tuple[list[dict[str, Any]], list[bytes]]:
    entries, leaves = [], []
    for i, line in enumerate(bundle.global_lines):
        entry: Any = {}
        try:
            entry = _loads(line)
            if not isinstance(entry, dict):
                raise ValueError("not an object")
            if canonical_bytes(entry) != line:
                report.error("noncanonical", f"global log entry {i} is not canonical")
        except (ValueError, CanonicalError):
            report.error("malformed", f"global log entry {i} is not a valid JSON object")
            entry = {}
        entries.append(entry)
        leaves.append(leaf_hash(line))
    return entries, leaves


def _checkpoints(
    bundle: Bundle,
    origin: str,
    ring: Keyring,
    records: dict[str, list[dict[str, Any]]],
    global_entries: list[dict[str, Any]],
    global_leaves: list[bytes],
    strict: bool,
    report: Report,
    signed: dict[str, set[tuple[int, str]]],
) -> dict[str, int]:
    """Check every checkpoint; return, per project, how many records verified checkpoints anchor.

    `signed` collects (size, root hex) of every correctly signed project
    checkpoint, including those of projects not in the bundle, so a document
    manifest can be matched to the checkpoint it names.
    """
    leaves = {p: [record_leaf(r) for r in recs] for p, recs in records.items()}
    anchored: dict[str, int] = {}
    last_project: dict[str, int] = {}
    last_global = 0
    logged = {
        (e.get("project"), e.get("size"), e.get("root"), e.get("time"))
        for e in global_entries
        if e.get("kind") == "project_checkpoint"
    }
    seen_project_cps: set[tuple] = set()
    for i, line in enumerate(bundle.checkpoint_lines):
        try:
            row = _loads(line)
            kind, note, project = row["kind"], row["note"], row.get("project")
            if not isinstance(note, str) or not (project is None or isinstance(project, str)):
                raise TypeError("note must be a string and project a string or null")
        except (ValueError, KeyError, TypeError, AttributeError):
            report.error("malformed", f"checkpoint {i} is not valid")
            continue
        try:
            cp = open_checkpoint(note, ring, name=origin)
        except NoteError as exc:
            report.error("checkpoint_signature", f"checkpoint {i}: {exc}", project)
            continue
        if kind == "project":
            if isinstance(project, str) and cp.origin == project_origin(origin, project):
                signed.setdefault(project, set()).add((cp.size, cp.root.hex()))
            if project not in records:
                if project not in bundle.meta.get("projects", []):
                    continue  # project not in this (partial) bundle; covered by the global log
                report.error("checkpoint_unknown_project", f"checkpoint {i} names project {project!r}")
                continue
            if cp.origin != project_origin(origin, project):
                report.error("checkpoint_origin", f"checkpoint {i} has origin {cp.origin!r}", project)
                continue
            if cp.size < last_project.get(project, 0):
                report.error("checkpoint_regression", f"checkpoint {i} is smaller than an earlier one", project)
            last_project[project] = max(cp.size, last_project.get(project, 0))
            if cp.size > len(leaves[project]):
                report.error("checkpoint_beyond_records",
                             f"checkpoint {i} covers {cp.size} records but only {len(leaves[project])} exist "
                             "(records were removed)", project)
            elif root_hash(leaves[project][: cp.size]) != cp.root:
                report.error("checkpoint_root_mismatch",
                             f"records 1..{cp.size} do not match the signed checkpoint root (history changed)",
                             project)
            else:
                anchored[project] = max(anchored.get(project, 0), cp.size)
            key = (project, cp.size, cp.root.hex(), cp.time)
            seen_project_cps.add(key)
            if key not in logged:
                report.error("checkpoint_unlogged", f"checkpoint {i} is not in the global log", project)
        elif kind == "global":
            if cp.origin != global_origin(origin):
                report.error("checkpoint_origin", f"global checkpoint {i} has origin {cp.origin!r}")
                continue
            covered = [e.get("time") for e in global_entries[: cp.size] if is_ts(e.get("time"))]
            if covered and cp.time < max(covered):
                report.error("checkpoint_time", f"global checkpoint {i} is dated before entries it covers")
            if cp.size < last_global:
                report.error("checkpoint_regression", f"global checkpoint {i} is smaller than an earlier one")
            last_global = max(last_global, cp.size)
            if cp.size > len(global_leaves):
                report.error("global_beyond_log", f"global checkpoint {i} covers {cp.size} entries, log has "
                             f"{len(global_leaves)}")
            elif root_hash(global_leaves[: cp.size]) != cp.root:
                report.error("global_root_mismatch", f"global log does not match global checkpoint {i}")
        else:
            report.error("malformed", f"checkpoint {i} has unknown kind {kind!r}")

    for e in global_entries:
        if e.get("kind") == "project_checkpoint" and e.get("project") in records:
            key = (e.get("project"), e.get("size"), e.get("root"), e.get("time"))
            if key not in seen_project_cps:
                report.error("global_entry_orphan", "global log names a project checkpoint the bundle lacks",
                             e.get("project"))
    flag = report.error if strict else report.warn
    for project, recs in records.items():
        tail = len(recs) - last_project.get(project, 0)
        if tail > 0:
            flag("unanchored_tail", f"{tail} record(s) after the latest checkpoint are not anchored and are not "
                 "evidence", project)
    if len(global_leaves) > last_global:
        flag("unanchored_global_tail", f"{len(global_leaves) - last_global} global log entries not yet covered by "
             "a global checkpoint")
    return anchored


def _timestamps(bundle: Bundle, origin: str, ring: Keyring, roots: list[Path], report: Report) -> int:
    """Check every TSA token against the signed global checkpoint it names; return how many verified."""
    if not bundle.timestamps:
        return 0
    if not tsa.available():
        report.warn("tsa_not_checked", f"{len(bundle.timestamps)} TSA token(s) not checked: install the [tsa] "
                    "extra (pyHanko) to check them")
        return 0
    notes: dict[int, str] = {}
    for line in bundle.checkpoint_lines:
        try:
            row = _loads(line)
            if row["kind"] == "global" and _int(row["size"]) and isinstance(row["note"], str):
                notes[row["size"]] = row["note"]
        except (ValueError, KeyError, TypeError):
            pass  # malformed rows are reported by _checkpoints
    checked = untrusted = 0
    for size, token in sorted(bundle.timestamps.items()):
        note = notes.get(size)
        if note is None:
            report.error("tsa_no_checkpoint", f"TSA token for global checkpoint {size}, which is not in the bundle")
            continue
        try:
            signed_ok = open_checkpoint(note, ring, name=origin).origin == global_origin(origin)
        except NoteError:
            signed_ok = False
        if not signed_ok:
            report.error("tsa_unsigned_checkpoint", f"TSA token for global checkpoint {size}, whose note is not "
                         "a global checkpoint signed by a ledger key")
            continue
        try:
            status = tsa.verify(token, note.encode("utf-8"), trust_roots=roots)
        except tsa.TsaError as exc:
            report.error("tsa_invalid", f"TSA token for global checkpoint {size}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 - a hostile token must not crash the verifier
            report.error("tsa_invalid", f"TSA token for global checkpoint {size} could not be checked: "
                         f"{_describe(exc)}")
            continue
        if not (status.intact and status.valid):
            report.error("tsa_invalid", f"TSA token for global checkpoint {size} has a bad signature")
            continue
        if roots and not status.trusted:
            report.error("tsa_untrusted", f"TSA token for global checkpoint {size} is signed by {status.tsa}, "
                         "which does not chain to a given TSA root")
            continue
        untrusted += not roots
        checked += 1
    if untrusted:
        report.warn("tsa_trust_not_checked", f"{untrusted} TSA token(s) are intact and cover their checkpoints, "
                    "but no TSA root was given, so who signed them was not checked")
    return checked


def _witness(note: str, origin: str, ring: Keyring, global_leaves: list[bytes], report: Report) -> None:
    try:
        cp = open_checkpoint(note, ring, name=origin)
    except NoteError as exc:
        report.error("witness_signature", f"witness checkpoint: {exc}")
        return
    if cp.origin != global_origin(origin):
        report.error("witness_origin", f"witness checkpoint has origin {cp.origin!r}")
        return
    if cp.size > len(global_leaves):
        report.error("rollback", f"the witness saw {cp.size} global entries but the bundle has only "
                     f"{len(global_leaves)} (history was rolled back or truncated)")
    elif root_hash(global_leaves[: cp.size]) != cp.root:
        report.error("witness_fork", "the bundle's history differs from what the witness recorded "
                     "(history was rewritten)")


def _receipts(receipts: list[dict[str, Any]], ring: Keyring, records: dict[str, list[dict[str, Any]]],
              report: Report) -> None:
    for i, env in enumerate(receipts):
        try:
            body = _loads(base64.b64decode(env["payload"]))
            ts = body["received_ts"]
            ptype, payload = dsse_verify(env, ring, at=ts)
            if ptype != RECEIPT_TYPE:
                raise DsseError(f"not a receipt ({ptype})")
            body = _loads(payload)
            project, seq, h = body["project"], body["seq"], body["hash"]
            if not isinstance(project, str) or not isinstance(seq, int) or not isinstance(h, str):
                raise TypeError("receipt fields have the wrong types")
        except (KeyError, TypeError, ValueError, DsseError, binascii.Error) as exc:
            report.error("receipt_invalid", f"receipt {i}: {exc}")
            continue
        recs = records.get(project)
        if recs is None:
            report.error("receipt_record_missing", f"receipt {i} is for project {project!r}, absent from the bundle",
                         project, seq)
            continue
        rec = recs[seq - 1] if 0 < seq <= len(recs) else None
        if rec is None or rec["seq"] != seq:
            report.error("receipt_record_missing", "the server issued a receipt for a record it no longer has",
                         project, seq)
        elif rec["hash"] != h:
            report.error("receipt_mismatch", "the record differs from the one the receipt was issued for",
                         project, seq)


# ── issued documents ────────────────────────────────────────────────────────


def _same(a: Any, b: Any) -> bool:
    """Equal as canonical JSON, so True never passes for 1 and key order never matters."""
    try:
        return canonical_bytes(a) == canonical_bytes(b)
    except CanonicalError:
        return False


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _checkpoint_ref(cp: Any) -> tuple[int, str] | None:
    if isinstance(cp, dict) and _int(cp.get("size")) and isinstance(cp.get("root"), str):
        return cp["size"], cp["root"]
    return None


def _documents(bundle: Bundle, origin: str, ring: Keyring, records: dict[str, list[dict[str, Any]]],
               signed: dict[str, set[tuple[int, str]]], report: Report) -> None:
    """Check every document.issued record: its manifest, its citations and, when present, its files."""
    by_seq = {p: {r["seq"]: r for r in recs} for p, recs in records.items()}
    with_files = bundle.meta.get("documents_included") is True or bool(bundle.documents)
    issued = 0
    for project, recs in records.items():
        for i, r in enumerate(recs):
            if r["type"] != ISSUED_TYPE:
                continue
            issued += 1
            try:
                _document(project, r, recs[:i], bundle, origin, ring, by_seq, signed, with_files, report)
            except Exception as exc:  # noqa: BLE001 - one bad document must not hide the others
                report.error("document_unverifiable", f"document checks aborted: {_describe(exc)}", project, r["seq"])
    if issued and not with_files:
        report.warn("documents_not_checked", f"the bundle carries no document files: {issued} issued document(s) "
                    "were checked by manifest only")


def _document(project: str, r: dict[str, Any], earlier: list[dict[str, Any]], bundle: Bundle, origin: str,
              ring: Keyring, by_seq: dict[str, dict[int, dict[str, Any]]], signed: dict[str, set[tuple[int, str]]],
              with_files: bool, report: Report) -> None:
    attrs, seq = r["attrs"], r["seq"]
    label = f"document.issued {attrs.get('doc_id')!r}"

    def err(code: str, msg: str) -> None:
        report.error(code, f"{label}: {msg}", project, seq)

    def warn(code: str, msg: str) -> None:
        report.warn(code, f"{label}: {msg}", project, seq)

    if not isinstance(attrs.get("manifest_sha256"), str) or not isinstance(attrs.get("outputs"), dict):
        err("document_record_malformed", "attrs lack manifest_sha256 or outputs")
        return
    # From attrs, so a re-issue is checked even when the manifest is gone.
    sup = attrs.get("supersedes")
    if sup is not None and sup not in {
        e["attrs"].get("manifest_sha256") for e in earlier
        if e["type"] == ISSUED_TYPE and _same(e["attrs"].get("doc_type"), attrs.get("doc_type"))
        and _same(e["attrs"].get("subject"), attrs.get("subject"))
    }:
        err("document_supersedes", "supersedes a manifest that is no earlier version of this document")

    manifest: dict[str, Any] | None = None
    envelope: Any = None
    if r["payload_ref"] is None:
        err("document_manifest_missing", "the record carries no manifest")
    elif (blob := bundle.blobs.get((project, r["payload_ref"]))) is None:
        warn("document_unverified", "the manifest was erased or not exported, so the document cannot be checked")
    else:
        manifest, envelope = _manifest(project, r, blob[SALT_BYTES:], origin, ring, by_seq, signed, err, warn)
    if with_files:
        _document_files(project, attrs, manifest, envelope, bundle, err, warn)


def _manifest(project: str, r: dict[str, Any], payload: bytes, origin: str, ring: Keyring,
              by_seq: dict[str, dict[int, dict[str, Any]]], signed: dict[str, set[tuple[int, str]]],
              err, warn) -> tuple[dict[str, Any] | None, Any]:
    """Check one manifest against its record, the signed checkpoints and the cited records."""
    attrs = r["attrs"]
    envelope: Any = None
    try:
        envelope = _loads(payload)
        if not isinstance(envelope, dict):
            raise ValueError("the envelope is not a JSON object")
        ptype, body = dsse_verify(envelope, ring, at=r["received_ts"])
    except (ValueError, DsseError) as exc:
        err("document_signature", f"the manifest is not signed by a ledger key valid at {r['received_ts']}: {exc}")
        return None, envelope
    if ptype != MANIFEST_TYPE:
        err("document_manifest_type", f"the signed payload is {ptype!r}, not a document manifest")
        return None, envelope
    if hashlib.sha256(body).hexdigest() != attrs["manifest_sha256"]:
        err("document_manifest_digest", "the signed manifest does not hash to the record's manifest_sha256")
    try:
        manifest = _loads(body)
    except ValueError:
        manifest = None
    if not isinstance(manifest, dict):
        err("document_manifest_malformed", "the manifest is not a JSON object")
        return None, envelope

    expected = {"_type": MANIFEST_SCHEMA, "project": project, "origin": origin,
                **{k: attrs.get(k) for k in ("doc_type", "doc_id", "version", "supersedes", "subject", "outputs",
                                              "checks")}}
    for key, want in expected.items():
        if key not in manifest or not _same(manifest[key], want):
            err("document_manifest_mismatch", f"manifest {key} disagrees with the record")

    cp = _checkpoint_ref(manifest.get("checkpoint"))
    if cp is None:
        err("document_manifest_malformed", "the manifest checkpoint is not {size, root}")
    else:
        if not _same(cp[0], attrs.get("checkpoint_size")):
            err("document_manifest_mismatch", "manifest checkpoint size disagrees with the record")
        if cp not in signed.get(project, set()):
            err("document_checkpoint_unknown", f"the manifest checkpoint (size {cp[0]}) matches no signed "
                f"checkpoint of {project}")
    org_cp = None
    if "org_checkpoint" in manifest:
        org_cp = _checkpoint_ref(manifest["org_checkpoint"])
        if org_cp is None:
            err("document_manifest_malformed", "the manifest org_checkpoint is not {size, root}")
        elif org_cp not in signed.get(ORG_CHAIN, set()):
            err("document_checkpoint_unknown", f"the manifest org_checkpoint (size {org_cp[0]}) matches no signed "
                f"checkpoint of {ORG_CHAIN}")

    evidence = manifest.get("evidence")
    if not isinstance(evidence, list):
        err("document_manifest_malformed", "the manifest evidence is not a list")
        return manifest, envelope
    if not _same(len(evidence), attrs.get("evidence_count")):
        err("document_manifest_mismatch", "manifest evidence count disagrees with the record")
    # Each chain's citations must lie inside the checkpoint the manifest names for it.
    bounds = {ORG_CHAIN: org_cp[0] if org_cp else None, project: cp[0] if cp else None}
    unchecked = 0
    for n, e in enumerate(evidence):
        if not (isinstance(e, dict) and _int(e.get("seq")) and isinstance(e.get("hash"), str)
                and isinstance(e.get("project", project), str)):
            err("document_manifest_malformed", f"evidence entry {n} is not {{seq, hash, project?}}")
            continue
        chain, cited = e.get("project", project), e["seq"]
        bound = bounds.get(chain)
        if bound is None:
            err("document_evidence_chain", f"evidence {chain}#{cited} is in a chain the manifest names no "
                "checkpoint for")
            continue
        if not 0 < cited <= bound:
            err("document_evidence_unanchored", f"evidence {chain}#{cited} is outside the checkpoint the manifest "
                f"names (size {bound})")
            continue
        chain_recs = by_seq.get(chain)
        if chain_recs is None:
            unchecked += 1
            continue
        rec = chain_recs.get(cited)
        if rec is None or rec["hash"] != e["hash"]:
            err("document_evidence_mismatch", f"evidence {chain}#{cited} does not match the record in the bundle")
    if unchecked:
        warn("document_evidence_unchecked", f"{unchecked} cited record(s) are in chains this bundle does not "
             "include, so they were not checked")
    return manifest, envelope


def _document_files(project: str, attrs: dict[str, Any], manifest: dict[str, Any] | None, envelope: Any,
                    bundle: Bundle, err, warn) -> None:
    """Every output file must hash to what both the record and the manifest say."""
    located = document_files(attrs)
    if located is None:
        err("document_files_unlocatable", "the record's attrs do not name safe document file paths")
        return
    doc_type, doc_id, names = located
    claims = [attrs["outputs"]]
    if manifest is not None and isinstance(manifest.get("outputs"), dict):
        claims.append(manifest["outputs"])
    missing = []
    for name, filename in names.items():
        data = bundle.documents.get((project, doc_type, doc_id, filename))
        if data is None:
            missing.append(filename)
        elif name == "manifest":
            if envelope is None:
                continue  # no recorded envelope to compare with; reported above
            try:
                same = _loads(data) == envelope
            except ValueError:
                same = False
            if not same:
                err("document_file_mismatch", f"{filename} is not the manifest envelope the ledger recorded")
        elif any(hashlib.sha256(data).hexdigest() != c.get(name) for c in claims):
            err("document_file_mismatch", f"{filename} does not match the SHA-256 its manifest gives")
    if missing:
        warn("document_file_missing", f"not in the bundle: {', '.join(missing)}")
