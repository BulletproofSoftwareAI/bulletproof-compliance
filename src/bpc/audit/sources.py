"""Readers for each audit trail. Every reader is read-only and returns a SourceResult.

A reader never raises for a bad or missing source: a path that does not exist is
`absent`, one that cannot be read is `error` with the reason, and the timeline goes
on with the others. Entries that belong to the build are those whose build id,
session id, audit session id, correlation id or agent instance is one of `ids`.

Which fields each trail has, and where it writes them, is in the design note
(docs/design/2026-12-11-per-build-audit-view-design.md, §3.3); the line references there are to the tools' own repositories.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..core.bundle import BundleError, load_bundle
from ..core.verify import verify_bundle
from .model import SUMMARY_MAX, Event, SourceResult, clip, normalize_ts, plain

MAX_JSON_FILE = 1024 * 1024       # one verdict file
MAX_LINE = 16 * 1024 * 1024       # one JSONL line

Ids = frozenset[str]


def hit(ids: Ids, *values: Any) -> bool:
    """True when any value is a string in ids. Non-strings (a list, an object) never match and never raise."""
    return any(isinstance(v, str) and v in ids for v in values)


# ── shared helpers ───────────────────────────────────────────────────────────


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _text(value: Any, redact: bool, limit: int = 200) -> str | None:
    """Free text for a report: clipped, or (redacted) only its hash."""
    if not isinstance(value, str) or not value:
        return None
    return f"sha256:{_sha256(value)[:16]}" if redact else clip(value, limit)


def _jsonl(path: Path) -> Iterator[tuple[int, Any]]:
    """(line number, parsed value) for each non-empty line; unparseable lines yield None."""
    with path.open("rb") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            if len(line) > MAX_LINE:
                yield n, None
                continue
            try:
                yield n, json.loads(line)
            except (ValueError, RecursionError):
                yield n, None


def _missing(result: SourceResult, path: Path) -> bool:
    if not path.exists():
        result.status, result.detail = "absent", "not found"
        return True
    return False


def _fail(result: SourceResult, message: str) -> SourceResult:
    result.status, result.detail, result.events = "error", message, []
    return result


class _Stamp:
    """Event times for one source: a missing or unreadable time takes the previous entry's,
    so the entry keeps its place, and is reported once per source."""

    def __init__(self, result: SourceResult) -> None:
        self.result, self.last, self.missing, self.regressions = result, "", 0, 0

    def __call__(self, raw: Any) -> str:
        ts = normalize_ts(raw)
        if ts is None:
            self.missing += 1
            return self.last or "0000-00-00T00:00:00.000000Z"
        if ts < self.last:
            self.regressions += 1
        self.last = max(self.last, ts)
        return ts

    def close(self) -> None:
        if self.missing:
            self.result.warnings.append(f"{self.missing} entr{'y' if self.missing == 1 else 'ies'} had no usable "
                                        "time and were placed after the entry before them")
        if self.regressions:
            self.result.warnings.append(f"{self.regressions} entr{'y' if self.regressions == 1 else 'ies'} are "
                                        "dated earlier than the entry before them in the source's own order")


def _sqlite_ro(path: Path) -> sqlite3.Connection:
    """Open a database read-only (mode=ro): no row or schema is ever changed. On a WAL database whose
    -wal/-shm index files are absent, SQLite itself may create them, as any reader of it does."""
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    return con


# ── bulletproof-compliance: auditor bundle ───────────────────────────────────

_TAIL = re.compile(r"(\d+) record")


def read_compliance(path: Path, ids: Ids, *, anchor: bytes | None = None, allow_partial: bool = False,
                    witness: str | None = None, redact: bool = False) -> SourceResult:
    """An auditor bundle (`bpcd export`): verified with the ledger's own offline verifier.

    Records are matched on attrs.build_id and attrs.session_id (bpc hook writes the
    latter, src/bpc/client/hooks.py). With a pinned anchor key, anchored records are
    `verified`; without one, or after the last checkpoint, they are `chained`. A bundle
    that leaves out projects in the global log fails, since a dropped project could hold
    this build's records; pass `allow_partial` only for a bundle scoped on purpose. A
    history cut short and re-signed is caught only against a `witness` checkpoint (the
    verifier's no_witness warning says so when there is none)."""
    result = SourceResult("compliance", str(path))
    if _missing(result, path):
        return result
    try:
        bundle = load_bundle(path)
    except BundleError as exc:
        return _fail(result, f"not a readable bundle: {exc}")
    report = verify_bundle(bundle, anchor_public_key=anchor, trust_bundle_anchor=anchor is None, witness_note=witness,
                           strict=False, allow_missing_payloads=True, allow_partial=allow_partial)
    tails: dict[str, int] = {}
    for w in report.warnings:
        if w.code == "unanchored_tail" and w.project and (m := _TAIL.match(w.message)):
            tails[w.project] = int(m.group(1))
    if not report.ok:
        result.integrity = "failed"
        result.detail = "verification failed: " + "; ".join(str(e) for e in report.errors[:3])
    elif anchor is None:
        result.integrity = "chained"
        result.detail = "chain and checkpoints check out against the bundle's own anchor key (not pinned)"
    else:
        result.integrity = "verified"
        result.detail = "chain and signed checkpoints verified against the pinned anchor key"
    result.warnings += [str(w) for w in report.warnings
                        if w.code in ("unanchored_tail", "no_witness", "partial_bundle")]
    stamp = _Stamp(result)
    server_time_only = 0
    for project, lines in bundle.record_lines.items():
        anchored_upto = len(lines) - tails.get(project, 0)
        for i, line in enumerate(lines, start=1):
            result.scanned += 1
            try:
                rec = json.loads(line)
            except (ValueError, RecursionError):
                continue
            attrs = rec.get("attrs") if isinstance(rec, dict) else None
            if not isinstance(attrs, dict):
                continue
            session = attrs.get("session_id") if isinstance(attrs.get("session_id"), str) else None
            build = attrs.get("build_id") if isinstance(attrs.get("build_id"), str) else None
            if not hit(ids, session, build):
                continue
            if rec.get("client_ts") is None:
                server_time_only += 1
            if result.integrity == "failed":
                integrity = "failed"
            elif result.integrity == "verified" and i <= anchored_upto:
                integrity = "verified"
            else:
                integrity = "chained"
            result.events.append(_compliance_event(project, i, rec, attrs, session, integrity, stamp, redact))
    stamp.close()
    if server_time_only:
        result.warnings.append(f"{server_time_only} record(s) carry no client_ts, so they are placed at the time "
                               "the ledger received them, which can be later than when they happened")
    result.status = "ok"
    return result


def _compliance_event(project: str, seq: int, rec: dict[str, Any], attrs: dict[str, Any], session: str | None,
                      integrity: str, stamp: _Stamp, redact: bool) -> Event:
    rtype = str(rec.get("type", ""))
    tool_use_id = None
    key = rec.get("idempotency_key")
    if isinstance(key, str) and session and key.startswith(f"cc:{session}:"):
        rest = key[len(f"cc:{session}:"):]
        if rest and not rest.isdigit() and rest != "start" and not rest.startswith("stop:"):
            tool_use_id = rest
    if rtype == "agent_session":
        stopped = attrs.get("event") == "stop"
        kind = "session_end" if stopped else "session"
        summary = "session stopped" if stopped else f"session started ({attrs.get('model') or 'model not recorded'})"
    elif rtype == "agent_action":
        kind = "tool_call"
        bits = [str(attrs.get("tool") or "tool")]
        if attrs.get("paths") and isinstance(attrs["paths"], list):
            bits.append(f"{len(attrs['paths'])} path(s)" if redact else ", ".join(str(p) for p in attrs["paths"][:3]))
        if attrs.get("command_sha256"):
            bits.append(f"command sha256:{str(attrs['command_sha256'])[:16]}")
        summary = " ".join(bits)
    else:
        kind, summary = "event", rtype
    keep = {k: attrs[k] for k in ("tool", "paths", "command_sha256", "model", "repo", "commit", "branch", "build_id")
            if k in attrs}
    keep["project"] = project
    if redact:
        keep.pop("paths", None)
    return Event(ts=stamp(rec.get("client_ts") or rec.get("received_ts")), source="compliance", source_seq=seq,
                 kind=kind, summary=clip(summary, SUMMARY_MAX), ref=f"{project}#{seq} {str(rec.get('hash'))[:16]}",
                 integrity=integrity, session_id=session, tool_use_id=tool_use_id, attrs=plain(keep))


# ── bulletproof-authz-broker: signed decision ledger export ──────────────────

_BROKER_GENESIS = "sha256:" + "0" * 64
_BROKER_SIG = "ed25519:"


def _broker_canonical(value: Any) -> bytes:
    # The broker's canonical form (aab/canonical.py): sorted keys, compact, UTF-8, no NaN.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _broker_signature_ok(public: Ed25519PublicKey, record: dict[str, Any]) -> bool:
    sig = record.get("signature")
    if not isinstance(sig, str) or not sig.startswith(_BROKER_SIG):
        return False
    text = sig[len(_BROKER_SIG):]
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        public.verify(raw, _broker_canonical({k: v for k, v in record.items() if k != "signature"}))
    except (binascii.Error, ValueError, InvalidSignature):
        return False
    return True


def read_broker(path: Path, ids: Ids, *, public: Ed25519PublicKey | None = None, head: str | None = None,
                redact: bool = False) -> SourceResult:
    """`aab export` JSON lines. The whole chain is checked (seq, prev_hash and, with the
    node key, every Ed25519 signature), then records are matched on context.build_id or
    principal.agent_instance. A chain alone cannot show that records were cut from its
    end: pass `head` (the ledger head `aab verify-ledger` reports) to check that too."""
    result = SourceResult("authz-broker", str(path))
    if _missing(result, path):
        return result
    records: list[dict[str, Any]] = []
    try:
        for n, rec in _jsonl(path):
            if not isinstance(rec, dict):
                return _fail(result, f"line {n} is not a JSON object")
            records.append(rec)
    except OSError as exc:
        return _fail(result, f"cannot read: {exc}")
    result.scanned = len(records)
    prev, bad = _BROKER_GENESIS, None
    for i, rec in enumerate(records, start=1):
        try:
            if type(rec.get("seq")) is not int or rec.get("seq") != i:  # true and 1.0 are not 1
                bad = f"seq {i}: sequence gap or reorder"
            elif rec.get("prev_hash") != prev:
                bad = f"seq {i}: prev_hash does not match the previous record"
            elif public is not None and not _broker_signature_ok(public, rec):
                bad = f"seq {i}: bad signature"
            else:
                prev = "sha256:" + hashlib.sha256(_broker_canonical(rec)).hexdigest()
        except (ValueError, TypeError) as exc:
            bad = f"seq {i}: not canonically encodable ({exc})"
        if bad:
            break
    if not bad and head is not None and prev != head:
        bad = f"the end: the export's head is {prev}, not the expected {head} (records cut from the end?)"
    if not bad and head is None:
        result.warnings.append("records cut from the end of the export cannot be detected without the ledger head "
                               "(--broker-head)")
    if bad:
        result.integrity, result.detail = "failed", f"chain broken at {bad}"
    elif public is None:
        result.integrity, result.detail = "chained", "hash chain intact; signatures not checked (no node key given)"
    else:
        result.integrity, result.detail = "verified", "hash chain and every record signature verified"
    stamp = _Stamp(result)
    for i, rec in enumerate(records, start=1):
        context = rec.get("context") if isinstance(rec.get("context"), dict) else {}
        principal = rec.get("principal") if isinstance(rec.get("principal"), dict) else {}
        build = context.get("build_id")
        instance = principal.get("agent_instance")
        if not hit(ids, build, instance):
            continue
        kind = str(rec.get("kind", ""))
        decision = rec.get("decision")
        if kind == "decision":
            ev_kind = "refusal" if decision == "deny" else "decision"
            action = rec.get("action") if isinstance(rec.get("action"), dict) else {}
            resource = rec.get("resource") if isinstance(rec.get("resource"), dict) else {}
            target = "a resource" if redact else clip(resource.get("id"), 80)
            summary = (f"{decision}: {principal.get('agent_class', 'agent')} {action.get('verb', '')} "
                       f"{action.get('capability', '')} on {target} "
                       f"({_text(rec.get('reason'), redact, 120) or 'no reason'})")
        else:
            ev_kind, summary = "event", f"{kind} record"
        attrs = {k: rec.get(k) for k in ("decision", "reason", "failed_axis", "policy_version", "mode", "surface",
                                         "escalation_id", "pep") if rec.get(k) is not None}
        attrs["agent_class"] = principal.get("agent_class")
        if redact and isinstance(attrs.get("reason"), str):
            attrs["reason"] = _text(attrs["reason"], True)
        result.events.append(Event(
            ts=stamp(rec.get("ts")), source="authz-broker", source_seq=i, kind=ev_kind,
            summary=clip(summary, SUMMARY_MAX), ref=str(rec.get("decision_id") or f"seq {i}"),
            integrity="failed" if bad else result.integrity, attrs=plain(attrs)))
    stamp.close()
    result.status = "ok"
    return result


# ── bulletproof-governance-plugin: audit.db ──────────────────────────────────

_GOV_COLUMNS = ("id", "event_id", "timestamp", "audit_session_id", "event_type", "agent_id", "tool_name", "task_id",
                "target_agent_id", "outcome", "detail", "human_user_id", "trust_level")
_GOV_DECISIONS = {"policy_check", "trust_check", "human_gate", "human_gate_response", "agent_escalate",
                  "tool_invoked", "delegation_event"}


def _governance_kind(event_type: str, outcome: str | None) -> str:
    if (outcome or "").lower() in ("deny", "denied", "block", "blocked") or event_type.endswith("_deny") \
            or "blocked" in event_type or event_type == "circuit_break":
        return "refusal"
    return "decision" if event_type in _GOV_DECISIONS else "event"


def read_governance(path: Path, ids: Ids, *, redact: bool = False) -> SourceResult:
    """governance's audit.db, opened read-only. It keeps no hash chain or signature
    (governance/lib/audit_bus.py:43-45), so every entry is `unverified`."""
    result = SourceResult("governance", str(path), integrity="unverified",
                          detail="audit.db has no hash chain or signature; entries are as recorded")
    if _missing(result, path):
        return result
    try:
        con = _sqlite_ro(path)
        try:
            have = {r["name"] for r in con.execute("PRAGMA table_info(audit_events)")}
            if not have:
                return _fail(result, "no audit_events table")
            cols = [c for c in _GOV_COLUMNS if c in have]
            result.scanned = con.execute("SELECT count(*) FROM audit_events").fetchone()[0]
            marks = ",".join("?" * len(ids))
            rows = con.execute(f"SELECT {', '.join(cols)} FROM audit_events WHERE audit_session_id IN ({marks}) "
                               "ORDER BY id", sorted(ids)).fetchall()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return _fail(result, f"cannot read: {exc}")
    stamp = _Stamp(result)
    for row in rows:
        r = dict(row)
        event_type, outcome = str(r.get("event_type") or ""), r.get("outcome")
        kind = _governance_kind(event_type, outcome)
        bits = [event_type]
        if r.get("tool_name"):
            bits.append(str(r["tool_name"]))
        if outcome:
            bits.append(f"outcome={outcome}")
        detail = None if redact else r.get("detail")
        if detail:
            bits.append(f"({clip(detail, 120)})")
        attrs = {k: r.get(k) for k in ("event_type", "agent_id", "tool_name", "task_id", "outcome", "human_user_id",
                                       "trust_level") if r.get(k) is not None}
        result.events.append(Event(
            ts=stamp(r.get("timestamp")), source="governance", source_seq=int(r["id"]), kind=kind,
            summary=clip(" ".join(bits), SUMMARY_MAX), ref=str(r.get("event_id") or r["id"]), integrity="unverified",
            session_id=r.get("audit_session_id"), attrs=plain(attrs)))
    stamp.close()
    result.status = "ok"
    return result


# ── bulletproof-validation-gate: completion verdict files ────────────────────


def read_validation_gate(path: Path, ids: Ids, *, redact: bool = False) -> SourceResult:
    """The completion gate's verdict files (<ts>_<session8>.json, completion_claim_gate.py:2680).
    A FAIL is the gate refusing a done-claim. Plain files: `unverified`."""
    result = SourceResult("validation-gate", str(path), integrity="unverified",
                          detail="verdict files carry no hash chain or signature")
    if _missing(result, path):
        return result
    if not path.is_dir():
        return _fail(result, "not a directory")
    stamp = _Stamp(result)
    try:
        files = sorted(p for p in path.iterdir() if p.suffix == ".json" and p.is_file() and not p.is_symlink())
    except OSError as exc:
        return _fail(result, f"cannot list: {exc}")
    too_big = unreadable = 0  # counted, not named: a file name carries part of another session's id
    for n, f in enumerate(files, start=1):
        result.scanned += 1
        try:
            if f.stat().st_size > MAX_JSON_FILE:
                too_big += 1
                continue
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            unreadable += 1
            continue
        if not isinstance(data, dict) or not hit(ids, data.get("session_id")):
            continue
        verdict = data.get("verdict") if isinstance(data.get("verdict"), dict) else {}
        v = str(verdict.get("verdict") or "UNPARSEABLE")
        reason = _text(verdict.get("reason"), redact, 160)
        claim = _text(data.get("claim_excerpt"), redact, 100)
        kind = "refusal" if v == "FAIL" else "verdict"
        summary = f"completion claim {v}" + (f": {reason}" if reason else "") + (f" [claim: {claim}]" if claim else "")
        attrs = {"verdict": v, "backend": verdict.get("backend"), "file": f.name}
        result.events.append(Event(
            ts=stamp(data.get("timestamp")), source="validation-gate", source_seq=n, kind=kind,
            summary=clip(summary, SUMMARY_MAX), ref=f.name, integrity="unverified",
            session_id=data.get("session_id"), attrs=plain({k: v for k, v in attrs.items() if v is not None})))
    if too_big:
        result.warnings.append(f"{too_big} verdict file(s) skipped: over {MAX_JSON_FILE} bytes")
    if unreadable:
        result.warnings.append(f"{unreadable} verdict file(s) skipped: not readable JSON")
    stamp.close()
    result.status = "ok"
    return result


# ── bulletproof-conductor-kernel: audit lines (file transport) ───────────────

_KERNEL_REFUSALS = {"gate_block", "kill_switch", "prohibited_behavior", "recovery_exhausted"}
_KERNEL_DECISIONS = {"gate_pass", "gate_decision", "escalation", "handoff", "gemini_validation"}


def read_kernel(path: Path, ids: Ids, *, redact: bool = False) -> SourceResult:
    """The conductor kernel's audit records as the `file` transport appends them
    (hooks/scripts/lib/audit_emitter.py:299-311, 424-433), matched on audit_session_id,
    which is conductor-state.json's governance.audit_session_id. No chain: `unverified`."""
    result = SourceResult("conductor-kernel", str(path), integrity="unverified",
                          detail="the file transport writes plain JSON lines (no hash chain or signature)")
    if _missing(result, path):
        return result
    stamp = _Stamp(result)
    skipped = 0
    try:
        for n, rec in _jsonl(path):
            result.scanned += 1
            if not isinstance(rec, dict):
                skipped += 1
                continue
            payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            if not hit(ids, rec.get("audit_session_id"), payload.get("build_id"), payload.get("session_id")):
                continue
            etype = str(rec.get("event_type") or "")
            kind = ("refusal" if etype in _KERNEL_REFUSALS else "decision" if etype in _KERNEL_DECISIONS
                    else "phase" if etype == "phase_transition" else "session_end" if etype == "workflow_complete"
                    else "event")
            if etype == "phase_transition":
                summary = f"phase {payload.get('from_phase')} -> {payload.get('to_phase')} ({payload.get('phase_name')})"
            else:
                gate = payload.get("gate") or payload.get("gate_id")
                summary = etype + (f" {gate}" if gate else "") + (f": {_text(payload.get('reason'), redact, 120)}"
                                                                  if payload.get("reason") else "")
            attrs = {"event_type": etype, "severity": rec.get("severity"), "project": payload.get("project")}
            result.events.append(Event(
                ts=stamp(rec.get("timestamp")), source="conductor-kernel", source_seq=n, kind=kind,
                summary=clip(summary, SUMMARY_MAX), ref=f"line {n}", integrity="unverified",
                session_id=payload.get("session_id") if isinstance(payload.get("session_id"), str) else None,
                attrs=plain({k: v for k, v in attrs.items() if v is not None})))
    except OSError as exc:
        return _fail(result, f"cannot read: {exc}")
    if skipped:
        result.warnings.append(f"{skipped} line(s) are not JSON objects and were skipped")
    stamp.close()
    result.status = "ok"
    return result


# ── bulletproof-event-router: routing log rows ───────────────────────────────

_ROUTER_KINDS = {("session", "user_prompt"): "prompt", ("session", "start"): "session",
                 ("session", "end"): "session_end", ("agent", "dispatch"): "tool_call",
                 ("agent", "complete"): "tool_result", ("agent", "fail"): "tool_result",
                 ("governance", "gate_decision"): "verdict", ("session", "notification"): "message"}


def read_event_router(path: Path, ids: Ids, *, redact: bool = False) -> SourceResult:
    """Rows of the routing log as `GET /events` returns them ({"events": [...]}, or one
    row per line). Matched on correlation_id (the Claude Code session id, runtime/hook-
    dispatch.py:187) or payload.build_id. The log is pruned by retention: `unverified`."""
    result = SourceResult("event-router", str(path), integrity="unverified",
                          detail="the routing log has no hash chain and is pruned by retention")
    if _missing(result, path):
        return result
    rows: list[Any] = []
    try:
        if path.stat().st_size <= MAX_LINE and path.read_bytes().lstrip()[:1] == b"{":
            try:
                data = json.loads(path.read_bytes())
            except (ValueError, RecursionError):
                data = None
            if isinstance(data, dict) and isinstance(data.get("events"), list):
                rows = data["events"]
        if not rows:
            rows = [rec for _, rec in _jsonl(path)]
    except OSError as exc:
        return _fail(result, f"cannot read: {exc}")
    rows = [r for r in rows if isinstance(r, dict)]
    result.scanned = len(rows)
    rows.sort(key=lambda r: r.get("id") if isinstance(r.get("id"), int) else 0)
    stamp = _Stamp(result)
    for n, r in enumerate(rows, start=1):
        payload = r.get("payload_json") if "payload_json" in r else r.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (ValueError, RecursionError):
                payload = {}
        payload = payload if isinstance(payload, dict) else {}
        if not hit(ids, r.get("correlation_id"), payload.get("build_id"), payload.get("session_id")):
            continue
        category, etype = str(r.get("category") or ""), str(r.get("type") or "")
        kind = _ROUTER_KINDS.get((category, etype), "event")
        if kind == "prompt":
            summary = f"prompt ({payload.get('prompt_length')} chars)"
            preview = _text(payload.get("prompt_preview"), redact, 120)
            summary += f": {preview}" if preview else ""
        elif kind in ("tool_call", "tool_result"):
            summary = f"{payload.get('tool_name') or payload.get('agent') or 'tool'} {etype}"
        elif kind == "verdict":
            summary = f"{payload.get('gate', 'gate')} verdict {payload.get('local_verdict')}"
        else:
            summary = f"{category}.{etype}"
        sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else r.get("correlation_id")
        result.events.append(Event(
            ts=stamp(r.get("timestamp")), source="event-router", source_seq=n, kind=kind,
            summary=clip(summary, SUMMARY_MAX), ref=str(r.get("event_id") or r.get("id") or n),
            integrity="unverified", session_id=sid if isinstance(sid, str) else None,
            tool_use_id=payload.get("tool_use_id") if isinstance(payload.get("tool_use_id"), str) else None,
            attrs=plain({"category": category, "type": etype, "delivery_status": r.get("delivery_status")})))
    stamp.close()
    result.status = "ok"
    return result


# ── bulletproof-memory: guardrail proofs ─────────────────────────────────────


def read_memory(path: Path, ids: Ids, *, public: Ed25519PublicKey | None = None, head: str | None = None,
                redact: bool = False) -> SourceResult:
    """memory's guardrail-proofs.db (packages/mcp-server/src/guardrail-proofs.ts), read-only.

    The chain is checked over every proof, as the engine builds it (postProof):
    h1 = sha256(policy_version:operation_request), so the request shown and matched on is
    the one proven; h2 = sha256(h1:hook_log:decision:timestamp), prev_hash = sha256(previous h2), and,
    with the public key, the Ed25519 signature over h2's bytes. Proofs are matched on
    operation_request.build_id or .session_id. Pass `head` (the newest proof's h2, or a
    Merkle batch root's last proof) to detect proofs cut from the end."""
    result = SourceResult("memory", str(path))
    if _missing(result, path):
        return result
    try:
        con = _sqlite_ro(path)
        try:
            rows = [dict(r) for r in con.execute(
                "SELECT rowid AS n, id, operation_id, h1, h2, signature, policy_version, operation_request, "
                "hook_log, policy_decision, timestamp, prev_hash FROM guardrail_proofs ORDER BY rowid")]
        finally:
            con.close()
    except sqlite3.Error as exc:
        return _fail(result, f"cannot read: {exc}")
    result.scanned = len(rows)
    prev_h2, bad = None, None
    for i, r in enumerate(rows, start=1):
        h2 = hashlib.sha256(f"{r['h1']}:{r['hook_log']}:{r['policy_decision']}:{r['timestamp']}"
                            .encode("utf-8")).hexdigest()
        expected_prev = None if prev_h2 is None else hashlib.sha256(prev_h2.encode("utf-8")).hexdigest()
        if h2 != r["h2"]:
            bad = f"proof {i} ({r['id']}): h2 does not match its contents"
        elif r["prev_hash"] != expected_prev:
            bad = f"proof {i} ({r['id']}): prev_hash does not match the previous proof"
        elif hashlib.sha256(f"{r['policy_version']}:{r['operation_request']}".encode("utf-8")).hexdigest() \
                != r["h1"]:
            bad = f"proof {i} ({r['id']}): operation_request does not hash to its h1 (edited after the proof?)"
        elif (problem := _memory_fields(r)) is not None:
            bad = f"proof {i} ({r['id']}): {problem}"
        elif public is not None:
            try:
                public.verify(base64.b64decode(r["signature"], validate=True), bytes.fromhex(r["h2"]))
            except (binascii.Error, ValueError, TypeError, InvalidSignature):
                bad = f"proof {i} ({r['id']}): bad signature"
        if bad:
            break
        prev_h2 = r["h2"]
    if not bad and head is not None and prev_h2 != head:
        bad = f"the end: the newest proof's h2 is {prev_h2}, not the expected {head} (proofs cut from the end?)"
    if not bad and head is None:
        result.warnings.append("proofs cut from the end cannot be detected without the newest proof's h2 "
                               "(--memory-head)")
    if bad:
        result.integrity, result.detail = "failed", f"chain broken at {bad}"
    elif public is None:
        result.integrity, result.detail = "chained", "hash chain intact; signatures not checked (no public key given)"
    else:
        result.integrity, result.detail = "verified", "hash chain and every proof signature verified"
    stamp = _Stamp(result)
    for i, r in enumerate(rows, start=1):
        try:
            req = json.loads(r["operation_request"])
        except (ValueError, RecursionError, TypeError):
            req = {}
        req = req if isinstance(req, dict) else {}
        if not hit(ids, req.get("build_id"), req.get("session_id")):
            continue
        decision = str(r["policy_decision"])
        result.events.append(Event(
            ts=stamp(r["timestamp"]), source="memory", source_seq=i,
            kind="refusal" if decision == "DENY" else "decision",
            summary=clip(f"memory {req.get('tool_name', 'operation')} {decision}", SUMMARY_MAX), ref=str(r["id"]),
            integrity="failed" if bad else result.integrity,
            session_id=req.get("session_id") if isinstance(req.get("session_id"), str) else None,
            attrs=plain({"tool_name": req.get("tool_name"), "decision": decision,
                         "policy_version": r["policy_version"]})))
    stamp.close()
    result.status = "ok"
    return result


_MEMORY_DECISIONS = frozenset({"ALLOW", "DENY", "WARN"})


def _memory_fields(r: dict[str, Any]) -> str | None:
    """h1 and h2 hash fields joined by ":", so a ":" moved across a field boundary keeps every
    hash and signature intact. Each field must therefore be exactly what the engine writes:
    the request a JSON object (JSON.stringify of one; no other split of the hashed text is),
    the decision one of the engine's, the timestamp a time. Anything else fails the trail."""
    try:
        req = json.loads(r["operation_request"])
    except (ValueError, RecursionError, TypeError):
        req = None
    if not isinstance(req, dict):
        return "operation_request is not a JSON object (a field boundary moved?)"
    if r["policy_decision"] not in _MEMORY_DECISIONS:
        return f"policy_decision {str(r['policy_decision'])[:20]!r} is not one the engine writes"
    if normalize_ts(r["timestamp"]) is None:
        return "timestamp is not a time (a field boundary moved?)"
    return None


# ── Claude Code: session transcript ──────────────────────────────────────────

_HOOK_REFUSAL = re.compile(r"^(?:<tool_use_error>)?\s*(PreToolUse|PostToolUse|PermissionRequest):(\S+) hook error:\s*")
_USER_REFUSAL = "doesn't want to proceed with this tool use"
_PATH_KEYS = ("file_path", "path", "notebook_path")


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text" and isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif item.get("type") == "image":
                    parts.append("[image]")
        return "\n".join(parts)
    return ""


def _tool_input(name: str, value: Any, redact: bool) -> tuple[str, dict[str, Any]]:
    data = value if isinstance(value, dict) else {}
    attrs: dict[str, Any] = {"tool": name}
    try:
        attrs["input_sha256"] = hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False)
                                               .encode("utf-8", "replace")).hexdigest()
    except (TypeError, ValueError):
        pass
    bits = [name]
    if redact:
        return name, attrs
    paths = [str(data[k]) for k in _PATH_KEYS if isinstance(data.get(k), str)]
    if paths:
        attrs["paths"] = paths
        bits.append(", ".join(clip(p, 120) for p in paths))
    if isinstance(data.get("command"), str):
        bits.append(clip(data["command"], 140))
    elif isinstance(data.get("description"), str):
        bits.append(clip(data["description"], 140))
    elif isinstance(data.get("pattern"), str):
        bits.append(clip(data["pattern"], 80))
    elif isinstance(data.get("url"), str):
        bits.append(clip(data["url"], 120))
    return " ".join(bits), attrs


def read_transcript(path: Path, ids: Ids, *, redact: bool = False) -> SourceResult:
    """A Claude Code session transcript (JSON lines). Prompts, tool calls, tool results,
    hook refusals (a tool result starting "PreToolUse:<tool> hook error:", a Stop hook's
    hookErrors) and messages from other sessions. The format is Claude Code's own and is
    not a published contract, and the file carries no tamper evidence: `unverified`."""
    result = SourceResult("claude-code", str(path), integrity="unverified",
                          detail="transcript: Claude Code's own log, no hash chain or signature")
    if _missing(result, path):
        return result
    stamp = _Stamp(result)
    skipped = 0

    def add(n: int, o: dict[str, Any], kind: str, summary: str, ref: str, tool_use_id: str | None = None,
            attrs: dict[str, Any] | None = None) -> None:
        result.events.append(Event(
            ts=stamp(o.get("timestamp")), source="claude-code", source_seq=n, kind=kind,
            summary=clip(summary, SUMMARY_MAX), ref=ref, integrity="unverified", session_id=o.get("sessionId"),
            tool_use_id=tool_use_id, attrs=plain(attrs or {})))

    try:
        for n, o in _jsonl(path):
            result.scanned += 1
            if not isinstance(o, dict):
                skipped += 1
                continue
            if not hit(ids, o.get("sessionId")):
                continue
            otype, msg = o.get("type"), o.get("message")
            ref = str(o.get("uuid") or f"line {n}")
            if otype == "assistant" and isinstance(msg, dict) and isinstance(msg.get("content"), list):
                for item in msg["content"]:
                    if isinstance(item, dict) and item.get("type") == "tool_use":
                        name = str(item.get("name") or "tool")
                        summary, attrs = _tool_input(name, item.get("input"), redact)
                        add(n, o, "tool_call", summary, ref, item.get("id"), attrs)
            elif otype == "user" and isinstance(msg, dict):
                content = msg.get("content")
                results = [i for i in content if isinstance(i, dict) and i.get("type") == "tool_result"] \
                    if isinstance(content, list) else []
                for item in results:
                    text = _content_text(item.get("content"))
                    hook = _HOOK_REFUSAL.match(text)
                    if hook:
                        rest = text[hook.end():]
                        reason = _text(rest.split("\n", 1)[0], redact, 160)
                        add(n, o, "refusal", f"{hook.group(1)} hook refused {hook.group(2)}: {reason or ''}", ref,
                            item.get("tool_use_id"), {"hook": hook.group(1), "tool": hook.group(2)})
                    elif _USER_REFUSAL in text:
                        add(n, o, "refusal", "the person declined this tool use", ref, item.get("tool_use_id"),
                            {"by": "person"})
                    else:
                        error = bool(item.get("is_error"))
                        add(n, o, "tool_result", "error" if error else "ok", ref, item.get("tool_use_id"),
                            {"is_error": error, "chars": len(text)})
                if results:
                    continue
                origin = o.get("origin") if isinstance(o.get("origin"), dict) else None
                text = _content_text(content)
                if origin and origin.get("kind") not in (None, "human"):
                    add(n, o, "message", f"{origin.get('kind')} message: {_text(text, redact, 120) or ''}", ref,
                        attrs={"origin": origin.get("kind")})
                elif not o.get("isMeta") and text:
                    add(n, o, "prompt", _text(text, redact, 200) or "", ref,
                        attrs={"sha256": _sha256(text), "chars": len(text)})
            elif otype == "system":
                errors = o.get("hookErrors")
                if o.get("subtype") == "stop_hook_summary" and isinstance(errors, list) and errors:
                    first = errors[0] if isinstance(errors[0], str) else json.dumps(errors[0])
                    add(n, o, "refusal", f"Stop hook refused the stop: {_text(first.split(chr(10), 1)[0], redact, 160)}",
                        ref, attrs={"hook": "Stop", "count": len(errors)})
                elif o.get("subtype") == "compact_boundary":
                    add(n, o, "event", "context compacted", ref)
    except OSError as exc:
        return _fail(result, f"cannot read: {exc}")
    if skipped:
        result.warnings.append(f"{skipped} line(s) are not JSON objects and were skipped")
    stamp.close()
    result.status = "ok"
    return result
