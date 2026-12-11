"""Merge the sources into one timeline, and export it tamper-evidently.

Order. Entries are sorted by (time, kind rank, source, position in the source). Time
is UTC to the microsecond; the kind rank only breaks exact ties (a prompt before the
decisions it leads to, a decision before the call it allows, a call before its
result). Every entry keeps its source and its position there, so the source's own
order, which its chain fixes, is always recoverable; a source whose own order
disagrees with its timestamps is reported as a warning.

Export. The JSONL export is one header line, one line per entry and one trailer
line. Each line is canonical JSON (RFC 8785, bpc.core.canonical) with `prev_hash`
and `hash` = SHA-256 over a domain tag and the line without `hash`, so the lines
form a chain starting at the header. The trailer gives the count, the head hash and
the RFC 6962 Merkle root of the entry hashes, and, when a signing key is given, a
C2SP signed checkpoint over that root: the same note format and signing code the
ledger uses for its own checkpoints (bpc.core.note). `verify_export` checks all of it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.canonical import CanonicalError, canonical_bytes
from ..core.merkle import leaf_hash, root_hash
from ..core.note import Checkpoint, NoteError, open_checkpoint, sign_checkpoint
from ..core.signing import Keyring, Signer
from ..core.timefmt import utc_now
from .model import INTEGRITY, Event, SourceResult, inert, safe_text

FORMAT = "bp-audit.v1"
NOTE_NAME = "bp-audit"
_DOMAIN = b"bp-audit.line.v1\x00"
EPOCH = "1970-01-01T00:00:00.000000Z"
MAX_EXPORT = 512 * 1024 * 1024


def merge(results: Iterable[SourceResult]) -> list[Event]:
    events = [e for r in results if r.status == "ok" for e in r.events]
    return sorted(events, key=Event.sort_key)


def line_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + canonical_bytes(body)).hexdigest()


def _sealed(body: dict[str, Any], prev: str | None) -> dict[str, Any]:
    body = dict(body)
    if prev is not None:
        body["prev_hash"] = prev
    body["hash"] = line_hash(body)
    return body


@dataclass
class Timeline:
    ids: list[str]
    sources: list[SourceResult]
    events: list[Event]
    generated_at: str = field(default_factory=utc_now)
    redacted: bool = False

    @property
    def integrity(self) -> str:
        """The weakest integrity of any entry (verified when there are none)."""
        worst = 0
        for e in self.events:
            worst = max(worst, INTEGRITY.index(e.integrity))
        return INTEGRITY[worst]

    @property
    def failed_sources(self) -> list[str]:
        return [s.name for s in self.sources if s.status == "ok" and s.integrity == "failed"]

    def lines(self, signer: Signer | None = None) -> list[dict[str, Any]]:
        header = _sealed({
            "_type": "header", "format": FORMAT, "ids": self.ids, "generated_at": self.generated_at,
            "redacted": self.redacted, "sources": [s.summary() for s in self.sources],
            "integrity": self.integrity if self.events else None,
        }, None)
        out, prev = [header], header["hash"]
        for n, event in enumerate(self.events, start=1):
            line = _sealed({"_type": "event", "n": n, **event.body()}, prev)
            out.append(line)
            prev = line["hash"]
        root = root_hash([leaf_hash(bytes.fromhex(line["hash"])) for line in out[1:]]).hex()
        checkpoint = None
        if signer is not None:
            cp = Checkpoint(origin=f"{NOTE_NAME}/{self.ids[0]}", size=len(self.events), root=bytes.fromhex(root),
                            extensions=[f"time {self.generated_at}", f"head {prev}"])
            checkpoint = sign_checkpoint(cp, signer, name=NOTE_NAME)
        out.append(_sealed({"_type": "trailer", "count": len(self.events), "head": prev, "merkle_root": root,
                            "checkpoint": checkpoint}, prev))
        return out

    def jsonl(self, signer: Signer | None = None) -> bytes:
        return b"".join(canonical_bytes(line) + b"\n" for line in self.lines(signer))


# ── verification of an export ────────────────────────────────────────────────


@dataclass
class ExportReport:
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    count: int = 0
    signed: bool | None = None  # True: checkpoint verified; False: present, not checked; None: none

    @property
    def ok(self) -> bool:
        return not self.errors


_TRAILER_FIELDS = frozenset({"_type", "count", "head", "merkle_root", "checkpoint", "prev_hash", "hash"})


def verify_export(path: Path, public_key: bytes | None = None) -> ExportReport:
    """Check an export's chain, Merkle root and (with the key) its signed checkpoint.

    Given a key, the export must carry a checkpoint that key signed: an export whose
    checkpoint was stripped (and lines re-sealed) is refused, never passed as unsigned.
    An intact export that records a failed or unreadable trail also fails, as `show`
    did when it wrote it: the export is genuine, but the build's audit did not verify.
    Never raises: any malformed input is an error in the report."""
    report = ExportReport()
    try:
        _verify_export(path, public_key, report)
    except Exception as exc:  # noqa: BLE001 - fail closed on anything unforeseen
        report.errors.append(f"malformed export: {type(exc).__name__}: {exc}")
    return report


def _verify_export(path: Path, public_key: bytes | None, report: ExportReport) -> ExportReport:
    try:
        if not path.is_file():
            report.errors.append(f"{path} is not a regular file")
            return report
        if path.stat().st_size > MAX_EXPORT:
            report.errors.append(f"export is larger than {MAX_EXPORT} bytes")
            return report
        raw = path.read_bytes()
    except OSError as exc:
        report.errors.append(f"cannot read: {exc}")
        return report
    if not raw.endswith(b"\n"):
        report.errors.append("export does not end with a newline (truncated?)")
        return report
    lines: list[dict[str, Any]] = []
    for i, text in enumerate(raw[:-1].split(b"\n"), start=1):
        try:
            value = json.loads(text)
            if not isinstance(value, dict):
                raise ValueError("not an object")
            if canonical_bytes(value) != text:
                report.errors.append(f"line {i} is not in canonical form")
        except (ValueError, RecursionError, CanonicalError) as exc:
            report.errors.append(f"line {i} is not valid: {exc}")
            return report
        lines.append(value)
    if len(lines) < 2 or lines[0].get("_type") != "header" or lines[-1].get("_type") != "trailer":
        report.errors.append("an export is a header line, entry lines and a trailer line")
        return report
    if lines[0].get("format") != FORMAT:
        report.errors.append(f"unsupported format {lines[0].get('format')!r}")
        return report
    ids = lines[0].get("ids")
    if not (isinstance(ids, list) and ids and all(isinstance(i, str) for i in ids)):
        report.errors.append("the header's ids must be a non-empty list of strings")
        return report
    if not all(isinstance(line.get("hash"), str) for line in lines):
        report.errors.append("every line must carry its hash")
        return report
    prev: str | None = None
    for i, line in enumerate(lines, start=1):
        body = {k: v for k, v in line.items() if k != "hash"}
        if i > 1 and line.get("prev_hash") != prev:
            report.errors.append(f"line {i}: prev_hash does not match line {i - 1} (removed, inserted or reordered)")
        if i == 1 and "prev_hash" in line:
            report.errors.append("the header must not have a prev_hash")
        if line_hash(body) != line.get("hash"):
            report.errors.append(f"line {i}: content does not match its hash (edited)")
        if 1 < i < len(lines) and (line.get("_type") != "event" or line.get("n") != i - 1):
            report.errors.append(f"line {i}: expected entry {i - 1}")
        prev = line.get("hash")
    entries, trailer = lines[1:-1], lines[-1]
    report.count = len(entries)
    # The signed checkpoint covers the entries, not the trailer, so the trailer may hold
    # exactly the fields the format defines: anything else could be added and re-sealed.
    extra = sorted(set(trailer) - _TRAILER_FIELDS)
    if extra:
        report.errors.append(f"the trailer carries fields the format does not define: {', '.join(map(str, extra))}")
    if type(trailer.get("count")) is not int or trailer.get("count") != len(entries):  # true == 1 in Python
        report.errors.append(f"trailer count {trailer.get('count')} but {len(entries)} entries")
    if trailer.get("head") != (entries[-1]["hash"] if entries else lines[0]["hash"]):
        report.errors.append("trailer head is not the last entry's hash")
    try:
        root = root_hash([leaf_hash(bytes.fromhex(str(e.get("hash")))) for e in entries]).hex()
    except ValueError:
        report.errors.append("an entry hash is not hex")
        return report
    if trailer.get("merkle_root") != root:
        report.errors.append("trailer merkle_root does not match the entries")
    sources = lines[0].get("sources")
    if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
        report.errors.append("the header's sources must be a list of objects")
        return report
    for s in sources:
        if s.get("status") == "error":
            report.errors.append(f"the export records trail {s.get('name')!r} as unreadable, so it was not verified")
        elif s.get("integrity") == "failed":
            report.errors.append(f"the export records trail {s.get('name')!r} as FAILED verification")
    failed = sum(1 for e in entries if e.get("integrity") == "failed")
    if failed:
        report.errors.append(f"{failed} entr{'y is' if failed == 1 else 'ies are'} labelled failed")
    note = trailer.get("checkpoint")
    if note is None and public_key is not None:
        report.errors.append("a key was given but the export carries no signed checkpoint (stripped?)")
    elif note is None:
        report.notes.append("not signed: no checkpoint in the trailer")
    elif public_key is None:
        report.signed = False
        report.notes.append("signed checkpoint present but not checked: pass the signer's public key")
    else:
        ring = Keyring()
        ring.add_anchor(public_key, not_before=EPOCH)
        try:
            cp = open_checkpoint(str(note), ring, name=NOTE_NAME)
        except NoteError as exc:
            report.errors.append(f"checkpoint: {exc}")
        else:
            if cp.origin != f"{NOTE_NAME}/{ids[0]}" or cp.size != len(entries) or cp.root.hex() != root:
                report.errors.append("checkpoint does not cover these entries (origin, size or root differs)")
            elif f"head {trailer.get('head')}" not in cp.extensions:
                report.errors.append("checkpoint names a different head")
            elif str(note)[str(note).find("\n\n") + 2:].count("\n") != 1:
                # A signed note ignores signature lines it cannot check, so lines could be added
                # (an "approved by" from a key nobody holds) and the note would still open.
                # An export's checkpoint carries exactly one: the signer's.
                report.errors.append("checkpoint carries signature lines besides the export signer's")
            elif not _canonical_signature_line(str(note)):
                # Base64 decoding ignores a final character's unused bits, so up to four spellings
                # of one signature verify. Only the one the signer wrote is accepted, so a verified
                # export has exactly one byte form.
                report.errors.append("checkpoint signature is not in canonical base64")
            else:
                report.signed = True
    return report


def _canonical_signature_line(note: str) -> bool:
    line = note[note.find("\n\n") + 2:].rstrip("\n")
    encoded = line.rsplit(" ", 1)[-1]
    try:
        return base64.b64encode(base64.b64decode(encoded, validate=True)).decode("ascii") == encoded
    except (ValueError, binascii.Error):
        return False


# ── Markdown report ──────────────────────────────────────────────────────────


def _cell(value: Any) -> str:
    """Free text as one inline code span: links, images, emphasis and HTML in it do not render.
    A backtick becomes ' (it would end the span); a pipe is escaped, which GFM tables honour
    inside code spans too."""
    text = inert(" ".join(safe_text(value).split()))
    if not text:
        return ""
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def markdown(timeline: Timeline, trailer: dict[str, Any] | None = None) -> str:
    out = [f"# Build audit: {', '.join(timeline.ids)}", "",
           f"- Generated: {timeline.generated_at}",
           f"- Entries: {len(timeline.events)}",
           f"- Weakest integrity: {timeline.integrity if timeline.events else 'none (no entries)'}"]
    if timeline.redacted:
        out.append("- Redacted: free text is replaced by its SHA-256")
    if trailer:
        out.append(f"- Export head: `{trailer['head']}`; Merkle root: `{trailer['merkle_root']}`; "
                   f"{'signed checkpoint included' if trailer.get('checkpoint') else 'not signed'}")
    out += ["", "## Sources", "", "| Source | Status | Integrity | Matched / read | Detail |", "|---|---|---|---|---|"]
    for s in timeline.sources:
        out.append(f"| {s.name} | {s.status} | {s.integrity if s.status == 'ok' else '-'} | "
                   f"{len(s.events)} / {s.scanned} | {_cell(s.detail)} |")
    warnings = [(s.name, w) for s in timeline.sources for w in s.warnings]
    if warnings:
        out += ["", "## Warnings", ""] + [f"- {name}: {_cell(w)}" for name, w in warnings]
    out += ["", "## Timeline", ""]
    if not timeline.events:
        out.append("No entries matched.")
    else:
        out += ["| # | Time (UTC) | Source | Kind | What | Session | Tool use | Integrity |",
                "|---|---|---|---|---|---|---|---|"]
        for n, e in enumerate(timeline.events, start=1):
            out.append(f"| {n} | {e.ts} | {e.source} | {e.kind} | {_cell(e.summary)} | "
                       f"{_cell((e.session_id or '')[:12])} | {_cell(e.tool_use_id)} | {e.integrity} |")
    return inert_report("\n".join(out)) + "\n"


def inert_report(text: str) -> str:
    """The report with every control character except newline made inert (defence in depth:
    every free-text cell is already clipped)."""
    return "\n".join(inert(safe_text(line)) for line in text.split("\n"))
