"""Auditor bundles: everything needed to verify a ledger offline.

A bundle is a directory (or a .tar of one) laid out as:

    bundle.json              format, origin, export time, the ledger's anchor key
    records/<project>.jsonl  canonical records, one per line, in seq order
    checkpoints.jsonl        project and global checkpoints (signed notes)
    global_log.jsonl         entries of the global log the global checkpoints cover
    key_events.jsonl         key rotation and revocation statements (DSSE)
    blobs/<project>/<ref>    salt || payload, when payloads are included
    documents/<project>/<doc_type>/<doc_id>/<file>
                             issued document files (md, oscal.json, pdf, the
                             manifest envelope), when a docs_dir is given
    timestamps/global-<size>.tsr
                             the RFC 3161 token over the global checkpoint of
                             that size, when the exporter has one

The anchor key in bundle.json is a convenience. An auditor should pin the
anchor independently (from the witness repository or the deployment record)
and pass it to the verifier.

Document files are located from each `document.issued` record's attrs, which
the record hash covers, using the same layout bpc.docs.issue writes. Names
are checked before they touch the filesystem, so a record cannot point the
export outside docs_dir; loading never extracts anything, so a hostile bundle
has no path to traverse.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes
from .ledger import Ledger
from .signing import open_private_output
from .record import PROJECT_RE, matches
from .timefmt import utc_now

BUNDLE_FORMAT = "bpc.bundle.v1"
ISSUED_TYPE = "document.issued"  # mirrors bpc.docs.issue.ISSUED_TYPE; the core must not import bpc.docs
_TSR_NAME = re.compile(r"global-([1-9][0-9]{0,17})\.tsr")


class BundleError(ValueError):
    """The bundle is missing files or is not a bpc bundle."""


def _jsonl(items: list[Any]) -> bytes:
    return b"".join(canonical_bytes(i) + b"\n" for i in items)


def _safe_segment(name: object) -> bool:
    return (isinstance(name, str) and 0 < len(name) <= 255 and name not in (".", "..")
            and not any(c in name for c in "/\\\x00"))


def document_files(attrs: dict[str, Any]) -> tuple[str, str, dict[str, str]] | None:
    """(doc_type, doc_id, {output name: file name}) for a document.issued record, or None if its
    attrs cannot name safe paths. Mirrors bpc.docs.issue.output_path; "manifest" is the envelope."""
    doc_type, doc_id, outputs = attrs.get("doc_type"), attrs.get("doc_id"), attrs.get("outputs")
    stem = attrs.get("stem")
    if not stem:  # records from before attrs carried the stem were all PR documents
        try:
            stem = f"{attrs['subject']['repo'].replace('/', '_')}-pr{attrs['subject']['pr']}"
        except (KeyError, TypeError, AttributeError):
            return None
    if not isinstance(outputs, dict) or not isinstance(stem, str) or "manifest" in outputs:
        return None
    names = {name: f"{stem}.{name}" for name in outputs}
    names["manifest"] = f"{stem}.manifest.dsse.json"
    if not all(_safe_segment(s) for s in (doc_type, doc_id, *names.values())):
        return None
    return doc_type, doc_id, names


def export_bundle(
    ledger: Ledger,
    dest: Path | str,
    *,
    projects: list[str] | None = None,
    include_payloads: bool = True,
    checkpoint_first: bool = True,
    docs_dir: Path | str | None = None,
    timestamps: dict[int, bytes] | None = None,
) -> Path:
    """Write a bundle to `dest` (a directory, or a .tar file if dest ends in .tar).

    By default the ledger is checkpointed first, so every exported record is
    anchored. Records after the last checkpoint are not evidence an auditor can
    rely on: the verifier warns about them, and fails on them in strict mode.

    With docs_dir (the issuer's documents directory), every issued document's
    files are included, so the verifier can check them against their manifests.
    A file that is not there is left out; the verifier reports it as missing.

    timestamps maps a global checkpoint's size to its TSA token (bpcd keeps
    them in its store, not the ledger); the verifier checks each against the
    checkpoint's signed note.
    """
    dest = Path(dest)
    if checkpoint_first:
        ledger.checkpoint()
    meta = ledger.meta()
    chosen = sorted(projects) if projects is not None else ledger.projects()
    files: dict[str, bytes] = {}
    files["bundle.json"] = canonical_bytes({
        "format": BUNDLE_FORMAT,
        "origin": ledger.origin,
        "exported_at": utc_now(),
        "anchor": {"public_key": meta["anchor_public_key"], "not_before": meta["anchor_not_before"]},
        "projects": chosen,
        "payloads_included": include_payloads,
        "documents_included": docs_dir is not None,
    }) + b"\n"
    for p in chosen:
        recs = list(ledger.records(p))
        files[f"records/{p}.jsonl"] = _jsonl(recs)
        if include_payloads:
            for r in recs:
                if r["payload_ref"]:
                    blob = ledger.read_blob(p, r["payload_ref"])  # never through a link; None when erased
                    if blob is not None:
                        files[f"blobs/{p}/{r['payload_ref']}"] = blob
        if docs_dir is not None:
            for r in recs:
                located = document_files(r["attrs"]) if r["type"] == ISSUED_TYPE else None
                if located is None:
                    continue  # not a document, or unsafe names: the verifier reports the latter
                doc_type, doc_id, names = located
                for filename in names.values():
                    path = Path(docs_dir) / p / doc_type / doc_id / filename
                    if path.is_file() and not path.is_symlink():
                        files[f"documents/{p}/{doc_type}/{doc_id}/{filename}"] = path.read_bytes()
    # Checkpoints and the global log are exported whole: the global checkpoint
    # covers every project, so dropping entries would make it unverifiable.
    files["checkpoints.jsonl"] = _jsonl(ledger.checkpoints())
    files["global_log.jsonl"] = _jsonl(ledger.global_log())
    files["key_events.jsonl"] = _jsonl(ledger.key_events())
    for size, token in sorted((timestamps or {}).items()):
        files[f"timestamps/global-{int(size)}.tsr"] = token

    # The bundle holds payloads and documents: its files are 0600 and the directories it creates 0700, whatever
    # the umask (the operator shares it deliberately). The parents of `dest` are the operator's.
    if dest.suffix == ".tar":
        dest.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(open_private_output(dest), "wb") as fh, tarfile.open(fileobj=fh, mode="w") as tar:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o444
                tar.addfile(info, io.BytesIO(data))
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.mkdir(mode=0o700, exist_ok=True)
        for name, data in files.items():
            out = dest
            for part in Path(name).parent.parts:  # one level at a time, so each gets 0700 (mkdir(parents) would not)
                out = out / part
                out.mkdir(mode=0o700, exist_ok=True)
            with os.fdopen(open_private_output(dest / name), "wb") as fh:
                fh.write(data)
    return dest


@dataclass
class Bundle:
    """A loaded bundle. Line bytes are kept so the verifier can check canonical form."""

    meta: dict[str, Any]
    record_lines: dict[str, list[bytes]] = field(default_factory=dict)
    checkpoint_lines: list[bytes] = field(default_factory=list)
    global_lines: list[bytes] = field(default_factory=list)
    key_event_lines: list[bytes] = field(default_factory=list)
    blobs: dict[tuple[str, str], bytes] = field(default_factory=dict)
    documents: dict[tuple[str, str, str, str], bytes] = field(default_factory=dict)  # (project, type, id, file)
    timestamps: dict[int, bytes] = field(default_factory=dict)  # global checkpoint size -> TSA token


DEFAULT_MAX_BYTES = 4 * 1024**3


def load_bundle(path: Path | str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> Bundle:
    """Load a bundle into memory, refusing more than max_bytes in total.

    Tar bundles must be uncompressed ("r:"): a compressed archive's size is not
    known until it is inflated, which is how a 41 KB bundle reached 438 MB.
    Member sizes come from the tar headers and are checked before reading.
    """
    path = Path(path)
    files: dict[str, bytes] = {}
    total = 0

    def admit(size: int) -> None:
        nonlocal total
        total += size
        if total > max_bytes:
            raise BundleError(f"bundle exceeds the {max_bytes}-byte limit")

    if path.is_dir():
        for p in path.rglob("*"):
            if p.is_file() and not p.is_symlink():
                admit(p.stat().st_size)
                files[str(p.relative_to(path))] = p.read_bytes()
    elif path.is_file():
        try:
            with tarfile.open(path, "r:") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    admit(member.size)
                    # Never extract: read members into memory, so a hostile archive
                    # has no path traversal surface.
                    fh = tar.extractfile(member)
                    if fh is not None:
                        files[member.name] = fh.read(member.size)
        except tarfile.TarError as exc:
            raise BundleError(f"not an uncompressed tar bundle: {exc}") from exc
    else:
        raise BundleError(f"{path} does not exist")
    if "bundle.json" not in files:
        raise BundleError("not a bpc bundle: bundle.json is missing")
    try:
        meta = json.loads(files["bundle.json"])
    except (ValueError, RecursionError) as exc:
        raise BundleError("bundle.json is not valid JSON") from exc
    if not isinstance(meta, dict):
        raise BundleError("bundle.json must be a JSON object")
    if meta.get("format") != BUNDLE_FORMAT:
        raise BundleError(f"unsupported bundle format {meta.get('format')!r}")
    projects = meta.get("projects", [])
    if not isinstance(projects, list):
        raise BundleError("bundle.json projects must be a list")

    def lines(name: str) -> list[bytes]:
        data = files.get(name, b"")
        return [ln for ln in data.split(b"\n") if ln]

    b = Bundle(meta=meta)
    for p in projects:
        if not matches(PROJECT_RE, p):
            raise BundleError(f"invalid project id in bundle.json: {p!r}")
        b.record_lines[p] = lines(f"records/{p}.jsonl")
    b.checkpoint_lines = lines("checkpoints.jsonl")
    b.global_lines = lines("global_log.jsonl")
    b.key_event_lines = lines("key_events.jsonl")
    for name, data in files.items():
        parts = name.split("/")
        if len(parts) == 3 and parts[0] == "blobs":
            b.blobs[(parts[1], parts[2])] = data
        elif len(parts) == 5 and parts[0] == "documents":
            # Only ever a lookup key, never a filesystem path.
            b.documents[(parts[1], parts[2], parts[3], parts[4])] = data
        elif len(parts) == 2 and parts[0] == "timestamps" and (m := _TSR_NAME.fullmatch(parts[1])):
            b.timestamps[int(m.group(1))] = data
    return b
