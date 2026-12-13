"""bp-audit: the command line.

    bp-audit show ID [--session SID ...] [sources] [--discover] [--jsonl OUT] [--markdown OUT]
                     [--sign-key PEM] [--redact] [--json]
    bp-audit verify EXPORT.jsonl [--key PUBLIC_KEY]

`show` prints the Markdown report (or, with --json, the JSONL export) to stdout and
writes the files asked for. Exit codes: 0 every trail given was read and verified (or
keeps no chain); 1 a trail's chain or signatures failed, a trail given could not be
read, or `verify` found a problem; 2 a usage or input error; 3 nothing matched the ids.
A trail that is simply not installed (absent) never fails the run.
"""

from __future__ import annotations

import argparse
import glob
import os
import stat
import sys
from pathlib import Path

from ..core.signing import FileSigner, KeyringError
from . import chain, sources
from .keys import public_key, raw_public_key
from .model import AuditError, SourceResult, check_id, inert
from .timeline import Timeline, markdown, merge, verify_export

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_EMPTY = 0, 1, 2, 3

# (option, source name) in the order sources are listed in a report.
_SOURCE_OPTIONS = (
    ("compliance", "compliance"), ("broker", "authz-broker"), ("governance", "governance"),
    ("validation_gate", "validation-gate"), ("kernel", "conductor-kernel"), ("event_router", "event-router"),
    ("memory", "memory"), ("chain", "bp-chain"), ("transcript", "claude-code"),
)


def _claude_dir() -> Path:
    v = os.environ.get("CLAUDE_CONFIG_DIR")
    try:
        return Path(v).expanduser() if v else Path.home() / ".claude"
    except RuntimeError as exc:  # no home directory, or a ~user that does not exist
        raise AuditError(f"--discover cannot find the Claude Code directory ({exc}): name the trails instead") from None


def discover(ids: list[str]) -> dict[str, list[Path]]:
    """Where each tool keeps its trail by default on this machine, for the trails that have
    a fixed default. Services (compliance, broker, kernel's file sink, event router) are
    configured per install, so they are only read when given."""
    found: dict[str, list[Path]] = {}
    claude = _claude_dir()
    gov = os.environ.get("GOVERNANCE_AUDIT_DB")
    if gov:
        found["governance"] = [Path(gov)]
    elif os.environ.get("GOVERNANCE_DATA_DIR"):
        found["governance"] = [Path(os.environ["GOVERNANCE_DATA_DIR"]) / "audit.db"]
    else:
        candidates = [Path(p) for p in sorted(glob.glob(str(claude / "plugins" / "data" / "governance-*" / "audit.db")))]
        candidates.append(claude / "governance" / "audit.db")
        found["governance"] = [p for p in candidates if p.exists()][:1] or [candidates[-1]]
    if os.environ.get("VALIDATION_GATE_VERDICT_DIR"):
        found["validation_gate"] = [Path(os.environ["VALIDATION_GATE_VERDICT_DIR"]).expanduser()]
    else:
        state = os.environ.get("VALIDATION_GATE_STATE_DIR")
        found["validation_gate"] = [(Path(state).expanduser() if state else claude / "validation-gate") / "completion"]
    if os.environ.get("PROOF_DB_PATH"):
        found["memory"] = [Path(os.environ["PROOF_DB_PATH"])]
    elif os.environ.get("PROOF_STATE_DIR"):
        found["memory"] = [Path(os.environ["PROOF_STATE_DIR"]) / "guardrail-proofs.db"]
    transcripts: list[Path] = []
    for i in ids:
        transcripts += [Path(p) for p in sorted(glob.glob(str(claude / "projects" / "*" / f"{glob.escape(i)}.jsonl")))]
    found["transcript"] = transcripts
    return found


def _chain_heads(values: list[str]) -> dict[str, str]:
    heads: dict[str, str] = {}
    for value in values:
        name, sep, head = value.partition("=")
        if not sep or not name or not head:
            raise AuditError(f"--chain-head takes CHAIN=HASH, not {value!r}")
        heads[name] = head
    return heads


def _identity(path: Path) -> tuple[int, int] | None:
    """(device, inode): the same file under any spelling, case, hard link or symlink."""
    try:
        st = path.stat()
    except (OSError, RuntimeError):
        return None
    return st.st_dev, st.st_ino


def _real(path: Path) -> Path | None:
    try:
        return Path(os.path.realpath(path))
    except (OSError, RuntimeError):
        return None


def _refuse_outputs_on_trails(outputs: list[Path], trails: list[Path]) -> None:
    """An output never goes into a directory that holds a trail, or inside a trail directory.

    Compared by directory identity, as typed and as resolved, so no spelling, case, Unicode
    form, `..` or link reaches a trail or the side files a database keeps beside it (-wal,
    -shm, -journal: they live next to the real file, whatever path named it). The output
    itself must not be a symlink or an existing file with other hard links; `_write` also
    opens it with O_NOFOLLOW."""
    guarded: set[tuple[int, int]] = set()  # directories no output may be written into
    inside: set[tuple[int, int]] = set()   # trail directories no output may be under
    for trail in trails:
        for form in {trail, _real(trail) or trail}:
            if form.is_dir():
                inside.add(_identity(form) or (-1, -1))
            for d in (form.parent, _real(form.parent)):
                if d is not None and (i := _identity(d)) is not None:
                    guarded.add(i)
    for out in outputs:
        if out.is_symlink():
            raise AuditError(f"{out} is a symbolic link: refusing to write through it")
        real_dir = _real(out.parent if str(out.parent) else Path("."))
        if real_dir is None:
            raise AuditError(f"cannot resolve the directory of {out}")
        if _identity(real_dir) in guarded or any(_identity(d) in inside for d in (real_dir, *real_dir.parents)):
            raise AuditError(f"{out} is in a directory that holds a trail being read: write the export elsewhere")
        target = real_dir / out.name
        try:
            st = target.stat()
        except FileNotFoundError:
            continue
        except (OSError, RuntimeError) as exc:
            raise AuditError(f"cannot check {out}: {exc}") from None
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise AuditError(f"{out} is not a plain file with a single link: refusing to overwrite it")


def _write(path: Path, data: bytes) -> None:
    """Write an output without following a symlink planted at its name. A new file is
    readable by its owner only: an export can carry prompts and commands."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _say(text: str, *, err: bool = False) -> None:
    """Print one message with nothing in it a terminal would act on: messages can quote
    trail and export content."""
    print(inert(text), file=sys.stderr if err else sys.stdout)


def _read(option: str, path: Path, ids: frozenset[str], args: argparse.Namespace) -> SourceResult:
    redact = args.redact
    if option == "compliance":
        anchor = raw_public_key(args.compliance_anchor) if args.compliance_anchor else None
        witness = None
        if args.compliance_witness:
            wpath = Path(args.compliance_witness)
            if not wpath.is_file():
                raise AuditError(f"{wpath} is not a regular file")
            if wpath.stat().st_size > 64 * 1024:
                raise AuditError(f"{wpath} is too large to be a witness checkpoint")
            try:
                witness = wpath.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                raise AuditError(f"cannot read the witness checkpoint {wpath}: {exc}") from None
        return sources.read_compliance(path, ids, anchor=anchor, allow_partial=args.compliance_allow_partial,
                                       witness=witness, redact=redact)
    if option == "broker":
        return sources.read_broker(path, ids, public=public_key(args.broker_key) if args.broker_key else None,
                                   head=args.broker_head, redact=redact)
    if option == "chain":
        return chain.read_chain(path, ids, public=public_key(args.chain_key) if args.chain_key else None,
                                heads=_chain_heads(args.chain_head), redact=redact)
    if option == "memory":
        return sources.read_memory(path, ids, public=public_key(args.memory_key) if args.memory_key else None,
                                   head=args.memory_head, redact=redact)
    reader = {"governance": sources.read_governance, "validation_gate": sources.read_validation_gate,
              "kernel": sources.read_kernel, "event_router": sources.read_event_router,
              "transcript": sources.read_transcript}[option]
    return reader(path, ids, redact=redact)


def cmd_show(args: argparse.Namespace) -> int:
    try:
        ids = [check_id(args.id, "build id")] + [check_id(s, "session id") for s in args.session]
        id_set = frozenset(ids)
        given: dict[str, list[Path]] = {opt: [Path(p) for p in getattr(args, opt)] for opt, _ in _SOURCE_OPTIONS}
        named = {opt for opt, paths in given.items() if paths}  # on the command line, not discovered
        chains_read: set[str] = set()
        if args.discover:
            for opt, paths in discover(ids).items():
                if not given[opt]:
                    given[opt] = paths
        _refuse_outputs_on_trails([Path(p) for p in (args.jsonl, args.markdown) if p],
                                  [p for paths in given.values() for p in paths])
        results: list[SourceResult] = []
        for opt, name in _SOURCE_OPTIONS:
            if not given[opt]:
                results.append(SourceResult(name, None, status="absent", detail="not given" + (
                    "" if args.discover or opt not in ("governance", "validation_gate", "transcript")
                    else " (--discover looks in the default place)")))
                continue
            for path in given[opt]:
                if opt in named and not path.exists():  # asked for and gone is not the same as not installed
                    results.append(SourceResult(name, str(path), status="error",
                                                detail="not found, though it was given on the command line"))
                    continue
                try:
                    results.append(_read(opt, path, id_set, args))
                    if opt == "chain" and results[-1].status == "ok" and results[-1].scanned:
                        chains_read.add(results[-1].name)
                except AuditError:
                    raise
                except Exception as exc:  # noqa: BLE001 - one unreadable trail never hides the others
                    results.append(SourceResult(name, str(path), status="error",
                                                detail=f"could not be read: {type(exc).__name__}: {exc}"))
        # A head given for a chain that was never read (empty, fully elided, misnamed) fails;
        # it is never silently unused.
        for chain_name in sorted(set(_chain_heads(args.chain_head)) - chains_read):
            results.append(SourceResult(chain_name, None, status="error",
                                        detail=f"--chain-head was given for chain {chain_name!r}, but no export "
                                               "with rows of that chain was read (empty, fully elided or cut?)"))
        # Likewise a head or witness for a trail that was not read (deleted, never given): the
        # operator asked for an end check, so a missing trail cannot pass as merely absent.
        for option, value, name in (("--broker-head", args.broker_head, "authz-broker"),
                                    ("--memory-head", args.memory_head, "memory"),
                                    ("--compliance-witness", args.compliance_witness, "compliance")):
            if value and not any(r.name == name and r.status == "ok" for r in results):
                results.append(SourceResult(name, None, status="error",
                                            detail=f"{option} was given, but no {name} trail was read"))
        try:
            signer = FileSigner.load(args.sign_key) if args.sign_key else None
        except (KeyringError, OSError):
            raise
        except Exception as exc:  # noqa: BLE001 - e.g. an encrypted key: a usage error, not a traceback
            raise AuditError(f"cannot load the signing key: {type(exc).__name__}: {exc}") from None
    except (AuditError, KeyringError, OSError) as exc:
        _say(f"bp-audit: {exc}", err=True)
        return EXIT_USAGE

    try:
        timeline = Timeline(ids=ids, sources=results, events=merge(results), redacted=args.redact)
        lines = timeline.lines(signer)
        data = timeline.jsonl(signer) if (args.jsonl or args.json) else b""
        report = markdown(timeline, lines[-1])
    except Exception as exc:  # noqa: BLE001 - a trail's content must never crash the run
        _say(f"bp-audit: cannot build the timeline: {type(exc).__name__}: {inert(str(exc))}", err=True)
        return EXIT_FAILED
    try:
        if args.jsonl:
            _write(Path(args.jsonl), data)
        if args.markdown:
            _write(Path(args.markdown), report.encode("utf-8"))
    except OSError as exc:
        _say(f"bp-audit: cannot write the export: {exc}", err=True)
        return EXIT_USAGE
    if args.json:
        sys.stdout.buffer.write(data)
        sys.stdout.flush()
    else:
        sys.stdout.write(report)
    if timeline.failed_sources:
        _say(f"bp-audit: verification FAILED for: {', '.join(timeline.failed_sources)}", err=True)
        return EXIT_FAILED
    unreadable = [f"{s.name} ({s.location})" for s in results if s.status == "error"]
    if unreadable:
        _say(f"bp-audit: could not read, so could not verify: {', '.join(unreadable)}", err=True)
        return EXIT_FAILED
    if not timeline.events:
        _say(f"bp-audit: no entries matched {', '.join(ids)}", err=True)
        return EXIT_EMPTY
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        key = raw_public_key(args.key) if args.key is not None else None  # --key "" is an error, not no key
    except Exception as exc:  # noqa: BLE001 - any unusable key is a usage error, never a traceback
        _say(f"bp-audit: {exc}", err=True)
        return EXIT_USAGE
    report = verify_export(Path(args.export), key)
    for e in report.errors:
        _say(f"ERROR   {e}")
    for n in report.notes:
        _say(f"NOTE    {n}")
    signed = {True: "signed checkpoint verified", False: "signature not checked", None: "not signed"}[report.signed]
    # Without a verified signature the export is only self-consistent: anyone can re-seal an edited copy.
    verdict = "FAILED" if not report.ok else "VERIFIED" if report.signed else "CONSISTENT (unsigned or no key)"
    _say(f"{verdict}: {report.count} entries; {signed}; {len(report.errors)} errors")
    return EXIT_OK if report.ok else EXIT_FAILED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bp-audit", description="one ordered, verifiable timeline of a build, from every audit trail present")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("show", help="merge the trails for one build into a timeline")
    s.add_argument("id", help="the build id: a conductor run's audit_session_id, a Claude Code session id, "
                              "or the build_id the tools stamped")
    s.add_argument("--session", action="append", default=[], metavar="SID",
                   help="also include this Claude Code session (repeatable)")
    s.add_argument("--compliance", action="append", default=[], metavar="BUNDLE",
                   help="a bpc auditor bundle, directory or .tar (bpcd export)")
    s.add_argument("--compliance-anchor", metavar="KEY", help="the ledger's pinned anchor public key, or a file")
    s.add_argument("--compliance-witness", metavar="FILE",
                   help="a witness checkpoint of the ledger's global log: catches a history cut short and re-signed")
    s.add_argument("--compliance-allow-partial", action="store_true",
                   help="accept a bundle that leaves out projects on purpose (otherwise it fails)")
    s.add_argument("--broker", action="append", default=[], metavar="JSONL", help="an `aab export` file")
    s.add_argument("--broker-key", metavar="KEY", help="the broker node's did:key (or a PEM file)")
    s.add_argument("--broker-head", metavar="HASH",
                   help="the ledger head (sha256:...) the export must end at, from aab verify-ledger")
    s.add_argument("--governance", action="append", default=[], metavar="DB", help="governance audit.db")
    s.add_argument("--validation-gate", dest="validation_gate", action="append", default=[], metavar="DIR",
                   help="the completion gate's verdict directory")
    s.add_argument("--kernel", action="append", default=[], metavar="JSONL",
                   help="the conductor kernel's audit file (file transport)")
    s.add_argument("--event-router", dest="event_router", action="append", default=[], metavar="FILE",
                   help="GET /events?correlation_id=ID output, or rows as JSON lines")
    s.add_argument("--memory", action="append", default=[], metavar="DB", help="memory's guardrail-proofs.db")
    s.add_argument("--memory-key", metavar="PEM", help="memory's ed25519-public.pem")
    s.add_argument("--memory-head", metavar="H2", help="the newest proof's h2 the database must end at")
    s.add_argument("--chain", action="append", default=[], metavar="JSONL",
                   help="a bp-chain v1 export (rows, then checkpoints) from any tool")
    s.add_argument("--chain-key", metavar="KEY", help="public key that signs the chains' checkpoints")
    s.add_argument("--chain-head", action="append", default=[], metavar="CHAIN=HASH",
                   help="the newest row's hash a chain's export must end at (repeatable, one per chain)")
    s.add_argument("--transcript", action="append", default=[], metavar="JSONL",
                   help="a Claude Code session transcript")
    s.add_argument("--discover", action="store_true",
                   help="also read governance, the validation gate, memory and transcripts from their default places")
    s.add_argument("--redact", action="store_true", help="replace prompts, commands and reasons with their SHA-256")
    s.add_argument("--jsonl", metavar="OUT", help="write the hash-chained JSONL export here")
    s.add_argument("--markdown", metavar="OUT", help="write the Markdown report here")
    s.add_argument("--sign-key", metavar="PEM",
                   help="Ed25519 private key (PKCS#8 PEM, mode 0600) to sign the export's checkpoint")
    s.add_argument("--json", action="store_true", help="print the JSONL export instead of the report")
    s.set_defaults(func=cmd_show)
    v = sub.add_parser("verify", help="check an export's chain, Merkle root and signed checkpoint")
    v.add_argument("export", help="a bp-audit JSONL export")
    v.add_argument("--key", help="the signer's public key (base64url, did:key or PEM), or a file holding it")
    v.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # A terminal that is not UTF-8 shows "?" for what it cannot encode, never a traceback.
    for stream in (sys.stdout, sys.stderr):
        if callable(getattr(stream, "reconfigure", None)):
            stream.reconfigure(errors="replace")
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
