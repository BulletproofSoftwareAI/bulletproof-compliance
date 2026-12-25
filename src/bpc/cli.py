"""bpc — the bulletproof-compliance command line."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from .controls.laws import LawError

try:  # a broken law file stops this command, by name; a law never silently goes missing
    from .controls import frameworks  # noqa: F401
except LawError as exc:
    raise SystemExit(f"bpc: {exc}") from None

from .buildreport import add_report_command
from .client.commands import add_commands
from .client.config import ClientConfigError
from .client.transport import TransportError
from .core.signing import b64url_decode
from .core.verify import verify_bundle
from .dossier import add_dossier_command
from .lawlist import add_laws_command


def _read_receipts(path: Path) -> list[dict]:
    """Signed receipts, one per line: bare DSSE envelopes, or the client's own receipts file, whose lines wrap
    each envelope as {"receipt": ..., "seq": ..., "hash": ..., "verified": ...}."""
    out = []
    for line in path.read_text().splitlines():
        if line.strip():
            item = json.loads(line)
            wrapped = isinstance(item, dict) and isinstance(item.get("receipt"), dict) and "payload" not in item
            out.append(item["receipt"] if wrapped else item)
    return out


def cmd_verify(args: argparse.Namespace) -> int:
    anchor = None
    if args.anchor:
        raw = Path(args.anchor).read_text().strip() if Path(args.anchor).is_file() else args.anchor
        try:
            anchor = b64url_decode(raw)
            if len(anchor) != 32:
                raise ValueError("wrong length")
        except ValueError:
            print("error: --anchor must be a base64url Ed25519 public key or a file holding one", file=sys.stderr)
            return 2
    witness = Path(args.witness).read_text() if args.witness else None
    receipts = _read_receipts(Path(args.receipts)) if args.receipts else None
    report = verify_bundle(
        args.bundle,
        anchor_public_key=anchor,
        trust_bundle_anchor=args.trust_bundle_anchor,
        witness_note=witness,
        receipts=receipts,
        strict=not args.allow_unanchored,
        allow_missing_payloads=args.allow_missing_payloads,
        allow_partial=args.allow_partial,
        tsa_roots=[Path(p) for p in args.tsa_root],
    )
    if args.json:
        print(json.dumps({
            "ok": report.ok,
            "errors": [vars(f) for f in report.errors],
            "warnings": [vars(f) for f in report.warnings],
            "stats": report.stats,
        }, indent=2))
    else:
        for f in report.errors:
            print(f"ERROR   {f}")
        for f in report.warnings:
            print(f"WARNING {f}")
        s = report.stats
        verdict = "VERIFIED" if report.ok else "FAILED"
        print(f"{verdict}: {s.get('records', 0)} records in {s.get('projects', 0)} projects, "
              f"{s.get('checkpoints', 0)} checkpoints, {s.get('receipts_checked', 0)} receipts checked, "
              f"{s.get('timestamps_checked', 0)} TSA tokens checked; "
              f"{len(report.errors)} errors, {len(report.warnings)} warnings")
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bpc", description="bulletproof-compliance client and verifier")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="verify an auditor bundle offline")
    v.add_argument("bundle", help="bundle directory or .tar file")
    v.add_argument("--anchor", help="pinned ledger anchor public key (base64url), or a file holding it")
    v.add_argument("--trust-bundle-anchor", action="store_true",
                   help="use the anchor key inside the bundle (weaker: not independently pinned)")
    v.add_argument("--witness", help="file holding the latest witnessed global checkpoint note")
    v.add_argument("--receipts", help="JSONL file of signed ingest receipts to check against the bundle")
    v.add_argument("--allow-unanchored", action="store_true",
                   help="only warn about records after the latest checkpoint (for checking a live ledger; "
                        "such records are not evidence)")
    v.add_argument("--allow-missing-payloads", action="store_true",
                   help="accept a bundle exported without payloads (payload integrity is then not checked)")
    v.add_argument("--allow-partial", action="store_true",
                   help="accept a bundle scoped to some projects (others in the global log are not checked)")
    v.add_argument("--tsa-root", action="append", default=[], metavar="PEM",
                   help="trusted TSA root certificate for the bundle's timestamp tokens (repeatable; "
                        "needs the [tsa] extra)")
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.set_defaults(func=cmd_verify)
    add_commands(sub)
    add_report_command(sub)
    add_dossier_command(sub)
    add_laws_command(sub)
    return parser


# An Ed25519 public key in unpadded base64url: 43 characters. One key in 64 starts with '-', which argparse
# would take for an option, so `--anchor KEY` failed with "expected one argument" for those keys.
_KEY_RE = re.compile(r"-[A-Za-z0-9_-]{42}")
_KEY_OPTIONS = frozenset({"--anchor"})


def _join_dash_keys(argv: list[str]) -> list[str]:
    """Rewrite `--anchor -KEY` as `--anchor=-KEY` when -KEY is a base64url key, so argparse reads it as the value."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] in _KEY_OPTIONS and i + 1 < len(argv) and _KEY_RE.fullmatch(argv[i + 1]):
            out.append(f"{argv[i]}={argv[i + 1]}")
            i += 2
            continue
        out.append(argv[i])
        i += 1
    return out


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(_join_dash_keys(sys.argv[1:] if argv is None else list(argv)))
    try:
        return args.func(args)
    except (ClientConfigError, TransportError, OSError) as exc:
        print(f"bpc: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
