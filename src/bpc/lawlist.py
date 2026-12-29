"""bpc laws: what a build requirement can cite, and whether what a build cites exists.

    bpc laws                       the installed laws
    bpc laws gdpr-2016-679         its entries, each with what supports it and what evidence cannot show
    bpc laws --check --path DIR    every `legal_refs` value of DIR's design rules and requirements names an entry

The check says that an entry exists, never that it fits the requirement: that takes a reader.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .buildreport import BRD_FILE, EXIT_NO_EVIDENCE, BuildEvidenceError, _read_bytes, listed
from .controls.laws import LawError, check_refs, installed

DESIGN_FILE = ".conductor/design.json"


def _items(project: Path, name: str, key: str) -> list[dict[str, Any]] | None:
    """The file's list of rules or requirements; None when there is no file. ValueError when it is no such list."""
    raw = _read_bytes(project, name)
    if raw is None:
        try:
            (project / name).lstat()
        except FileNotFoundError:
            return None
        raise ValueError("is not a regular file")
    try:
        data = json.loads(raw)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    items = data.get(key) if isinstance(data, dict) else data
    if key == "requirements" and isinstance(data, dict):
        items = listed(items)
    if not isinstance(items, list):
        raise ValueError(f"has no list of {key}")
    return [i for i in items if isinstance(i, dict)]


def _check(project: Path) -> int:
    counted, found = 0, False
    for name, key in ((DESIGN_FILE, "rules"), (BRD_FILE, "requirements")):
        try:
            items = _items(project, name, key)
            if items is None:
                continue
            found = True
            check_refs(items, installed().values())
        except (ValueError, OSError) as exc:  # LawError is a ValueError
            why = str(exc) if isinstance(exc, LawError) or not isinstance(exc, OSError) else type(exc).__name__
            print(f"bpc: {name}: {why}", file=sys.stderr)
            return 1
        except BuildEvidenceError as exc:  # a link or a file over the size limit; it names the file
            print(f"bpc: {exc}", file=sys.stderr)
            return 1
        counted += sum(len(i.get("legal_refs", [])) for i in items)
    if not found:
        print(f"bpc: {project} has neither {DESIGN_FILE} nor {BRD_FILE}, so there is nothing to check", file=sys.stderr)
        return EXIT_NO_EVIDENCE
    print(f"{counted} references, each names an entry. Whether it fits its rule is not checked.")
    return 0


def cmd_laws(args: argparse.Namespace) -> int:
    if args.check:
        if args.law:
            print("bpc: --check reads the references of a build; leave the law out", file=sys.stderr)
            return 2
        return _check(Path(args.path))
    if not args.law:
        for law in installed().values():
            print(f"{law.id}  {law.title}, {len(law.entries)} entries")
        return 0
    law = installed().get(args.law)
    if law is None:
        print(f"bpc: unknown law {args.law}; choose from {', '.join(installed())}", file=sys.stderr)
        return 2
    print(f"{law.title}. Text: {law.text_version}, {law.source}")
    for e in law.entries:
        print(f"\n{law.id}:{e.id}  {e.title}\n  {e.text}\n  Supported by: {e.evidence}\n  Evidence cannot show: {e.limits}")
    return 0


def add_laws_command(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("laws", help="the laws a build requirement can cite in legal_refs, and a check of what it cites")
    p.add_argument("law", nargs="?", help="show this law's entries, e.g. gdpr-2016-679; default: list the laws")
    p.add_argument("--check", action="store_true",
                   help="exit 1 when a design rule or a requirement in --path cites an entry that does not exist")
    p.add_argument("--path", default=".", help="project directory for --check (default: here)")
    p.set_defaults(func=cmd_laws)
