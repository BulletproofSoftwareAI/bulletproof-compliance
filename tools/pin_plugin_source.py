#!/usr/bin/env python3
"""Keep plugin/bpc.lock in step with this tree: the release tag and the source digest the launcher checks.

    python3 tools/pin_plugin_source.py --check    # exit 1 when the lock is out of date (CI runs this as a test)
    python3 tools/pin_plugin_source.py --write    # rewrite the lock from pyproject.toml's version and src/

Run --write in any pull request that changes src/, pyproject.toml or deploy/constraints.txt, and when the
version is bumped for a release, so the tag's own plugin/bpc.lock pins the tag's own source.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "plugin" / "bpc.lock"
REPOSITORY = "https://github.com/BulletproofSoftwareAI/bulletproof-compliance.git"
HEADER = ("# The bulletproof-compliance source that plugin/bin/bpc installs on first use: the release tag, and the\n"
          "# sha256 of its source (plugin/lib/source_digest.py). The launcher refuses a tag whose source differs.\n"
          "# Written by tools/pin_plugin_source.py --write; do not edit by hand.\n")


def _digest_module():
    spec = importlib.util.spec_from_file_location("source_digest", ROOT / "plugin" / "lib" / "source_digest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def version() -> str:
    m = re.search(r'(?m)^version = "([^"]+)"$', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    if not m:
        raise SystemExit("pin_plugin_source: no version in pyproject.toml")
    return m.group(1)


def expected() -> str:
    return (HEADER + f"repository {REPOSITORY}\n" + f"tag v{version()}\n"
            + f"source-sha256 {_digest_module().digest(ROOT)}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    want = expected()
    if args.write:
        LOCK.write_text(want, encoding="utf-8")
        print(f"wrote {LOCK.relative_to(ROOT)}")
        return 0
    have = LOCK.read_text(encoding="utf-8") if LOCK.is_file() else ""
    if have != want:
        print("plugin/bpc.lock is out of date with this tree; run: python3 tools/pin_plugin_source.py --write",
              file=sys.stderr)
        return 1
    print("plugin/bpc.lock matches this tree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
