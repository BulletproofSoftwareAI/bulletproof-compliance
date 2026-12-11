"""The source digest that pins what the plugin's `bpc` launcher may install.

The plugin is installed from the catalog as the `plugin/` directory alone, so the
launcher (`plugin/bin/bpc`) fetches the package source at the release tag named in
`plugin/bpc.lock` and installs it only when this digest of the fetched tree equals
the digest pinned there. The digest covers everything that decides what gets
installed and run: `pyproject.toml`, the dependency constraints and every file
under `src/`. It is the sha256 of a manifest with one line per file,
"<sha256 of the file>  <path>\\n", sorted by path (the format of `sha256sum`).
A symbolic link anywhere in that set is refused, so the digest always describes
the bytes pip will read. `__pycache__` and `*.egg-info` directories, which a
build or an import leaves in a working tree, are not part of the source.

    python3 source_digest.py SOURCE_DIR    # prints the digest; exit 1 if the tree is unusable

Standard library only: it runs before anything is installed.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

FILES = ("pyproject.toml", "deploy/constraints.txt")
TREES = ("src",)


class SourceError(ValueError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def _skipped(name: str) -> bool:
    return name == "__pycache__" or name.endswith(".egg-info")


def source_files(root: Path) -> list[str]:
    """Every file the digest covers, as sorted POSIX paths relative to root."""
    out: list[str] = []
    for rel in FILES:
        p = root / rel
        if p.is_symlink() or not p.is_file():
            raise SourceError(f"{rel} is missing or not a regular file")
        out.append(rel)
    for tree in TREES:
        base = root / tree
        if base.is_symlink() or not base.is_dir():
            raise SourceError(f"{tree}/ is missing or not a directory")
        for dirpath, dirnames, filenames in os.walk(base):
            here = Path(dirpath)
            for d in list(dirnames):
                if _skipped(d):
                    dirnames.remove(d)
                elif (here / d).is_symlink():
                    raise SourceError(f"{(here / d).relative_to(root).as_posix()} is a symbolic link")
            for f in filenames:
                p = here / f
                rel = p.relative_to(root).as_posix()
                if p.is_symlink() or not p.is_file():
                    raise SourceError(f"{rel} is a symbolic link or not a regular file")
                if not f.endswith((".pyc", ".pyo")):
                    out.append(rel)
    return sorted(out)


def digest(root: Path) -> str:
    root = Path(root)
    manifest = "".join(f"{_sha256(root / rel)}  {rel}\n" for rel in source_files(root))
    return hashlib.sha256(manifest.encode("utf-8")).hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: source_digest.py SOURCE_DIR", file=sys.stderr)
        return 2
    try:
        print(digest(Path(argv[1])))
    except (SourceError, OSError) as exc:
        print(f"source_digest: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
