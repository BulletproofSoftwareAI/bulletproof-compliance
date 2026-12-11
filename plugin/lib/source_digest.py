"""The source digest that pins what the plugin's `bpc` launcher may install.

The plugin is installed from the catalog as the `plugin/` directory alone, so the
launcher (`plugin/bin/bpc`) fetches the package source at the release tag named in
`plugin/bpc.lock`. It never installs the fetched tree itself: `--stage` copies the
files this digest covers, and nothing else, into an empty directory, hashing the
bytes it writes, and pip installs that copy only when the digest equals the one
pinned in the lock. Whatever else the tag holds (a `setup.py`, a `setup.cfg`,
a stray `.pyc`) never reaches pip.

The digest covers what the build reads: `pyproject.toml`, the dependency
constraints, the readme the package metadata names, the licence files, and every
file under `src/`. It is the sha256 of a manifest with one line per file,
"<sha256 of the file>  <path>\\n", sorted by path (the format of `sha256sum`).
A symbolic link anywhere in that set is refused. `__pycache__` and `*.egg-info`
directories and `.pyc` files, which a build or an import leaves in a working tree,
are not source and are never copied.

    python3 source_digest.py SOURCE_DIR                 # prints the digest; exit 1 if the tree is unusable
    python3 source_digest.py SOURCE_DIR --stage DEST    # also copies those files to DEST (new or empty)

Standard library only: it runs before anything is installed.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

FILES = ("pyproject.toml", "deploy/constraints.txt", "README.md", "LICENSE", "NOTICE")
TREES = ("src",)


class SourceError(ValueError):
    pass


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


def _read(path: Path) -> bytes:
    """A regular file's bytes, refusing a symbolic link swapped in after the listing."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def digest(root: Path, stage: Path | None = None) -> str:
    """The digest of the source at root; with stage, also write exactly those files there.

    The staged copy is made from the same bytes that are hashed, so what pip later reads
    from it is what the digest describes.
    """
    root = Path(root)
    if stage is not None:
        stage = Path(stage)
        if stage.exists() and (stage.is_symlink() or not stage.is_dir() or any(stage.iterdir())):
            raise SourceError(f"{stage} must be a new or empty directory")
    lines = []
    for rel in source_files(root):
        data = _read(root / rel)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
        if stage is not None:
            dest = stage / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with open(dest, "xb") as fh:
                fh.write(data)
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def main(argv: list[str]) -> int:
    args = argv[1:]
    stage = None
    if len(args) == 3 and args[1] == "--stage":
        stage = Path(args[2])
    elif len(args) != 1:
        print("usage: source_digest.py SOURCE_DIR [--stage DEST]", file=sys.stderr)
        return 2
    try:
        print(digest(Path(args[0]), stage))
    except (SourceError, OSError) as exc:
        print(f"source_digest: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
