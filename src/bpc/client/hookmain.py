"""`bpc-hook <event>`: the Claude Code hook entry point, kept to the bare minimum of imports.

Claude Code starts a fresh process for every tool call, so this must not pull in
the verifier, `cryptography` or the CLI: it reads stdin, appends to the spool,
and exits 0.
"""

import sys

from .hooks import run


def main() -> None:
    event = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit(run(event, sys.stdin.read()))


if __name__ == "__main__":
    main()
