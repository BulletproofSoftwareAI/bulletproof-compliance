#!/bin/sh
# Forward a Claude Code hook event to `bpc hook`. Never fails the agent: if bpc is not
# installed, or anything goes wrong, the event is dropped and the hook exits 0.
if command -v bpc-hook >/dev/null 2>&1; then
  bpc-hook "$1" || true
elif command -v bpc >/dev/null 2>&1; then
  bpc hook "$1" || true
fi
exit 0
