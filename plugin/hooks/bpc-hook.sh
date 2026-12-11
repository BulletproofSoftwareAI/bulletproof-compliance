#!/bin/sh
# Forward a Claude Code hook event to `bpc-hook`. It never blocks or fails the agent: it always exits 0.
# It is not silent about recording nothing, though. At session start, when bpc is not installed yet, it
# starts the plugin's launcher (bin/bpc) in the background to install it, and tells the user (systemMessage)
# and the agent (additionalContext) so, with the reason the last attempt failed if one did.
# bpc-hook is found on PATH (a pip install) or in the environment the launcher installed
# (${XDG_DATA_HOME:-~/.local/share}/bulletproof-compliance/active).
event=${1:-}
data="${XDG_DATA_HOME:-${HOME:-/nonexistent}/.local/share}/bulletproof-compliance"

if command -v bpc-hook >/dev/null 2>&1; then
  bpc-hook "$event" || true
  exit 0
fi
if [ -x "$data/active/bin/bpc-hook" ]; then
  "$data/active/bin/bpc-hook" "$event" || true
  exit 0
fi
[ "$event" = "session-start" ] || exit 0

json_str() {
  printf '"%s"' "$(printf '%s' "$1" | LC_ALL=C tr '\n\r\t' '   ' | LC_ALL=C tr -d '\000-\037\177' \
    | LC_ALL=C sed 's/\\/\\\\/g; s/"/\\"/g')"
}

here=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd -P) || exit 0
launcher="$(dirname -- "$here")/bin/bpc"
log="$data/background-install.log"
last=""
if [ -f "$log" ]; then
  # Printable ASCII only: the log can hold any bytes, and the message must stay valid JSON.
  last=$(grep -a '^bpc: error: ' "$log" 2>/dev/null | tail -n 1 | LC_ALL=C tr -cd '\040-\176')
fi
started=no
running=no
for d in "$data"/*/.installing; do
  pid=$(cat -- "$d/pid" 2>/dev/null) || continue
  case $pid in '' | *[!0-9]*) continue ;; esac
  if kill -0 "$pid" 2>/dev/null; then running=yes; fi
done
if [ "$running" = yes ]; then
  last=""  # the running install owns the log; do not start another or truncate it
elif [ -x "$launcher" ] && mkdir -p "$data" 2>/dev/null; then
  # Started from the data directory, not the project: nothing in the project is on its way.
  (cd "$data" && BPC_LAUNCHER_INSTALL_ONLY=1 nohup "$launcher" </dev/null >"$log" 2>&1 &)
  started=yes
fi

msg="bulletproof-compliance: bpc is not installed, so this session is not recorded and \`bpc report\` cannot run yet."
if [ "$running" = yes ]; then
  msg="$msg An install is already running in the background; progress is in $log."
elif [ "$started" = yes ]; then
  msg="$msg Installing it in the background now (it needs Python 3.12 or newer and git); progress is in $log."
else
  msg="$msg It could not start installing itself: $launcher is missing or $data is not writable."
fi
if [ -n "$last" ]; then
  msg="$msg The last attempt failed: ${last#bpc: error: }"
fi
ctx="$msg If the user asks for a compliance report before the install finishes, say so; do not write a report by hand."
printf '{"systemMessage": %s, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": %s}}\n' \
  "$(json_str "$msg")" "$(json_str "$ctx")"
exit 0
