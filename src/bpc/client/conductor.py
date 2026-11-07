"""Read a conductor project's contract files into one declared evidence record.

The conductor keeps `conductor-state.json` (tier, current phase) and
`BRD-tracker.json` (requirements and their statuses) in the project root. This
summarises both without dropping anything: every requirement is kept with its
raw status, and the statuses are also counted in a few states. A status this
module does not recognise counts as `other`, never as done. The record is
declared evidence, a hint for people reading the ledger, not proof.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

STATE_FILE = "conductor-state.json"
BRD_FILE = "BRD-tracker.json"
MAX_FILE_BYTES = 5 * 1024 * 1024

# raw BRD statuses a conductor tracker can hold, grouped; matched case-insensitively on the leading word
_STATES = {
    "done": ("complete", "completed", "done", "verified", "tested", "disposed_signed"),
    "implemented": ("implemented",),
    "in_progress": ("in_progress", "implementing", "partial", "implemented_partial", "partially_implemented",
                    "spec_created"),
    "open": ("open", "pending", "extracted", "tracked", "not_started", "not_implemented"),
    "closed_not_done": ("wont_do", "superseded", "deferred", "dropped"),
}
STATES = (*_STATES, "other")


class ConductorError(ValueError):
    pass


def requirement_state(status: Any) -> str:
    """The state a raw BRD status belongs to ("verified_in_staging" is verified; "implemented (tests: x)" is
    implemented). Anything unrecognised is `other`."""
    if not isinstance(status, str) or not status.strip():
        return "other"
    word = status.strip().lower().split(" ", 1)[0].split("(", 1)[0]
    for state, names in _STATES.items():
        if word in names:
            return state
    if word.startswith("verified_"):
        return "done"
    return "other"


def _read(path: Path) -> Any:
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ConductorError(f"{path} is over {MAX_FILE_BYTES // 1024 // 1024} MiB")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConductorError(f"{path} is not valid JSON: {exc}") from None


def _text(value: Any, limit: int = 200) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def collect(root: Path) -> tuple[dict[str, Any], bytes]:
    """(attrs, payload) for the conductor files under root. Raises ConductorError if neither file exists."""
    state, brd = _read(root / STATE_FILE), _read(root / BRD_FILE)
    if state is None and brd is None:
        raise ConductorError(f"no {STATE_FILE} or {BRD_FILE} in {root}")
    state = state if isinstance(state, dict) else {}
    phase = state.get("current_phase")
    phase = phase if isinstance(phase, dict) else {}
    tier = state.get("tier")
    tier = tier.get("name") if isinstance(tier, dict) else tier

    reqs = brd.get("requirements") if isinstance(brd, dict) else None
    if isinstance(reqs, dict):  # some trackers key requirements by id
        reqs = [{"id": k, **v} if isinstance(v, dict) else {"id": k, "status": v} for k, v in reqs.items()]
    reqs = [r for r in reqs if isinstance(r, dict)] if isinstance(reqs, list) else []
    rows = [{"id": str(r.get("id", ""))[:100], "status": str(r.get("status", ""))[:100],
             "state": requirement_state(r.get("status")), "title": _text(r.get("title") or r.get("description"))}
            for r in reqs]
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in STATES}
    raw: dict[str, int] = {}
    for r in rows:
        raw[r["status"]] = raw.get(r["status"], 0) + 1

    summary = {
        "source": "conductor", "project_name": _text(state.get("project_name")), "tier": _text(tier, 40),
        "phase": {"name": _text(phase.get("name")), "number": phase.get("number") if isinstance(
            phase.get("number"), (int, str)) else None, "status": _text(phase.get("status"), 60)},
        "requirements": {"total": len(rows), "by_state": counts, "by_status": dict(sorted(raw.items())),
                         "items": rows},
    }
    payload = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    attrs = {"name": "conductor-status", "source": "conductor", "sha256": hashlib.sha256(payload).hexdigest(),
             "size": len(payload), "requirements_total": len(rows),
             **{f"requirements_{s}": n for s, n in counts.items()}}
    for key, value in (("tier", summary["tier"]), ("phase", summary["phase"]["name"]),
                       ("phase_number", summary["phase"]["number"]), ("phase_status", summary["phase"]["status"])):
        if value is not None:
            attrs[key] = str(value)
    return attrs, payload
