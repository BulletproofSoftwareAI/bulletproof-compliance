"""The timeline's data model: one Event per audited step, one SourceResult per audit trail read."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..core.canonical import MAX_SAFE_INT
from ..core.timefmt import TS_FORMAT

# What a step was. The order is the tie-break when two sources stamp the same instant:
# a prompt comes before the decisions it leads to, a decision before the tool call it
# allows or refuses, a call before its result, and a verdict after the work it judges.
KINDS = (
    "session",      # a session or run started
    "prompt",       # a person's prompt
    "decision",     # a policy, authorization or approval decision that let something proceed
    "refusal",      # a guard, gate or policy that refused something
    "tool_call",    # the agent called a tool
    "tool_result",  # what came back
    "verdict",      # a completion-claim verdict
    "phase",        # a workflow phase changed
    "message",      # a message to the agent that a person did not type (notifications, peers)
    "event",        # anything else a tool recorded
    "session_end",  # a session or run ended
)
KIND_RANK = {kind: i for i, kind in enumerate(KINDS)}

# How far an entry can be trusted, strongest first.
INTEGRITY = ("verified", "chained", "unverified", "failed")

STATUS = ("ok", "absent", "error")

# A build id or session id: what the tools stamp, never free text.
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")

SUMMARY_MAX = 240
TEXT_MAX = 500


class AuditError(ValueError):
    """An input bp-audit cannot use (a bad id, an unreadable key)."""


@dataclass(frozen=True)
class Event:
    ts: str                   # UTC, TS_FORMAT, so string order is time order
    source: str               # which audit trail
    source_seq: int           # 1-based position in that trail's own order
    kind: str                 # one of KINDS
    summary: str              # one line for a person
    ref: str                  # the trail's own id for the entry (record hash, decision id, row id, file name)
    integrity: str            # one of INTEGRITY
    session_id: str | None = None
    tool_use_id: str | None = None
    attrs: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[str, int, str, int]:
        return (self.ts, KIND_RANK.get(self.kind, len(KINDS)), self.source, self.source_seq)

    def body(self) -> dict[str, Any]:
        return {
            "ts": self.ts, "source": self.source, "source_seq": plain(self.source_seq), "kind": self.kind,
            "summary": _inert_text(self.summary), "ref": _inert_text(self.ref), "integrity": self.integrity,
            "session_id": _opt_text(self.session_id), "tool_use_id": _opt_text(self.tool_use_id),
            "attrs": plain(self.attrs),
        }


@dataclass
class SourceResult:
    name: str
    location: str | None = None
    status: str = "absent"
    integrity: str = "unverified"
    detail: str = ""
    scanned: int = 0
    events: list[Event] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "name": _inert_text(self.name),
            "location": None if self.location is None else _inert_text(self.location), "status": self.status,
            "integrity": self.integrity if self.status == "ok" else None, "detail": _inert_text(self.detail),
            "scanned": self.scanned, "matched": len(self.events), "warnings": [_inert_text(w) for w in self.warnings],
        }


def check_id(value: str, what: str = "id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise AuditError(f"{what} {value!r} is not a valid id (letters, digits and . _ : @ -, at most 128)")
    return value


_COMPACT = re.compile(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z")


def normalize_ts(value: Any) -> str | None:
    """Any timestamp a source writes, as TS_FORMAT in UTC; None if it is not one.

    Accepts ISO 8601 with Z or an offset and any fraction (the tools write
    milliseconds, microseconds and none), and the validation gate's compact
    20261211T101500Z. A time with no zone is refused rather than guessed."""
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    m = _COMPACT.fullmatch(value)
    if m:
        value = "{}-{}-{}T{}:{}:{}Z".format(*m.groups())
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # fromisoformat takes at most 6 fraction digits on 3.12: trim longer ones (nanoseconds).
    frac = re.search(r"\.(\d+)", text)
    if frac and len(frac.group(1)) > 6:
        text = text[: frac.start(1) + 6] + text[frac.end(1):]
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(UTC).strftime(TS_FORMAT)
    except (ValueError, OverflowError):  # out of range (year 1 with an offset, say): not a usable time
        return None


def safe_text(value: Any) -> str:
    """`value` as a string canonical JSON can encode (a lone surrogate becomes U+FFFD)."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = text.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    return text


def _inert_text(value: Any) -> str:
    """Text for the export: encodable, and nothing in it a terminal would act on."""
    return inert(safe_text(value))


def _opt_text(value: Any) -> str | None:
    return None if value is None else clip(value, 200)


class _InertTable(dict):
    """A `str.translate` table, filled on first sight of each code point.

    Replaced by U+FFFD: every character a terminal or viewer acts on or that shows nothing,
    so text from a trail can neither move the cursor, reorder a line nor carry a message a
    reader cannot see. That is the Unicode categories Cc (controls; tab and newline are kept,
    clip folds them), Cf (format: bidi overrides, zero-width space, soft hyphen, tag characters
    that can spell hidden ASCII), Cs (lone surrogates, how Python carries a typed path's
    non-UTF-8 bytes), Co (private use), Zl and Zp (line and paragraph separators), plus the
    blank letters and fillers that render as nothing. Zero-width (non-)joiners are kept:
    emoji sequences and several scripts need them."""

    _KEEP = frozenset({0x09, 0x0A, 0x200C, 0x200D})
    _CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
    _BLANK = frozenset({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFFA0})

    def __missing__(self, cp: int) -> str:
        unsafe = cp not in self._KEEP and (
            cp in self._BLANK or unicodedata.category(chr(cp)) in self._CATEGORIES)
        out = "\ufffd" if unsafe else chr(cp)
        if len(self) < 65536:  # bound the cache: a hostile trail can hold every code point
            self[cp] = out
        return out


_INERT = _InertTable()


def inert(text: str) -> str:
    """`text` with every control character and bidi override replaced by U+FFFD."""
    return text.translate(_INERT)


def clip(value: Any, limit: int = TEXT_MAX) -> str:
    text = safe_text(value)
    text = inert(" ".join(text.split()))  # one line, and nothing a terminal would act on
    return text if len(text) <= limit else text[: limit - 1] + "…"


def plain(value: Any, depth: int = 0) -> Any:
    """`value` reduced to what canonical JSON can encode: floats and big integers become
    strings, other types become their str(), deep nesting is cut off."""
    if depth > 6:
        return "…"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return inert(safe_text(value))
    if isinstance(value, int):
        return value if abs(value) <= MAX_SAFE_INT else str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, (list, tuple)):
        return [plain(v, depth + 1) for v in list(value)[:50]]
    if isinstance(value, dict):
        return {inert(safe_text(str(k))): plain(v, depth + 1) for k, v in list(value.items())[:50]}
    return str(value)
