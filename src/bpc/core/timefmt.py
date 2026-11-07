"""Timestamps: one fixed-width UTC format, so string order equals time order."""

from __future__ import annotations

import re
from datetime import UTC, datetime

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")


def utc_now() -> str:
    return datetime.now(UTC).strftime(TS_FORMAT)


def is_ts(value: object) -> bool:
    if not isinstance(value, str) or not _TS_RE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, TS_FORMAT)
    except ValueError:
        return False
    return True


def check_ts(value: object, what: str = "timestamp") -> str:
    if not is_ts(value):
        raise ValueError(f"{what} must be UTC in the form YYYY-MM-DDTHH:MM:SS.ffffffZ, got {value!r}")
    return value  # type: ignore[return-value]
