"""Canonical JSON: the exact bytes every hash and signature is computed over.

This is the RFC 8785 (JCS) encoding restricted to a subset where it is
unambiguous without an ECMAScript number formatter:

- objects with string keys, sorted by UTF-16 code units (RFC 8785 3.2.3)
- arrays, strings, true, false, null
- integers in the IEEE-754 safe range |n| <= 2**53 - 1; floats are rejected

Within that subset the output is byte-identical to RFC 8785. Anything outside
it raises CanonicalError rather than being silently coerced, because a value
that two implementations might encode differently would make a hash depend on
which implementation wrote it.
"""

from __future__ import annotations

import json
from typing import Any

MAX_SAFE_INT = 2**53 - 1


class CanonicalError(ValueError):
    """The value cannot be canonically encoded."""


def canonical_bytes(value: Any) -> bytes:
    parts: list[str] = []
    try:
        _encode(value, parts)
    except RecursionError as exc:
        raise CanonicalError("value is nested too deeply") from exc
    text = "".join(parts)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogate somewhere in a string
        raise CanonicalError("string contains an unpaired surrogate") from exc


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalError(f"integer {value} is outside the IEEE-754 safe range")
        out.append(str(value))
    elif isinstance(value, float):
        raise CanonicalError("floats are not allowed in canonical records; use integers or strings")
    elif isinstance(value, str):
        out.append(_encode_str(value))
    elif isinstance(value, list):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalError(f"object keys must be strings, got {type(key).__name__}")
        out.append("{")
        for i, key in enumerate(sorted(value, key=_utf16_sort_key)):
            if i:
                out.append(",")
            out.append(_encode_str(key))
            out.append(":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise CanonicalError(f"type {type(value).__name__} cannot be canonically encoded")


def _encode_str(s: str) -> str:
    # Python's escaping with ensure_ascii=False matches RFC 8785: short escapes
    # for \b \t \n \f \r " \\, lower-case \u00xx for other controls, everything
    # else (including DEL and non-ASCII) emitted as-is.
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalError("string contains an unpaired surrogate") from exc
    return json.dumps(s, ensure_ascii=False)


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be", "surrogatepass")
