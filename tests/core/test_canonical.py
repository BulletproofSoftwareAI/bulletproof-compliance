"""Canonical encoding: the bytes every hash and signature is computed over."""

import json

import pytest

from bpc.core.canonical import CanonicalError, canonical_bytes


def test_sorted_keys_compact_utf8():
    assert canonical_bytes({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_rfc8785_key_order_is_utf16_code_units():
    # RFC 8785 section 3.2.3 sorting example. Python's default code point order
    # would put U+1F600 after U+FB33; UTF-16 order puts the surrogate pair first.
    obj = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    keys = list(json.loads(canonical_bytes(obj)).keys())
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "\ufb33"]


def test_rfc8785_string_escaping():
    # Control characters use short escapes where defined, otherwise \u00xx in
    # lower-case hex; non-ASCII and DEL pass through unescaped.
    out = canonical_bytes({"s": "\u0008\t\n\u000c\r\u001f\"\\\u007f€"})
    assert out == b'{"s":"\\b\\t\\n\\f\\r\\u001f\\"\\\\\x7f\xe2\x82\xac"}'


def test_nested_and_literals():
    assert canonical_bytes({"x": [True, False, None, {"z": 0, "y": -5}]}) == (
        b'{"x":[true,false,null,{"y":-5,"z":0}]}'
    )


@pytest.mark.parametrize("bad", [1.5, float("nan"), float("inf"), 0.0])
def test_floats_rejected(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes({"n": bad})


@pytest.mark.parametrize("bad", [2**53, -(2**53), 10**20])
def test_ints_outside_ieee_safe_range_rejected(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes({"n": bad})


def test_safe_int_boundary_accepted():
    assert canonical_bytes({"n": 2**53 - 1}) == b'{"n":9007199254740991}'


@pytest.mark.parametrize("bad", [b"bytes", (1, 2), {1, 2}, object()])
def test_non_json_types_rejected(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes({"v": bad})


def test_non_string_keys_rejected():
    with pytest.raises(CanonicalError):
        canonical_bytes({1: "x"})


def test_lone_surrogate_rejected():
    with pytest.raises(CanonicalError):
        canonical_bytes({"s": "\ud800"})
