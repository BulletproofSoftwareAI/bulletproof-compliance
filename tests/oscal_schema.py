"""Validate against the vendored NIST OSCAL JSON schemas.

The schemas use `\\p{L}` Unicode classes, which Python's `re` lacks, so the
`pattern` keyword is re-implemented with the `regex` module.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

import regex
from jsonschema import Draft7Validator, ValidationError, validators

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas" / "oscal"


def _pattern(validator, patrn, instance, schema):  # type: ignore[no-untyped-def]
    if validator.is_type(instance, "string") and not regex.search(patrn, instance):
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


OscalValidator = validators.extend(Draft7Validator, {"pattern": _pattern})


@cache
def validator(model: str, version: str = "1.2.3") -> OscalValidator:
    schema = json.loads((SCHEMAS / version / f"oscal_{model}_schema.json").read_text())
    return OscalValidator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)


def errors(doc: dict, model: str) -> list[str]:
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in validator(model).iter_errors(doc)]
