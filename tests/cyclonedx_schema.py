"""Validate against the vendored CycloneDX 1.7 JSON schema.

`bom-1.7.schema.json` refers to `spdx.schema.json`, `jsf-0.82.schema.json` and
`cryptography-defs.schema.json` by relative URL. Each vendored file carries its
own `$id` under http://cyclonedx.org/schema/, so a registry built from the
local copies resolves every reference without touching the network.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas" / "cyclonedx"
SPEC_VERSION = "1.7"


@cache
def validator(version: str = SPEC_VERSION) -> Draft7Validator:
    resources = []
    for path in sorted((SCHEMAS / version).glob("*.schema.json")):
        contents = json.loads(path.read_text())
        resources.append((contents["$id"], Resource.from_contents(contents, default_specification=DRAFT7)))
    registry = Registry().with_resources(resources)
    schema = json.loads((SCHEMAS / version / f"bom-{version}.schema.json").read_text())
    return Draft7Validator(schema, registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def errors(doc: dict) -> list[str]:
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in validator().iter_errors(doc)]
