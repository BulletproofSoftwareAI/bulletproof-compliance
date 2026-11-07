"""The internal controls as OSCAL: a catalog of the controls and one mapping-collection per framework.

Deterministic (UUIDv5 from the control-set version and ids), so the same
controls file always exports byte-identical JSON.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from .engine import ControlSet
from .frameworks import FRAMEWORKS

NS = uuid.UUID("7d0f8a52-3c6e-5b1a-a4e2-1f9c0d6b5e83")
CATALOG_FILE = "bpc-controls-catalog.json"
MODIFIED = "2026-10-24T00:00:00.000000Z"


def _uuid(cs: ControlSet, *parts: str) -> str:
    return str(uuid.uuid5(NS, "/".join((cs.version, *parts))))


def _metadata(cs: ControlSet, title: str) -> dict[str, Any]:
    return {"title": title, "last-modified": MODIFIED, "version": cs.version or "0", "oscal-version": "1.2.3"}


def controls_catalog(cs: ControlSet) -> dict[str, Any]:
    controls = []
    for c in cs.controls:
        controls.append({
            "id": c.id, "class": "internal-control", "title": c.title,
            "props": [{"name": "label", "value": c.id},
                      {"name": "owner", "ns": "https://bulletproof.software/ns/bpc", "value": c.owner},
                      {"name": "frequency", "ns": "https://bulletproof.software/ns/bpc", "value": c.frequency},
                      {"name": "rule-kind", "ns": "https://bulletproof.software/ns/bpc", "value": c.rule["kind"]}],
            "parts": [{"id": f"{c.id}_smt", "name": "statement", "prose": c.title},
                      {"id": f"{c.id}_gdn", "name": "guidance", "prose": c.procedure}],
        })
    return {"catalog": {"uuid": _uuid(cs, "catalog"), "metadata": _metadata(cs, cs.title or "Internal controls"),
                        "controls": controls}}


def mapping_collection(cs: ControlSet, framework: str) -> dict[str, Any]:
    fw = FRAMEWORKS[framework]
    maps = []
    for c in cs.controls:
        for i, m in enumerate(c.mappings):
            if m["framework"] != framework:
                continue
            maps.append({"uuid": _uuid(cs, "map", framework, c.id, str(i)), "relationship": m["relationship"],
                         "sources": [{"type": "control", "id-ref": c.id}],
                         "targets": [{"type": "control", "id-ref": m["requirement"]}]})
    description = (f"How the internal controls ({cs.title}, version {cs.version}) relate to {fw.title}. "
                   "Relationships follow NIST IR 8477 set theory, from internal control to framework requirement.")
    provenance = {"method": "human", "matching-rationale": "semantic", "status": "draft",
                  "mapping-description": description}
    return {"mapping-collection": {
        "uuid": _uuid(cs, "mapping-collection", framework),
        "metadata": _metadata(cs, f"Internal controls mapped to {fw.title}"),
        "provenance": provenance,
        "mappings": [{
            "uuid": _uuid(cs, "mapping", framework), **provenance,
            "source-resource": {"type": "catalog", "href": CATALOG_FILE},
            "target-resource": {"type": "catalog", "href": fw.catalog_href},
            "maps": maps,
        }],
    }}


def export_bytes(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
