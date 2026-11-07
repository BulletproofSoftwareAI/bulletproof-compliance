"""Control populations over a period, and reproducible samples drawn from them.

An auditor testing a control over a period needs the full population (every
merged change, every piece of evidence) and a sample whose selection anyone
can repeat. The sample is ranked by sha256(seed || item key), so the same seed
and population always give the same items; the seed, the population's hash
and the selection are recorded in the ledger before anyone sees the result.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from ..core.ledger import Ledger
from ..core.timefmt import check_ts
from ..server.trust import CREDENTIALS, authorise
from .engine import ORG_PROJECT, Control, expired

SAMPLE_TYPE = "sample.drawn"


class SamplingError(ValueError):
    pass


def population(ledger: Ledger, project: str, control: Control, *, start: str, end: str) -> list[dict[str, Any]]:
    """Every item the control applies to with received_ts in [start, end), keyed for sampling."""
    check_ts(start, "start")
    check_ts(end, "end")
    if start >= end:
        raise SamplingError("the period must end after it starts")
    rule = control.rule
    items: dict[str, dict[str, Any]] = {}
    recs = list(ledger.records(project))
    if rule["kind"] == "evidence":
        recs += [] if project == ORG_PROJECT else list(ledger.records(ORG_PROJECT))
    for r in recs:
        if not start <= r["received_ts"] < end:
            continue
        a = r["attrs"]
        if rule["kind"] == "pr_check":
            if r["type"] == "merge" and isinstance(a.get("repo"), str) and isinstance(a.get("pr"), int):
                items.setdefault(f"{a['repo']}#{a['pr']}", {"key": f"{a['repo']}#{a['pr']}", "repo": a["repo"],
                                                           "pr": a["pr"], "seq": r["seq"], "project": r["project"],
                                                           "received_ts": r["received_ts"]})
        elif r["type"] in rule["types"] and r["assurance"] in rule["assurance"] \
                and all(a.get(k) in v for k, v in rule.get("attrs", {}).items()) and not expired(r, end):
            key = f"{r['project']}/{r['seq']}"
            items[key] = {"key": key, "seq": r["seq"], "project": r["project"], "type": r["type"],
                          "received_ts": r["received_ts"]}
    return sorted(items.values(), key=lambda i: i["key"])


def population_sha256(items: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps([i["key"] for i in items], separators=(",", ":")).encode()).hexdigest()


def draw(items: list[dict[str, Any]], *, seed: bytes, size: int) -> list[dict[str, Any]]:
    """The `size` items with the smallest sha256(seed || key); all of them if the population is smaller."""
    if size < 1:
        raise SamplingError("the sample size must be at least 1")
    ranked = sorted(items, key=lambda i: hashlib.sha256(seed + i["key"].encode()).digest())
    return sorted(ranked[:size], key=lambda i: i["key"])


def record_sample(ledger: Ledger, project: str, control: Control, *, start: str, end: str, size: int,
                  seed: bytes | None = None, drawn_by: str = "bpcd") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Draw a sample and record it (seed, population hash, selection) as a ledger record."""
    items = population(ledger, project, control, start=start, end=end)
    seed = os.urandom(16) if seed is None else seed
    chosen = draw(items, seed=seed, size=size)
    res = ledger.append(
        project, type=SAMPLE_TYPE, actor=drawn_by, actor_kind=CREDENTIALS["bpcd"].actor_kind,
        assurance=authorise("bpcd", SAMPLE_TYPE), idempotency_key=f"sample:{seed.hex()}:{control.id}",
        attrs={"control": control.id, "period_start": start, "period_end": end, "population_size": len(items),
               "population_sha256": population_sha256(items), "seed": seed.hex(), "size": size,
               "selected": [i["key"] for i in chosen]},
    )
    return res.record, chosen
