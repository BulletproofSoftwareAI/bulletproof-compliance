"""Payload retention: erase evidence payloads older than the retention period.

Only payloads go. The chained records, their hashes and the salted commitments
stay, so every chain and checkpoint still verifies; each erasure is itself a
record. Payloads under a legal hold (cited by an issued document, or held for
litigation) are skipped until every holder has released them. Payloads that
are the record of truth themselves, such as an issued document's signed
manifest, are never retention candidates (core.ledger.PERMANENT_PAYLOAD_TYPES):
erasing one would leave the document unverifiable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..core.ledger import Ledger, LedgerError
from ..core.timefmt import TS_FORMAT


@dataclass
class RetentionReport:
    cutoff: str
    erased: list[tuple[str, int]] = field(default_factory=list)
    held: int = 0
    errors: list[str] = field(default_factory=list)


def retention_cutoff(days: int, *, now: datetime | None = None) -> str:
    if days < 1:
        raise ValueError("retention_days must be at least 1")
    return ((now or datetime.now(UTC)) - timedelta(days=days)).strftime(TS_FORMAT)


def run_retention(ledger: Ledger, projects: list[str], *, days: int, now: datetime | None = None,
                  dry_run: bool = False) -> RetentionReport:
    report = RetentionReport(cutoff=retention_cutoff(days, now=now))
    basis = f"retention policy: payloads kept {days} days"
    for project in projects:
        for seq in {h["seq"] for h in ledger.holds(project)}:  # due for erasure but kept by a hold
            rec = ledger.get(project, seq)
            if rec is not None and rec["payload_ref"] is not None and rec["received_ts"] < report.cutoff:
                report.held += 1
        for seq in ledger.retention_candidates(project, received_before=report.cutoff):
            if dry_run:
                report.erased.append((project, seq))
                continue
            try:
                ledger.erase(project, seq, reason="retention", legal_basis=basis)
                report.erased.append((project, seq))
            except LedgerError as exc:  # e.g. a hold placed since the candidates were listed
                report.errors.append(f"{project}#{seq}: {exc}")
    return report
