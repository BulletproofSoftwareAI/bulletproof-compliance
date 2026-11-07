"""Who may assert what: the credential trust matrix.

A record's assurance level is decided by the credential that delivered it,
never by the caller. An agent can read its own project's ingest token, so that
token can only *declare* things; reviews and approvals come from bpcd reading
GitHub itself, CI evidence needs a GitHub-signed OIDC token, and human
decisions need a portal session with a fresh TOTP step-up.
"""

from __future__ import annotations

from dataclasses import dataclass


class TrustError(PermissionError):
    """The credential may not write this record type."""


@dataclass(frozen=True)
class Credential:
    assurance: str
    actor_kind: str
    record_types: frozenset[str]


CREDENTIALS: dict[str, Credential] = {
    "ingest": Credential(
        "declared", "agent",
        frozenset({"agent_session", "agent_action", "model_use", "log", "evidence", "gate_request",
                   "incident_report"}),
    ),
    "github_oidc": Credential("ci_verified", "ci", frozenset({"test_run", "scan", "sbom", "build"})),
    "github_sync": Credential(
        "platform_verified", "system",
        frozenset({"change", "review", "approval", "merge", "build_attestation"}),
    ),
    "portal_mfa": Credential(
        "human_mfa", "human",
        frozenset({"gate_decision", "risk_acceptance", "policy_approval", "attestation_signoff",
                   "poam_assignment"}),
    ),
    # bpcd's own actions. Never reachable from an HTTP credential.
    "bpcd": Credential("system", "system", frozenset({"document.issued", "sample.drawn"})),
}

HTTP_CREDENTIALS = frozenset({"ingest", "github_oidc"})


def authorise(credential: str, record_type: str) -> str:
    """Return the assurance level a record gets, or raise TrustError."""
    cred = CREDENTIALS.get(credential)
    if cred is None:
        raise TrustError(f"unknown credential class {credential!r}")
    if record_type not in cred.record_types:
        raise TrustError(f"a {credential} credential may not write {record_type!r} records")
    return cred.assurance
