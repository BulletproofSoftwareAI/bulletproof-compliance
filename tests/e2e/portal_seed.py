"""Build a bpcd data directory holding a realistic demo team, for the browser walk of the portal.

Everything goes through the server's own code paths: `init_server`, the Store, the GitHub sync (against
tests/fake_github.py), the ingest function behind POST /v1/projects/{p}/records, the document issuers and
the ledger checkpoint. Nothing is written to the databases by hand.

    python -m tests.e2e.portal_seed --data-dir DIR --public-url http://127.0.0.1:PORT --out seed.json

The JSON written to --out holds the portal password, each user's TOTP secret (hex), the ids of the gates
and documents created, and the ingest token of each project. It is test data for a throwaway server:
keep it next to the data directory and delete both together.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from bpc.server.app import ingest, open_services, run_sync_once, stamp_latest
from bpc.server.auth import hash_password, new_totp_secret
from bpc.server.cli import init_server
from bpc.server.config import ServerConfig
from bpc.server.trust import CREDENTIALS, authorise
from bpc.controls.engine import ORG_PROJECT
from bpc.core.signing import b64url
from bpc.docs.issue import issue_ai_provenance, issue_cisa_attestation, issue_conformance
from bpc.docs.overview import issue_overview
from bpc.docs.poam import issue_poam

from ..fake_github import FakeGitHub, FakePR, commit, review
from ..fake_tsa import FakeTsa

PASSWORD = "correct horse battery staple"
ORG = "Acme Ltd"
TRAILER = "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
API_REPO, WEB_REPO = "acme/api", "acme/web"
# Who signs in to the portal during the walk, and with which roles. Each person signs in once: a TOTP
# step is single-use per user, so separate people keep the walk free of 30-second waits.
USERS = {
    "admin@acme.test": ("admin",),
    "lead@acme.test": ("admin", "compliance_officer", "auditor"),  # sees every page; used for screenshots
    "co@acme.test": ("compliance_officer",),
    "ao@acme.test": ("authorised_official",),
    "auditor@acme.test": ("auditor",),
    "dev@acme.test": ("developer",),
}
PRODUCER = {"company": ORG, "address": "1 Main St, Springfield", "website": "https://acme.test",
            "contact_name": "Pat Lee", "contact_title": "Head of Security", "contact_email": "security@acme.test"}


def _github() -> FakeGitHub:
    gh = FakeGitHub()
    gh.add(API_REPO, FakePR(7, "Add rate limiter", "alice", "c2" * 20, head_ref="feat/rl",
                            commits=[commit("c1" * 20, f"feat: token bucket\n\n{TRAILER}"),
                                     commit("c2" * 20, "tests", date="2026-10-24T09:10:00Z")],
                            reviews=[review(2, "bob", "APPROVED", "c2" * 20)],
                            merged_at="2026-10-24T10:00:00Z", merged_by="bob", merge_commit_sha="e7" * 20))
    gh.add(API_REPO, FakePR(8, "Retry webhooks with backoff", "carol", "d8" * 20, head_ref="feat/retry",
                            commits=[commit("d8" * 20, f"retry\n\n{TRAILER}")],
                            reviews=[review(81, "carol", "APPROVED", "d8" * 20)],
                            merged_at="2026-10-20T10:00:00Z", merged_by="carol", merge_commit_sha="e8" * 20))
    gh.add(API_REPO, FakePR(9, "Refund endpoint", "dave", "d9" * 20, head_ref="feat/refunds",
                            commits=[commit("d9" * 20, "refunds")],
                            reviews=[review(91, "erin", "APPROVED", "d9" * 20)],
                            merged_at="2026-10-21T10:00:00Z", merged_by="erin", merge_commit_sha="e9" * 20))
    gh.add(API_REPO, FakePR(10, "Bump httpx", "dave", "da" * 20, head_ref="deps/httpx",
                            commits=[commit("da" * 20, "bump")],
                            reviews=[review(101, "erin", "APPROVED", "da" * 20)],
                            merged_at="2026-10-21T11:00:00Z", merged_by="erin", merge_commit_sha="ea" * 20))
    gh.add(API_REPO, FakePR(11, "Ledger export (draft)", "dave", "db" * 20, head_ref="feat/export",
                            commits=[commit("db" * 20, f"wip\n\n{TRAILER}")]))
    gh.add(API_REPO, FakePR(13, "Hotfix currency rounding", "frank", "dd" * 20, head_ref="fix/rounding",
                            commits=[commit("dd" * 20, f"quick fix\n\n{TRAILER}")],
                            merged_at="2026-10-22T10:00:00Z", merged_by="frank", merge_commit_sha="ed" * 20))
    gh.add(WEB_REPO, FakePR(31, "Checkout redesign", "gina", "f1" * 20, head_ref="feat/checkout",
                            commits=[commit("f1" * 20, f"checkout\n\n{TRAILER}")],
                            reviews=[review(311, "hank", "APPROVED", "f1" * 20)],
                            merged_at="2026-10-23T10:00:00Z", merged_by="hank", merge_commit_sha="f2" * 20))
    gh.add(WEB_REPO, FakePR(32, "Fix focus ring", "hank", "f3" * 20, head_ref="fix/focus",
                            commits=[commit("f3" * 20, "focus")],
                            reviews=[review(321, "hank", "COMMENTED", "f3" * 20)],
                            merged_at="2026-10-23T12:00:00Z", merged_by="hank", merge_commit_sha="f4" * 20))
    return gh


def _declared(svc, project: str, rtype: str, key: str, attrs: dict[str, Any], actor: str | None = None) -> dict:  # type: ignore[no-untyped-def]
    """A record as an ingest token delivers it (what `bpc log` and the Claude Code plugin send)."""
    body: dict[str, Any] = {"type": rtype, "idempotency_key": key, "attrs": attrs}
    if actor:
        body["actor"] = actor
    status, out = ingest(svc, project, "ingest", None, body)
    assert status == 201, out
    return out


def _ci(svc, project: str, repo: str, rtype: str, sha: str, key: str, attrs: dict[str, Any]) -> None:  # type: ignore[no-untyped-def]
    """A record as the GitHub Action delivers it, with the claims a verified OIDC token carries."""
    claims = {"repository": repo, "sha": sha, "ref": "refs/heads/main", "event_name": "push",
              "workflow_ref": f"{repo}/.github/workflows/ci.yml@refs/heads/main", "run_id": key, "run_attempt": "1",
              "actor": "github-actions"}
    status, out = ingest(svc, project, "github_oidc", claims, {"type": rtype, "idempotency_key": key,
                                                                "attrs": {"repo": repo, **attrs}})
    assert status == 201, out


def _human(svc, project: str, rtype: str, email: str, key: str, attrs: dict[str, Any], payload: bytes | None = None) -> None:  # type: ignore[no-untyped-def]
    """A decision recorded from the portal after an authenticator step-up (as portal_controls.human_record)."""
    svc.ledger.append(project, type=rtype, actor=email, actor_kind=CREDENTIALS["portal_mfa"].actor_kind,
                      assurance=authorise("portal_mfa", rtype), idempotency_key=key, attrs=attrs, payload=payload)


def seed(data_dir: Path, public_url: str) -> dict[str, Any]:
    cfg = ServerConfig(data_dir=data_dir, origin="compliance.acme.test/acme", org_name=ORG, public_url=public_url,
                       checkpoint_interval_s=0, sync_interval_s=0, tsa_url="", cookie_secure=False)
    secrets = {email: new_totp_secret() for email in USERS}
    init_server(cfg, admin_email="admin@acme.test", password=PASSWORD, totp_secret=secrets["admin@acme.test"])
    gh = _github()
    svc = open_services(cfg, github_client_factory=gh.client)
    try:
        for email, roles in USERS.items():
            if email != "admin@acme.test":
                svc.store.add_user(email, hash_password(PASSWORD), secrets[email], set(roles))
        svc.store.add_project("api", "Payments API", [API_REPO])
        svc.store.add_project("web", "Web storefront", [WEB_REPO])
        tokens = {p: svc.store.mint_ingest_token(p, "laptop") for p in ("api", "web")}

        for rep in run_sync_once(svc):
            assert not rep.errors, rep.errors

        # Agent activity from the Claude Code plugin and a Codex run.
        a = {"repo": API_REPO, "agent": "claude-code"}
        _declared(svc, "api", "agent_session", "s1-start", {**a, "session_id": "s1", "branch": "feat/rl",
                                                            "model": "claude-opus-5-5", "event": "start"})
        for i, tool in enumerate(("Read", "Edit", "Bash", "mcp__github__create_pr")):
            _declared(svc, "api", "agent_action", f"s1-a{i}", {**a, "session_id": "s1", "branch": "feat/rl",
                                                                "tool": tool})
        _declared(svc, "api", "agent_session", "s1-stop", {**a, "session_id": "s1", "branch": "feat/rl",
                                                           "event": "stop"})
        _declared(svc, "api", "agent_session", "s2-start", {**a, "session_id": "s2", "branch": "feat/refunds",
                                                            "model": "claude-opus-5-5", "event": "start"})
        _declared(svc, "api", "agent_action", "s2-a0", {**a, "session_id": "s2", "branch": "feat/refunds",
                                                        "tool": "Write"})
        _declared(svc, "api", "agent_session", "s3-start", {**a, "agent": "codex", "session_id": "s3",
                                                            "branch": "fix/rounding", "model": "gpt-5-codex",
                                                            "event": "start"})
        _declared(svc, "web", "agent_session", "w1-start", {"repo": WEB_REPO, "agent": "claude-code",
                                                            "session_id": "w1", "branch": "feat/checkout",
                                                            "model": "claude-sonnet-5", "event": "start"})
        _declared(svc, "api", "evidence", "training-2026", {"name": "security-training", "period": "2026",
                                                            "completed": 14, "headcount": 14})

        # CI results for the final commits, delivered with GitHub OIDC (ci_verified).
        for pr_head, run in (("c2" * 20, "9101"), ("d9" * 20, "9102"), ("da" * 20, "9103")):
            _ci(svc, "api", API_REPO, "test_run", pr_head, f"ci-{run}", {"passed": 412, "failed": 0})
        _ci(svc, "api", API_REPO, "scan", "e7" * 20, "scan-9104", {"tool": "semgrep", "findings": 0})
        _ci(svc, "api", API_REPO, "sbom", "e7" * 20, "sbom-9105", {"format": "cyclonedx-1.6", "components": 87})
        _ci(svc, "web", WEB_REPO, "test_run", "f1" * 20, "ci-9201", {"passed": 120, "failed": 2})

        # Organisation-wide policy approvals (one policy is still missing, so it shows as a gap).
        for policy, version in (("secure-development", "3.1"), ("ai-use", "1.2")):
            text = f"{ORG} {policy} policy, version {version}.\n".encode()
            _human(svc, ORG_PROJECT, "policy_approval", "co@acme.test", f"org:{policy}:{version}",
                   {"policy": policy, "version": version, "sha256": hashlib.sha256(text).hexdigest(),
                    "decided_by": "co@acme.test", "mfa_step": 1}, text)

        # Gates asked for by people's tooling: one is decided in the browser walk, one stays open.
        release = _declared(svc, "api", "gate_request", "gate-release-2.4",
                            {"title": "Release payments-api 2.4.0 to production", "repo": API_REPO, "pr": 7},
                            actor="alice@acme.test")
        rotate = _declared(svc, "web", "gate_request", "gate-rotate-key",
                           {"title": "Rotate the storefront signing key", "repo": WEB_REPO},
                           actor="gina@acme.test")

        common = {"signer": svc.signer, "seal": svc.seal, "docs_dir": cfg.docs_dir, "org_name": ORG}
        docs: dict[str, str] = {}
        docs["provenance"] = issue_ai_provenance(svc.ledger, project="api", repo=API_REPO, pr=7,
                                                 issued_by="co@acme.test", **common).doc_id
        docs["ssdf"] = issue_conformance(svc.ledger, project="api", framework="nist-ssdf-1.1", controls=svc.controls,
                                         project_name="Payments API", issued_by="co@acme.test", **common).doc_id
        docs["poam"] = issue_poam(svc.ledger, project="api", controls=svc.controls, project_name="Payments API",
                                  issued_by="co@acme.test", **common).doc_id
        docs["overview"] = issue_overview(svc.ledger, project="web", controls=svc.controls,
                                          project_name="Web storefront", issued_by="co@acme.test", **common).doc_id
        # A CISA attestation draft, prepared as the portal's "Prepare draft" form does, with its signature gate.
        draft = issue_cisa_attestation(svc.ledger, project="api", software="Payments API", version="2.4",
                                       producer=PRODUCER, controls=svc.controls, project_name="Payments API",
                                       issued_by="co@acme.test", **common)
        docs["cisa_draft"] = draft.doc_id
        cisa_gate = svc.store.open_gate("api", "Sign CISA attestation: Payments API 2.4", draft.record["seq"])

        svc.ledger.checkpoint()
        svc.tsa_stamper = FakeTsa()  # tests/fake_tsa.py: a local test TSA, so the badge shows a real token
        assert stamp_latest(svc)
        anchor = svc.signer.public_key
    finally:
        svc.ledger.close()

    return {
        "public_url": public_url, "password": PASSWORD,
        "totp_secrets": {email: s.hex() for email, s in secrets.items()},
        "ingest_tokens": tokens,
        "gates": {"release": release["gate_id"], "rotate": rotate["gate_id"], "cisa": cisa_gate},
        "documents": docs,
        "anchor": b64url(anchor),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--public-url", required=True, help="http://127.0.0.1:PORT the server will listen on")
    ap.add_argument("--out", required=True, help="where to write the seed JSON (password, TOTP secrets, ids)")
    args = ap.parse_args(argv)
    info = seed(Path(args.data_dir), args.public_url)
    out = Path(args.out)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(info, fh, indent=2, sort_keys=True)
    print(f"Seeded {args.data_dir}: {len(info['documents'])} documents, {len(info['gates'])} open gates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
