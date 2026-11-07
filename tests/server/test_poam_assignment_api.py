"""POA&M owners and due dates are set by people with MFA: no API credential may write them."""

import uuid

import pytest

from bpc.server.trust import CREDENTIALS, TrustError, authorise

from .conftest import PUBLIC_URL, REPO

ASSIGNMENT = {"item_id": str(uuid.uuid4()), "owner": "mallory@agent", "due": "2026-12-31", "set_by": "mallory@agent"}


def test_only_the_portal_mfa_credential_may_write_poam_assignments():
    assert authorise("portal_mfa", "poam_assignment") == "human_mfa"
    for credential in CREDENTIALS:
        if credential != "portal_mfa":
            with pytest.raises(TrustError):
                authorise(credential, "poam_assignment")


def test_an_ingest_token_cannot_write_a_poam_assignment(server):
    r = server.post_record({"type": "poam_assignment", "idempotency_key": uuid.uuid4().hex, "attrs": ASSIGNMENT})
    assert r.status_code == 403, r.text
    assert "may not write 'poam_assignment'" in r.json()["error"]
    assert not any(rec["type"] == "poam_assignment" for rec in server.svc.ledger.records("api"))


def test_a_github_oidc_token_cannot_write_a_poam_assignment(server):
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO)
    r = server.post_record({"type": "poam_assignment", "idempotency_key": uuid.uuid4().hex, "attrs": ASSIGNMENT},
                           token=tok)
    assert r.status_code == 403, r.text
