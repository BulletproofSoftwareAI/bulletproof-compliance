"""Failed sign-ins from one address do not lock the account for everyone else.

The sign-in throttle counted failures per email at the same limit as per address, so five bad
sign-ins from anywhere kept an account locked for 15 minutes, and repeating them kept it locked
for good. An address is still stopped after five failures; the email on its own has a higher ceiling,
which still bounds guessing spread over many addresses.
"""

import pytest
from fastapi.testclient import TestClient

from bpc.server.portal import EMAIL_FAILURE_LIMIT

from .conftest import PUBLIC_URL
from .test_portal import login_form

ATTACKER, VICTIM = "203.0.113.9", "198.51.100.7"


def client_at(server, ip: str) -> TestClient:
    return TestClient(server.client.app, base_url=PUBLIC_URL, client=(ip, 50000))


def test_five_failures_from_one_address_do_not_lock_the_account_elsewhere(server):
    attacker = client_at(server, ATTACKER)
    for _ in range(5):
        assert login_form(server, attacker, "dev@acme.test", code="000000").status_code == 401
    server.next_step()
    assert login_form(server, attacker, "dev@acme.test").status_code == 429  # the address itself is stopped
    assert login_form(server, client_at(server, VICTIM), "dev@acme.test").status_code == 303


def test_an_address_that_keeps_failing_never_locks_the_account(server):
    """Once stopped, the address adds no more failures: its later attempts do not reach the email ceiling."""
    attacker = client_at(server, ATTACKER)
    for _ in range(EMAIL_FAILURE_LIMIT + 5):
        assert login_form(server, attacker, "dev@acme.test", code="000000").status_code in (401, 429)
    server.next_step()
    assert login_form(server, client_at(server, VICTIM), "dev@acme.test").status_code == 303


def test_failures_spread_over_many_addresses_reach_the_email_ceiling(server):
    assert EMAIL_FAILURE_LIMIT > 5
    for i in range(EMAIL_FAILURE_LIMIT):
        c = client_at(server, f"192.0.2.{i + 1}")
        assert login_form(server, c, "dev@acme.test", code="000000").status_code == 401
    server.next_step()
    r = login_form(server, client_at(server, VICTIM), "dev@acme.test")
    assert r.status_code == 429 and "Too many failed attempts" in r.text


@pytest.mark.parametrize("other", ["ao@acme.test", "nobody@acme.test"])
def test_a_stopped_address_is_stopped_for_every_email(server, other):
    attacker = client_at(server, ATTACKER)
    for _ in range(5):
        assert login_form(server, attacker, "dev@acme.test", code="000000").status_code == 401
    assert login_form(server, attacker, other, code="000000").status_code == 429
