"""The portal logs every sign-in outcome for the operator's audit trail (Code Hardener STRIDE-R-001,
portal.py login): refused, throttled, signed in, signed out. Never the password or the code."""

import logging

from .conftest import PASSWORD
from .test_portal import fresh_client, login_form

LOGGER = "bpcd.portal"


def portal_lines(caplog) -> list[tuple[int, str]]:
    return [(r.levelno, r.getMessage()) for r in caplog.records if r.name == LOGGER]


def test_a_refused_sign_in_is_logged_with_the_email_and_address(server, caplog):
    c = fresh_client(server)
    server.next_step()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert login_form(server, c, "dev@acme.test", password="wrong password!!").status_code == 401
    assert portal_lines(caplog) == [(logging.WARNING, "sign-in refused: 'dev@acme.test' from 'testclient'")]


def test_a_throttled_sign_in_is_logged(server, caplog):
    c = fresh_client(server)
    for _ in range(5):
        assert login_form(server, c, "dev@acme.test", code="000000").status_code == 401
    server.next_step()
    caplog.clear()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert login_form(server, c, "dev@acme.test").status_code == 429
    assert portal_lines(caplog) == [(logging.WARNING, "sign-in throttled: 'dev@acme.test' from 'testclient'")]


def test_sign_in_and_sign_out_are_logged_and_no_secret_is(server, caplog):
    with caplog.at_level(logging.DEBUG):
        server.login("dev@acme.test")
        code = server.code("dev@acme.test")
        session_id, csrf = server.client.cookies["bpc_session"], server.csrf()
        assert server.client.post("/logout", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert portal_lines(caplog) == [(logging.INFO, "signed in: 'dev@acme.test' from 'testclient'"),
                                    (logging.INFO, "signed out: 'dev@acme.test'")]
    for record in caplog.records:
        text = record.getMessage()
        assert PASSWORD not in text and code not in text and session_id not in text and csrf not in text


def test_a_typed_email_cannot_forge_a_log_line(server, caplog):
    c = fresh_client(server)
    server.next_step()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        login_form(server, c, "x@acme.test\nsigned in: 'admin@acme.test'", code="000000")
    (line,) = portal_lines(caplog)
    assert "\n" not in line[1] and "x@acme.test\\nsigned in: " in line[1], line[1]
