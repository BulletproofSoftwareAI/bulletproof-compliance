"""The portal logs every sign-in outcome for the operator's audit trail (Code Hardener STRIDE-R-001,
portal.py login): refused, throttled, signed in, signed out, each with its time and client address.
Never what was typed: a refused or throttled attempt names the identifier only by its log reference
(portal.log_ref, a keyed hash per process), and a signed-in or signed-out user by the account's id.
So a password typed into the email field never reaches the log, nor does any password, code,
session id or CSRF token."""

import logging
import re

from bpc.server.portal import log_ref

from .conftest import PASSWORD
from .test_portal import fresh_client, login_form

LOGGER = "bpcd.portal"
REF = re.compile(r"[0-9a-f]{12}")


def portal_lines(caplog) -> list[tuple[int, str]]:
    return [(r.levelno, r.getMessage()) for r in caplog.records if r.name == LOGGER]


def everything(caplog) -> str:
    """Every captured record of every logger at every level, message and arguments, as one text."""
    return "\n".join(f"{r.name} {r.levelname} {r.getMessage()} {r.args!r} {r.msg!r}" for r in caplog.records)


def test_a_refused_sign_in_is_logged_by_reference_not_by_email(server, caplog):
    c = fresh_client(server)
    server.next_step()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert login_form(server, c, "dev@acme.test", password="wrong password!!").status_code == 401
    assert portal_lines(caplog) == [
        (logging.WARNING, f"sign-in refused: ref {log_ref('dev@acme.test')} from 'testclient'")]
    assert "dev@acme.test" not in everything(caplog) and "acme" not in everything(caplog)


def test_a_throttled_sign_in_is_logged_by_reference(server, caplog):
    c = fresh_client(server)
    for _ in range(5):
        assert login_form(server, c, "dev@acme.test", code="000000").status_code == 401
    server.next_step()
    caplog.clear()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert login_form(server, c, "dev@acme.test").status_code == 429
    assert portal_lines(caplog) == [
        (logging.WARNING, f"sign-in throttled: ref {log_ref('dev@acme.test')} from 'testclient'")]
    assert "dev@acme.test" not in everything(caplog)


def test_throttled_lines_are_capped(server, caplog):
    c = fresh_client(server)
    for _ in range(5):
        assert login_form(server, c, "dev@acme.test", code="000000").status_code == 401
    caplog.clear()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        for _ in range(30):
            assert login_form(server, c, "dev@acme.test", code="000000").status_code == 429
    assert len(portal_lines(caplog)) == 20


def test_line_cap_reports_what_it_dropped():
    from bpc.server.ratelimit import LineCap

    now = [100.0]
    cap = LineCap(limit=2, window=60, clock=lambda: now[0])
    assert [cap.allow() for _ in range(5)] == [(True, 0), (True, 0), (False, 0), (False, 0), (False, 0)]
    now[0] += 60
    assert [cap.allow() for _ in range(2)] == [(True, 3), (True, 0)]
    now[0] += 60
    assert cap.allow() == (True, 0)


def test_sign_in_and_sign_out_name_the_account_id_and_no_secret(server, caplog):
    with caplog.at_level(logging.DEBUG):
        server.login("dev@acme.test")
        code = server.code("dev@acme.test")
        session_id, csrf = server.client.cookies["bpc_session"], server.csrf()
        assert server.client.post("/logout", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    user_id = server.svc.store.user_auth_row("dev@acme.test")["id"]
    assert portal_lines(caplog) == [
        (logging.INFO, f"signed in: user {user_id!r} (ref {log_ref('dev@acme.test')}) from 'testclient'"),
        (logging.INFO, f"signed out: user {user_id!r}")]
    text = everything(caplog)
    assert "dev@acme.test" not in text
    assert PASSWORD not in text and code not in text and session_id not in text and csrf not in text


def test_a_password_typed_into_the_email_field_never_reaches_the_log(server, caplog):
    """The case compliance's SECURITY.md recorded for v0.1.0.dev12: the user puts the password in the
    email field. Refused, then throttled, at every level and for every propagating logger (caplog sees
    the portal's records; under `bpcd serve` bpcd's loggers do not propagate, and uvicorn's access log
    holds the client address and the request line, never the form body), the value never appears:
    not whole, not normalised (stripped, lower-cased), and not any 6-character run of it."""
    secret = "  Tr0ub4dor&3-Horse-Battery  "
    c = fresh_client(server)
    with caplog.at_level(logging.DEBUG):
        for _ in range(6):  # five refusals, then the throttle
            login_form(server, c, secret, password=PASSWORD, code="000000")
    statuses = [line for line in portal_lines(caplog)]
    assert [m.split(":")[0] for _, m in statuses] == ["sign-in refused"] * 5 + ["sign-in throttled"]
    text = everything(caplog)
    typed = secret.strip()
    for value in (secret, typed, typed.lower()):
        assert value not in text
    runs = {typed.lower()[i:i + 6] for i in range(len(typed) - 5)}
    assert not [r for r in runs if r in text.lower()], "part of the typed value reached the log"


def test_the_reference_is_stable_within_a_run_and_keyed(monkeypatch):
    """One identifier gives one reference, so the attempts on one account can be counted; another
    identifier gives another; the reference is not a plain hash anyone could recompute; and it
    depends on `_LOG_REF_KEY` (test_the_key_is_drawn_per_process proves that key is random).
    """
    import hashlib

    from bpc.server import portal

    assert log_ref("dev@acme.test") == log_ref("dev@acme.test")
    assert log_ref("dev@acme.test") != log_ref("ops@acme.test")
    assert REF.fullmatch(log_ref("dev@acme.test"))
    plain = {hashlib.sha256(b"dev@acme.test").hexdigest()[:12], hashlib.md5(b"dev@acme.test").hexdigest()[:12]}
    assert log_ref("dev@acme.test") not in plain
    original = portal._LOG_REF_KEY
    assert isinstance(original, bytes) and len(original) == 32
    monkeypatch.setattr(portal, "_LOG_REF_KEY", b"\x01" * 32)
    first = log_ref("dev@acme.test")
    monkeypatch.setattr(portal, "_LOG_REF_KEY", b"\x02" * 32)
    assert log_ref("dev@acme.test") != first, "the reference does not depend on the key"


def test_the_key_is_drawn_per_process():
    """Two fresh processes give one identifier two different references, and neither is this
    process's: the key is random per process, not a constant (which would make references
    computable from a guessed email, and the same after every restart)."""
    import os
    import subprocess
    import sys

    code = "from bpc.server.portal import log_ref; print(log_ref('dev@acme.test'))"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    refs = [subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                           env=env, check=True).stdout.strip() for _ in range(2)]
    assert all(REF.fullmatch(r) for r in refs), refs
    assert refs[0] != refs[1], "two processes drew the same key"
    assert log_ref("dev@acme.test") not in refs


def test_a_typed_identifier_cannot_forge_a_log_line(server, caplog):
    c = fresh_client(server)
    server.next_step()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        login_form(server, c, "x@acme.test\nsigned in: 'admin@acme.test'", code="000000")
    (line,) = portal_lines(caplog)
    assert "\n" not in line[1] and "admin@acme.test" not in line[1], line[1]
    assert re.fullmatch(r"sign-in refused: ref [0-9a-f]{12} from 'testclient'", line[1]), line[1]
