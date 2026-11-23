"""The TOTP step-up every `human_mfa` decision goes through, with an attempt limit.

A portal session is not enough to record a human decision: the same request
must carry a fresh authenticator code. A code is six digits and up to three
are valid at a time, so without a limit someone holding only a live session
cookie could simply keep guessing. Failed codes are therefore counted per
user. At the limit the session that sent the last one is ended, and further
step-ups for that user are refused (and end the session that tried) until the
failures age out of the window. Signing in again needs the password as well as
a code, and has its own throttle.

In the identity mode with `--step-up-totp-secret-file` (frame.py), the code is checked against the
frame's TOTP secret instead of the account's own: one authenticator entry for the dashboard and
this portal. The file is read at every step-up, because the dashboard writes it only when its setup
is finished, and removes it on an admin reset. Without it the step-up is refused (StepUpUnavailable)
and no failure is counted. Replay protection stays this account's (`totp_last_step`).

In the identity mode, ending the session at the limit does not end access: the next request with
a valid header opens a new session. The per-user throttle is then the lockout: every step-up for
the account is refused until the failures age out, so no `human_mfa` record passes the limit.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Request

from .auth import verify_totp
from .frame import frame_of
from .secretfile import SecretFileError, read_totp_secret_file

SESSION_COOKIE = "bpc_session"
STEP_UP_LIMIT = 5  # failed codes per user ...
STEP_UP_WINDOW_S = 900.0  # ... in this many seconds
log = logging.getLogger("bpcd.portal")


class StepUpUnavailable(RuntimeError):
    """No code can be checked: the frame's TOTP secret is not there (yet) or cannot be read."""


def step_up_secret(request: Request, own: bytes) -> bytes:
    """The TOTP secret a step-up code is checked against: the frame's file in the identity mode, else `own`."""
    path = frame_of(request).step_up_totp_file
    if not path:
        return own
    if not os.path.lexists(path):
        raise StepUpUnavailable("Finish setup at the dashboard first: its authenticator is not set up yet.")
    try:
        return read_totp_secret_file(path, encoding="base32")
    except SecretFileError as exc:
        log.error("step-up refused: %s", exc)  # names the file and the fault, never its content
        raise StepUpUnavailable("The dashboard's authenticator secret cannot be read here; "
                                "the operator's log says why.") from None


def totp_step_up(svc: Any, user: Any, code: str, request: Request) -> int | None:
    """The TOTP step `code` proves for `user`, or None. Too many failures end the session."""
    key = f"user:{user.id}"
    throttle = svc.step_up_throttle

    def end_session() -> None:
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            svc.store.delete_session(sid)

    if throttle.blocked(key):
        end_session()
        return None
    row = svc.store.user_auth_row(user.email)
    step = None
    if row is not None:
        secret = step_up_secret(request, row["totp_secret"])  # may raise StepUpUnavailable, counting nothing
        step = verify_totp(secret, code.strip(), last_step=row["totp_last_step"])
        if step is not None and not svc.store.accept_totp_step(row["id"], step):
            step = None
    if step is None:
        throttle.hit(key)
        if throttle.blocked(key):
            end_session()
    return step
