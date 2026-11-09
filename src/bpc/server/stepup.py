"""The TOTP step-up every `human_mfa` decision goes through, with an attempt limit.

A portal session is not enough to record a human decision: the same request
must carry a fresh authenticator code. A code is six digits and up to three
are valid at a time, so without a limit someone holding only a live session
cookie could simply keep guessing. Failed codes are therefore counted per
user. At the limit the session that sent the last one is ended, and further
step-ups for that user are refused (and end the session that tried) until the
failures age out of the window. Signing in again needs the password as well as
a code, and has its own throttle.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request

from .auth import verify_totp

SESSION_COOKIE = "bpc_session"
STEP_UP_LIMIT = 5  # failed codes per user ...
STEP_UP_WINDOW_S = 900.0  # ... in this many seconds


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
        step = verify_totp(row["totp_secret"], code.strip(), last_step=row["totp_last_step"])
        if step is not None and not svc.store.accept_totp_step(row["id"], step):
            step = None
    if step is None:
        throttle.hit(key)
        if throttle.blocked(key):
            end_session()
    return step
