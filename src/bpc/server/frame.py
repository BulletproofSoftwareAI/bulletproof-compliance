"""Serving the portal inside another product's frame: a path prefix, framing, and the frame's sign-in.

All of it is set on `bpcd serve`'s command line, never in bpcd.json, and every default leaves bpcd as
it was: served at /, never framed, with its own password and TOTP sign-in.

- **Path prefix** (`--base-path /compliance`). The reverse proxy in front strips the prefix, so bpcd's
  routes are unchanged. bpcd only *emits* it: in every link and form of the templates (the `base`
  global), in every redirect (`go`), and as the Path of its cookies.
- **Framing** (`--frame-ancestors self`). The CSP sends `frame-ancestors 'self'` and X-Frame-Options
  sends SAMEORIGIN instead of `'none'` and DENY (headers.py).
- **Identity mode** (`--identity-key-file` with `--identity-user`). The frame owns the sign-in. Every
  portal request must carry exactly one `X-Bp-Identity` assertion that the frame's sign-in made:

      X-Bp-Identity: v1.<exp>.<subject, base64url>.<HMAC-SHA256, base64url>

  The MAC is over `bp-identity/v1\\ncompliance\\n<exp>\\n<subject>` under a 32-byte key that only the
  frame and bpcd hold. `exp` is unix seconds, at most 60 s ahead (plus `CLOCK_SKEW_S`), and not past.
  The subject must be `--identity-user`, bpcd's one admin account. A request without a valid assertion
  has no session, whatever cookie it sends, so signing out of the frame ends access here within 65 s
  (the 60 s lifetime plus CLOCK_SKEW_S).
  bpcd still keeps its own session row (and cookie) per browser, for the CSRF token of its forms.

  The assertion stands in for the *session* only. It never records a human decision: every
  `human_mfa` record still needs a fresh TOTP code in the same request (stepup.py). With
  `--step-up-totp-secret-file` that code is checked against the frame's TOTP secret (read at each
  step-up, base32), so one authenticator entry serves both. The password sign-in, sign-out and
  "Connect a project" are refused in this mode.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi.responses import RedirectResponse

from ..core.signing import b64url, b64url_decode
from .secretfile import SecretFileError, read_secret_line

IDENTITY_HEADER = "x-bp-identity"
IDENTITY_AUDIENCE = "compliance"
IDENTITY_VERSION = "v1"
MAX_LIFETIME_S = 60
CLOCK_SKEW_S = 5
IDENTITY_KEY_BYTES = 32
MAX_ASSERTION = 1024
FRAME_ANCESTORS = ("none", "self")

_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_EXP = re.compile(r"0|[1-9][0-9]{0,11}")  # no sign, no leading zero
_MAC_CHARS = 43  # 32 bytes, unpadded base64url


class FrameError(ValueError):
    pass


def normalise_base_path(value: str) -> str:
    """"" or "/a/b": a leading slash, no trailing slash, no empty, dot or dot-dot segment, URL-safe."""
    if value in ("", "/"):
        return ""
    if not value.startswith("/"):
        raise FrameError("--base-path must start with /")
    segments = value.rstrip("/").split("/")[1:]
    if not segments or any(s in (".", "..") or not _SEGMENT.fullmatch(s) for s in segments):
        raise FrameError("--base-path must be / and path segments of letters, digits and . _ ~ - only")
    return "/" + "/".join(segments)


def read_identity_key_file(path: Path | str) -> bytes:
    text = read_secret_line(path, what="identity key")
    try:
        key = b64url_decode(text)
    except ValueError:
        raise SecretFileError(f"the identity key file {path} is not unpadded base64url") from None
    if len(key) != IDENTITY_KEY_BYTES:
        raise SecretFileError(f"the identity key in {path} must decode to {IDENTITY_KEY_BYTES} bytes")
    return key


@dataclass(frozen=True)
class FrameSettings:
    base_path: str = ""
    frame_ancestors: str = "none"
    identity_key: bytes | None = None
    identity_user: str = ""
    step_up_totp_file: str = ""

    def __post_init__(self) -> None:
        if normalise_base_path(self.base_path) != self.base_path:
            raise FrameError("base_path must be normalised (normalise_base_path)")
        if self.frame_ancestors not in FRAME_ANCESTORS:
            raise FrameError(f"--frame-ancestors must be one of {', '.join(FRAME_ANCESTORS)}")
        if (self.identity_key is None) != (not self.identity_user):
            raise FrameError("--identity-key-file and --identity-user go together")
        if self.identity_key is not None and len(self.identity_key) != IDENTITY_KEY_BYTES:
            raise FrameError(f"the identity key must be {IDENTITY_KEY_BYTES} bytes")
        if self.identity_user != self.identity_user.strip().lower() or (self.identity_key and "@" not in self.identity_user):
            raise FrameError("--identity-user must be the account's email in lower case")
        if self.step_up_totp_file and self.identity_key is None:
            raise FrameError("--step-up-totp-secret-file needs the identity mode (--identity-key-file)")

    @property
    def identity_mode(self) -> bool:
        return self.identity_key is not None

    @property
    def cookie_path(self) -> str:
        return self.base_path + "/"

    def url(self, path: str) -> str:
        """An app path ("/gates/x") as the browser must ask for it."""
        return self.base_path + path


def frame_of(request: Any) -> FrameSettings:
    return getattr(request.app.state, "frame", None) or FrameSettings()


def go(request: Any, path: str) -> RedirectResponse:
    """A 303 to an app path, under the base path."""
    return RedirectResponse(frame_of(request).url(path), status_code=303)


def identity_mac(key: bytes, exp: int, subject: str) -> bytes:
    msg = f"bp-identity/{IDENTITY_VERSION}\n{IDENTITY_AUDIENCE}\n{exp}\n{subject}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).digest()


def verify_identity(values: list[str], key: bytes, user: str, *, now: float | None = None) -> bool:
    """Whether the request's X-Bp-Identity values are exactly one valid, unexpired assertion for `user`.

    Parsing is strict: one canonical spelling per assertion (no surrounding space, no leading zero in
    `exp`, base64url segments exactly as b64url() writes them)."""
    if len(values) != 1 or len(values[0]) > MAX_ASSERTION:
        return False
    parts = values[0].split(".")
    if len(parts) != 4 or parts[0] != IDENTITY_VERSION or not _EXP.fullmatch(parts[1]) or len(parts[3]) != _MAC_CHARS:
        return False
    try:
        raw_subject, mac = b64url_decode(parts[2]), b64url_decode(parts[3])
        subject = raw_subject.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    if b64url(raw_subject) != parts[2] or b64url(mac) != parts[3]:
        return False
    exp = int(parts[1])
    if not hmac.compare_digest(mac, identity_mac(key, exp, subject)):
        return False
    t = time.time() if now is None else now
    if exp < t or exp > t + MAX_LIFETIME_S + CLOCK_SKEW_S:
        return False
    return hmac.compare_digest(subject.encode("utf-8"), user.encode("utf-8"))


class NewSessionCookie:
    """Sets the cookie of a session the identity mode opened during this request (scope state
    `bpc_new_session`), on the response's start. Pure ASGI, like the security headers."""

    def __init__(self, app, *, frame: FrameSettings, secure: bool, max_age: int) -> None:  # type: ignore[no-untyped-def]
        self.app = app
        self.frame = frame
        self.secure = secure
        self.max_age = max_age

    async def __call__(self, scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_cookie(message):  # type: ignore[no-untyped-def]
            if message["type"] == "http.response.start":
                sid = (scope.get("state") or {}).get("bpc_new_session")
                if sid:
                    from .stepup import SESSION_COOKIE

                    value = (f"{SESSION_COOKIE}={sid}; HttpOnly; Max-Age={self.max_age}; "
                             f"Path={self.frame.cookie_path}; SameSite=strict" + ("; Secure" if self.secure else ""))
                    message = {**message, "headers": [*message.get("headers", []),
                                                       (b"set-cookie", value.encode("latin-1"))]}
            await send(message)

        await self.app(scope, receive, send_with_cookie)
