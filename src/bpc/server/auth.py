"""Authentication primitives: TOTP (RFC 6238), scrypt passwords, opaque tokens.

Only standard-library crypto is used here. Tokens and session ids are stored
as SHA-256 hashes, so a copy of the database does not hand out credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote

from .trust import TrustError

__all__ = [
    "INGEST_TOKEN_PREFIX", "SUMMARY_TOKEN_PREFIX", "TrustError", "check_password", "hash_password", "hash_token", "is_token", "mint_token",
    "new_totp_secret", "totp_at", "totp_uri", "verify_totp",
]

TOTP_PERIOD = 30
TOTP_DIGITS = 6
_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "dklen": 32}
_SCRYPT_MAXMEM = 64 * 1024 * 1024  # n=2**15, r=8 needs 32 MiB, just over the default cap


# ── TOTP ─────────────────────────────────────────────────────────────────────


def new_totp_secret() -> bytes:
    return secrets.token_bytes(20)


def totp_at(secret: bytes, unix_time: int, *, digits: int = TOTP_DIGITS) -> str:
    """RFC 6238 TOTP with HMAC-SHA1 and a 30 s step (what authenticator apps implement)."""
    counter = struct.pack(">Q", unix_time // TOTP_PERIOD)
    digest = hmac.new(secret, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def verify_totp(secret: bytes, code: str, *, now: float | None = None, last_step: int | None) -> int | None:
    """Return the accepted time step, or None. Allows one step of clock drift either way
    and refuses any step at or before last_step, so a code cannot be replayed."""
    if not isinstance(code, str) or len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    t = int(time.time() if now is None else now)
    current = t // TOTP_PERIOD
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp_at(secret, step * TOTP_PERIOD), code):
            return step
    return None


def totp_uri(secret: bytes, *, account: str, issuer: str) -> str:
    """otpauth:// URI for enrolling an authenticator app (scan as a QR code or paste)."""
    b32 = base64.b32encode(secret).decode("ascii").rstrip("=")
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    return (f"otpauth://totp/{label}?secret={b32}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")


# ── passwords ───────────────────────────────────────────────────────────────


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, maxmem=_SCRYPT_MAXMEM, **_SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (
        _SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"], base64.b64encode(salt).decode(), base64.b64encode(dk).decode()
    )


def check_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p),
                           dklen=len(expected), maxmem=_SCRYPT_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


# ── opaque tokens ────────────────────────────────────────────────────────────


INGEST_TOKEN_PREFIX = "bpci"
SUMMARY_TOKEN_PREFIX = "bpcr"  # read-only cross-project summary (app.py, GET /v1/summary)
_TOKEN_BODY = re.compile(r"[A-Za-z0-9_-]{43}")  # secrets.token_urlsafe(32): 256 bits


def mint_token(prefix: str) -> str:
    """A bearer token like bpci_<43 chars>. The prefix makes leaked tokens greppable by secret scanners."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def is_token(token: str, prefix: str) -> bool:
    """Whether `token` has exactly the form mint_token(prefix) produces."""
    head = f"{prefix}_"
    return isinstance(token, str) and token.startswith(head) and bool(_TOKEN_BODY.fullmatch(token[len(head):]))


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
