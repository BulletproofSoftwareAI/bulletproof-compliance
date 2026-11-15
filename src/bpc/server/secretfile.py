"""Secrets handed to bpcd as files (a container platform's secret mounts), never as arguments or variables.

Every error names the file and what is wrong with it, never any of its content.

File formats:

- **Password file:** the password as UTF-8 text on one line. One trailing newline (LF or CRLF) is
  removed; nothing else is stripped. At least 12 characters.
- **TOTP secret file:** the raw RFC 6238 secret, encoded on one line (one trailing newline allowed),
  16 to 64 bytes once decoded. Encoding `base32` (the default): RFC 4648 base32 as in the `secret=`
  value of an `otpauth://` URI, case-insensitive, `=` padding optional. Encoding `base64url`:
  unpadded RFC 4648 base64url, for example the 43 characters a 32-byte secret generator writes.
"""

from __future__ import annotations

import base64
import binascii
import os
import stat
from pathlib import Path

from ..core.signing import b64url_decode

MAX_SECRET_FILE = 4096
MIN_TOTP_BYTES = 16  # RFC 4226 section 4: at least 128 bits
MAX_TOTP_BYTES = 64
TOTP_ENCODINGS = ("base32", "base64url")


class SecretFileError(ValueError):
    pass


def read_secret_line(path: Path | str, *, what: str) -> str:
    """The one line of text in a small regular file, without its trailing newline."""
    path = Path(path)
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileError(f"the {what} file {path} is not a regular file")
        if st.st_size > MAX_SECRET_FILE:
            raise SecretFileError(f"the {what} file {path} is over {MAX_SECRET_FILE} bytes")
        raw = path.read_bytes()[: MAX_SECRET_FILE + 1]
    except OSError as exc:
        raise SecretFileError(f"cannot read the {what} file {path}: {exc.strerror or type(exc).__name__}") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretFileError(f"the {what} file {path} is not UTF-8 text") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        raise SecretFileError(f"the {what} file {path} must hold one line")
    return text


def read_password_file(path: Path | str, *, min_length: int) -> str:
    password = read_secret_line(path, what="password")
    if len(password) < min_length:
        raise SecretFileError(f"the password in {path} must be at least {min_length} characters")
    return password


def read_totp_secret_file(path: Path | str, *, encoding: str = "base32") -> bytes:
    text = read_secret_line(path, what="TOTP secret")
    if encoding not in TOTP_ENCODINGS:
        raise SecretFileError(f"TOTP secret encoding must be one of {', '.join(TOTP_ENCODINGS)}")
    try:
        if encoding == "base32":
            body = text.upper().rstrip("=")
            secret = base64.b32decode(body + "=" * (-len(body) % 8))
        else:
            secret = b64url_decode(text)
    except (binascii.Error, ValueError):
        raise SecretFileError(f"the TOTP secret file {path} is not {encoding}") from None
    if not MIN_TOTP_BYTES <= len(secret) <= MAX_TOTP_BYTES:
        raise SecretFileError(f"the TOTP secret in {path} must decode to {MIN_TOTP_BYTES}-{MAX_TOTP_BYTES} bytes")
    return secret
