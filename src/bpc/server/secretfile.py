"""Secrets handed to bpcd as files (a container platform's secret mounts), never as arguments or variables.

Every error names the file and what is wrong with it, never any of its content. Each file is opened once,
never through a symbolic link, and must be a regular file of at most 4096 bytes whose permissions give
others no access and the group no write (0600, 0400, 0640 and 0440 are accepted). Ownership is not
checked: a platform's secrets belong to another uid and reach bpcd through a group.

File formats:

- **Password file:** the password as UTF-8 text on one line. One trailing newline (LF or CRLF) is
  removed; nothing else is stripped. At least 12 characters.
- **TOTP secret file:** the raw RFC 6238 secret, encoded on one line (one trailing newline allowed),
  16 to 64 bytes once decoded. Encoding `base32` (the default): RFC 4648 base32 as in the `secret=`
  value of an `otpauth://` URI, case-insensitive, `=` padding optional. Encoding `base64url`:
  unpadded RFC 4648 base64url, for example the 43 characters a 32-byte secret generator writes.
- **Token file:** one token as bpcd mints it: the prefix (`bpci` for an ingest token, `bpcr` for the
  read-only summary token), `_` and 43 base64url characters; one trailing newline allowed.
  `bpcd token generate` writes one with no newline.
"""

from __future__ import annotations

import base64
import binascii
import errno
import os
import stat
from pathlib import Path

from ..core.signing import b64url_decode, write_new_file
from .auth import is_token, mint_token

MAX_SECRET_FILE = 4096
# Others may have no access at all, and nobody but the owner may write. Group read is allowed: a container
# platform's secrets are owned by another uid and shared through a group (0440 in a 0750 directory).
FORBIDDEN_MODE_BITS = 0o007 | 0o020
MIN_TOTP_BYTES = 16  # RFC 4226 section 4: at least 128 bits
MAX_TOTP_BYTES = 64
TOTP_ENCODINGS = ("base32", "base64url")


class SecretFileError(ValueError):
    pass


def _read_secret_bytes(path: Path, what: str) -> bytes:
    """Open the path once, without following a symlink and without blocking (a FIFO), then check and read
    that same descriptor: what is checked is what is read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecretFileError(f"the {what} file {path} is a symbolic link; give the file itself") from None
        raise SecretFileError(f"cannot read the {what} file {path}: {exc.strerror or type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileError(f"the {what} file {path} is not a regular file")
        mode = stat.S_IMODE(st.st_mode)
        if mode & FORBIDDEN_MODE_BITS:
            raise SecretFileError(f"the {what} file {path} has permissions {oct(mode)}: others may not have any "
                                  "access and the group may not write (0600, 0640 or 0440 are fine)")
        if st.st_size > MAX_SECRET_FILE:
            raise SecretFileError(f"the {what} file {path} is over {MAX_SECRET_FILE} bytes")
        chunks, size = [], 0
        while size <= MAX_SECRET_FILE:
            chunk = os.read(fd, MAX_SECRET_FILE + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError as exc:
        raise SecretFileError(f"cannot read the {what} file {path}: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)
    if size > MAX_SECRET_FILE:  # it grew after fstat
        raise SecretFileError(f"the {what} file {path} is over {MAX_SECRET_FILE} bytes")
    return b"".join(chunks)


def read_secret_line(path: Path | str, *, what: str) -> str:
    """The one line of text in a small regular file, without its trailing newline."""
    path = Path(path)
    raw = _read_secret_bytes(path, what)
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


def read_token_file(path: Path | str, *, prefix: str) -> str:
    token = read_secret_line(path, what="token")
    if not is_token(token, prefix):
        raise SecretFileError(f"the token file {path} does not hold a {prefix}_ token "
                              f"({prefix}_ and 43 base64url characters)")
    return token


def write_token_file(path: Path | str, *, prefix: str, if_missing: bool = False) -> bool:
    """Mint a token into a new 0600 file (the token and no newline). True if written, False if `if_missing`
    kept a valid token that was there. Never overwrites a file."""
    path = Path(path)
    if path.exists() or path.is_symlink():
        if not if_missing:
            raise SecretFileError(f"{path} exists; refusing to overwrite it (--if-missing keeps a valid token)")
        read_token_file(path, prefix=prefix)
        return False
    try:
        write_new_file(path, mint_token(prefix).encode("ascii"), mode=0o600)
    except FileExistsError:
        raise SecretFileError(f"{path} appeared while the token was written; refusing to overwrite it") from None
    except OSError as exc:
        raise SecretFileError(f"cannot write {path}: {exc.strerror or type(exc).__name__}") from None
    return True
