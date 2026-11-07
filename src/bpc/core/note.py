"""Checkpoints as C2SP signed notes (c2sp.org/signed-note, c2sp.org/tlog-checkpoint).

A checkpoint body is:

    <origin>\n<tree size>\n<base64 root hash>\n[extension lines\n]

followed by a blank line and one signature line per signer:

    — <key name> <base64(4-byte key hash || Ed25519 signature over the body)>

Using the standard format means existing transparency-log witnesses and
tooling can read our checkpoints. Every bpc checkpoint carries a
"time <ts>" extension line; verification refuses checkpoints without one,
because key validity is judged at that time.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field

from .signing import Keyring, Signer, verify_signature
from .timefmt import is_ts

_SIG_PREFIX = "— "


class NoteError(ValueError):
    """A checkpoint note is malformed or not validly signed."""


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes
    extensions: list[str] = field(default_factory=list)

    def body(self) -> str:
        lines = [self.origin, str(self.size), base64.b64encode(self.root).decode("ascii"), *self.extensions]
        return "\n".join(lines) + "\n"

    @property
    def time(self) -> str | None:
        for ext in self.extensions:
            if ext.startswith("time "):
                return ext[5:]
        return None


def project_origin(origin: str, project: str) -> str:
    """Checkpoint origin for a project. Projects sit under /project/ so no project
    id (not even "global") can produce the global log's origin."""
    return f"{origin}/project/{project}"


def global_origin(origin: str) -> str:
    return f"{origin}/global"


def note_key_hash(name: str, public_key: bytes) -> bytes:
    """C2SP key hash: first 4 bytes of SHA-256(name || 0x0A || 0x01 || pubkey)."""
    return hashlib.sha256(name.encode("utf-8") + b"\n\x01" + public_key).digest()[:4]


def sign_checkpoint(cp: Checkpoint, signer: Signer, *, name: str) -> str:
    body = cp.body()
    sig = signer.sign(body.encode("utf-8"))
    blob = base64.b64encode(note_key_hash(name, signer.public_key) + sig).decode("ascii")
    return f"{body}\n{_SIG_PREFIX}{name} {blob}\n"


def parse_checkpoint_body(body: str) -> Checkpoint:
    if not body.endswith("\n"):
        raise NoteError("checkpoint body must end with a newline")
    lines = body[:-1].split("\n")
    if len(lines) < 3:
        raise NoteError("checkpoint body needs origin, size and root lines")
    origin, size_s, root_s, *extensions = lines
    if not origin or any(not ext for ext in extensions):
        raise NoteError("checkpoint has an empty origin or extension line")
    if not size_s.isdigit() or (size_s != "0" and size_s.startswith("0")):
        raise NoteError(f"invalid tree size {size_s!r}")
    try:
        root = base64.b64decode(root_s, validate=True)
    except binascii.Error as exc:
        raise NoteError("root hash is not valid base64") from exc
    if len(root) != 32:
        raise NoteError("root hash must be 32 bytes")
    return Checkpoint(origin=origin, size=int(size_s), root=root, extensions=extensions)


def open_checkpoint(text: str, ring: Keyring, *, name: str) -> Checkpoint:
    """Parse a signed checkpoint and require a valid signature by `name` from a key valid at its time."""
    sep = text.find("\n\n")
    if sep < 0:
        raise NoteError("signed note has no signature block")
    body, sig_block = text[: sep + 1], text[sep + 2 :]
    cp = parse_checkpoint_body(body)
    ts = cp.time
    if ts is None or not is_ts(ts):
        raise NoteError("checkpoint lacks a valid 'time' extension")
    if not sig_block.endswith("\n"):
        raise NoteError("signature block must end with a newline")
    message = body.encode("utf-8")
    for line in sig_block[:-1].split("\n"):
        if not line.startswith(_SIG_PREFIX):
            raise NoteError("malformed signature line")
        try:
            sig_name, blob_s = line[len(_SIG_PREFIX) :].rsplit(" ", 1)
            blob = base64.b64decode(blob_s, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise NoteError("malformed signature line") from exc
        if sig_name != name or len(blob) != 68:
            continue
        key_hash, sig = blob[:4], blob[4:]
        for rec in ring.records():
            if (
                note_key_hash(name, rec.public_key) == key_hash
                and rec.valid_at(ts)
                and verify_signature(rec.public_key, message, sig)
            ):
                return cp
    raise NoteError(f"no valid signature by {name!r} from a key trusted at {ts}")
