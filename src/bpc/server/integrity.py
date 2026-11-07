"""Server-side checks of the ledger's own checkpoints, for what the portal shows.

These are a convenience for people using the portal. They are not the trust
root: an auditor verifies an exported bundle offline against an independently
pinned anchor key (bpc.core.verify). Here the anchor comes from the ledger's
own metadata, and the key events are applied in order, as verify applies them.
"""

from __future__ import annotations

from typing import Any

from ..core.ledger import Ledger
from ..core.note import NoteError, global_origin, open_checkpoint, project_origin
from ..core.signing import REVOCATION_TYPE, ROTATION_TYPE, Keyring, KeyringError, b64url_decode


def ledger_keyring(ledger: Ledger) -> Keyring:
    """The anchor key from the ledger's metadata, with every rotation and revocation applied."""
    meta = ledger.meta()
    ring = Keyring()
    ring.add_anchor(b64url_decode(meta["anchor_public_key"]), not_before=meta["anchor_not_before"])
    for env in ledger.key_events():
        if env.get("payloadType") == ROTATION_TYPE:
            ring.apply_rotation(env)
        elif env.get("payloadType") == REVOCATION_TYPE:
            ring.apply_revocation(env)
    return ring


def checkpoint_signature_ok(ledger: Ledger, cp: dict[str, Any]) -> bool:
    """Whether a stored checkpoint's note is signed by a valid ledger key and matches its row."""
    want = global_origin(ledger.origin) if cp["kind"] == "global" else project_origin(ledger.origin, cp["project"])
    try:
        opened = open_checkpoint(cp["note"], ledger_keyring(ledger), name=ledger.origin)
    except (NoteError, KeyringError, KeyError, ValueError):
        return False
    return opened.origin == want and opened.size == cp["size"] and opened.root.hex() == cp["root"]
