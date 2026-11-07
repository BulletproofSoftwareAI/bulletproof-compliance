"""The witness: an independent copy of the server's global checkpoints that only ever moves forward.

Run on a schedule in a separate repository (branch-protected, so GitHub holds
and timestamps every commit). Each run fetches the latest global checkpoint,
checks the server's signature with the pinned key, and checks a consistency
proof from the last checkpoint this witness accepted. Only then does it write
the new one. A server that rewrites history, forks it, or rolls it back fails
here, and the witnessed note is what auditors pass to `bpc verify --witness`.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from ..core.merkle import verify_consistency
from ..core.note import Checkpoint, NoteError, global_origin, open_checkpoint
from ..core.signing import Keyring, b64url_decode
from .transport import TransportError, request

LATEST = "latest.note"


class WitnessError(RuntimeError):
    pass


@dataclass(frozen=True)
class WitnessResult:
    status: str  # "advanced" | "unchanged" | "initialised"
    old_size: int
    new_size: int
    timestamp_saved: bool


def _open(note: str, origin: str, anchor_keys: list[str]) -> Checkpoint:
    ring = Keyring()
    for k in anchor_keys:
        ring.add_anchor(b64url_decode(k), not_before="1970-01-01T00:00:00.000000Z")
    try:
        cp = open_checkpoint(note, ring, name=origin)
    except NoteError as exc:
        raise WitnessError(f"checkpoint signature does not verify: {exc}") from exc
    if cp.origin != global_origin(origin):
        raise WitnessError(f"checkpoint origin {cp.origin!r} is not {global_origin(origin)!r}")
    return cp


def _write(path: Path, text: str | bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    os.replace(tmp, path)


def witness(server: str, *, origin: str, anchor_keys: list[str], state: Path, timeout: float = 20) -> WitnessResult:
    state.mkdir(parents=True, exist_ok=True)
    prev_note = (state / LATEST).read_text() if (state / LATEST).exists() else None
    prev = _open(prev_note, origin, anchor_keys) if prev_note else None
    try:
        status, latest = request("GET", f"{server}/v1/checkpoints/latest", timeout=timeout)
    except TransportError as exc:
        raise WitnessError(str(exc)) from exc
    if status != 200 or not isinstance(latest, dict) or "global" not in latest:
        raise WitnessError(f"server has no global checkpoint (HTTP {status})")
    new = _open(latest["global"]["note"], origin, anchor_keys)
    note = latest["global"]["note"]

    if prev is not None:
        if new.size < prev.size:
            raise WitnessError(f"rollback: server checkpoint size {new.size} is older than witnessed {prev.size}")
        if new.size == prev.size:
            if new.root != prev.root:
                raise WitnessError(f"fork: two different roots at size {new.size}")
            return WitnessResult("unchanged", prev.size, new.size, False)
        status, proof = request("GET", f"{server}/v1/proofs/global/consistency?old={prev.size}", timeout=timeout)
        if status != 200 or not isinstance(proof, dict):
            raise WitnessError(f"server gave no consistency proof (HTTP {status})")
        if proof.get("new_size") != new.size:
            # The server checkpointed again between our two requests; the next run catches up.
            raise WitnessError("the checkpoint moved while witnessing; run again")
        try:
            path = [bytes.fromhex(h) for h in proof["proof"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise WitnessError("malformed consistency proof") from exc
        if not verify_consistency(prev.size, new.size, prev.root, new.root, path):
            raise WitnessError(f"inconsistent history: checkpoint {new.size} does not extend witnessed {prev.size}")

    history = state / "history"
    history.mkdir(exist_ok=True)
    _write(history / f"{new.size:012d}.note", note)
    _write(state / LATEST, note)
    saved = False
    try:
        st, token = request("GET", f"{server}/v1/checkpoints/global/{new.size}/timestamp", timeout=timeout)
        if st == 200 and isinstance(token, bytes) and token:
            _write(history / f"{new.size:012d}.tsr", token)
            saved = True
    except TransportError:
        pass
    (state / "witness.json").write_text(json.dumps({"origin": origin, "size": new.size, "root": new.root.hex(),
                                                    "time": new.time}, indent=2) + "\n")
    return WitnessResult("initialised" if prev is None else "advanced", prev.size if prev else 0, new.size, saved)
