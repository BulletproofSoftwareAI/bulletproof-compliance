"""RFC 3161 timestamps on global checkpoints, from an independent Time Stamping Authority.

A checkpoint signature proves who signed, not when: bpcd could back-date one.
A TSA token proves the checkpoint existed by the TSA's clock. Only global
checkpoints are stamped; each commits to every project checkpoint before it.
The check itself is bpc.core.tsa, shared with the offline verifier.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

from ..core.tsa import TsaError, TsaStatus, verify  # noqa: F401 - re-exported for the server


def http_stamper(url: str, *, timeout: int = 10) -> Any:
    from pyhanko.sign.timestamps import HTTPTimeStamper

    if not url.startswith("https://"):
        raise TsaError("the TSA URL must be https://")
    return HTTPTimeStamper(url, https=True, timeout=timeout)


def timestamp(data: bytes, *, stamper: Any) -> bytes:
    """Return a DER TimeStampToken over sha256(data)."""
    digest = hashlib.sha256(data).digest()
    try:
        token = asyncio.run(stamper.async_timestamp(digest, "sha256"))
    except Exception as exc:
        raise TsaError(f"timestamp request failed: {type(exc).__name__}: {exc}") from exc
    return token.dump()
