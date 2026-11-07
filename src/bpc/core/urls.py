"""Which server URLs may carry a credential: https to any host, plain http only to this machine.

The host is compared after parsing, never as a string prefix: `http://localhost.evil.example` and
`http://localhost@evil.example` start with "http://localhost" but reach another host. A URL with
userinfo (`user:pw@`) is refused outright, since bpc never authenticates that way.
action/ingest/send.py carries a standalone copy of this check (it runs without bpc installed);
tests/core/test_server_url.py holds both to the same cases.
"""

from __future__ import annotations

from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_secure_server_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return False
    if not parts.hostname or parts.username is not None or parts.password is not None:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS
