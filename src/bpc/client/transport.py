"""Minimal HTTP for the client: standard library only, short timeouts, no redirects."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from typing import Any

USER_AGENT = "bpc-client/1"


class TransportError(OSError):
    """The server could not be reached (the request may be retried later)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None  # a redirect could carry the bearer token somewhere else


_opener = urllib.request.build_opener(_NoRedirect)


def request(method: str, url: str, *, token: str | None = None, body: dict[str, Any] | None = None,
            timeout: float = 5.0) -> tuple[int, Any]:
    """Return (status, parsed JSON or bytes). Raises TransportError when the server is unreachable."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            status, raw, ctype = resp.status, resp.read(), resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        status, ctype = exc.code, exc.headers.get("Content-Type", "")
        try:
            raw = exc.read()
        except (OSError, http.client.HTTPException):
            raw = b""  # the server (or a proxy) closed before the body; the status is the answer
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise TransportError(f"cannot reach {url.split('/v1')[0]}: {getattr(exc, 'reason', exc)}") from exc
    if "json" in ctype:
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, {"error": raw[:200].decode("utf-8", "replace")}
    return status, raw
