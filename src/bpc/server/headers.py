"""Security headers on every response.

Harvested from bulletproof-compliance-portal src/portal/middleware/security_headers.py
(commit 549984be; see PROVENANCE.md). Changes: the development mode that allowed
inline scripts and eval is gone (the portal ships no inline scripts), and it is a
pure ASGI middleware rather than BaseHTTPMiddleware.

Framing is refused (`frame-ancestors 'none'`, X-Frame-Options DENY) unless `bpcd serve
--frame-ancestors self` asks for same-origin framing (frame.py): then `'self'` and SAMEORIGIN.
"""

from __future__ import annotations



def csp(frame_ancestors: str = "none") -> str:
    return ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
            f"frame-ancestors '{frame_ancestors}'; base-uri 'self'; form-action 'self'; object-src 'none'")


CSP = csp()
X_FRAME_OPTIONS = {"none": "DENY", "self": "SAMEORIGIN"}


def headers(frame_ancestors: str = "none") -> dict[str, str]:
    if frame_ancestors not in X_FRAME_OPTIONS:
        raise ValueError(f"frame_ancestors must be one of {sorted(X_FRAME_OPTIONS)}")
    return {**HEADERS, "Content-Security-Policy": csp(frame_ancestors),
            "X-Frame-Options": X_FRAME_OPTIONS[frame_ancestors]}


HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP,
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class SecurityHeadersMiddleware:
    def __init__(self, app, *, frame_ancestors: str = "none") -> None:  # type: ignore[no-untyped-def]
        self.app = app
        self._encoded = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers(frame_ancestors).items()]

    async def __call__(self, scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):  # type: ignore[no-untyped-def]
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message.get("headers", [])}
                message = {**message, "headers": [*message.get("headers", []),
                                                   *[(k, v) for k, v in self._encoded if k not in present]]}
            await send(message)

        await self.app(scope, receive, send_with_headers)
