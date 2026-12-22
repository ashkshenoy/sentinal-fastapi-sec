"""HTTP security headers applied to every response.

Implemented as pure ASGI middleware rather than ``BaseHTTPMiddleware`` so that
streamed responses keep their streaming behaviour.  Header values are
overwritten, not appended, which prevents duplicate conflicting policies.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The API is JSON-only, so no source is permitted at all.  A preflight or
# browser navigation to an API response cannot load scripts, styles, frames,
# or other resources.  HSTS is emitted even on plain HTTP so that it is already
# present when TLS is terminated in front of the app (browsers ignore it on HTTP).
API_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'"

# Interactive docs exist only in explicit local/test environments.  FastAPI's
# Swagger UI and ReDoc HTML loads their browser bundle and stylesheet from the
# jsDelivr CDN and uses an inline bootstrap script, so the API-only policy would
# render an empty page.  This docs-only policy still denies everything by
# default, blocks framing, and restricts scripts/styles to the jsDelivr CDN plus
# inline bootstrap code.  Every production/API route keeps the strict policy.
DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})
DOCS_CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.jsdelivr.net; "
    "font-src https://cdn.jsdelivr.net data: https://fonts.gstatic.com; "
    "connect-src 'self'; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

_COMMON_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # API responses can contain tokens, notes, or metadata.  Keep them out of
    # shared and browser caches.  Pragma covers legacy HTTP/1.0 intermediaries.
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

SECURITY_HEADERS = {
    "Content-Security-Policy": API_CONTENT_SECURITY_POLICY,
    **_COMMON_SECURITY_HEADERS,
}
DOCS_SECURITY_HEADERS = {
    "Content-Security-Policy": DOCS_CONTENT_SECURITY_POLICY,
    **_COMMON_SECURITY_HEADERS,
}


class SecurityHeadersMiddleware:
    """Add the application's security header set to HTTP responses."""

    def __init__(
        self,
        app: ASGIApp,
        docs_paths: frozenset[str] = frozenset(),
    ) -> None:
        self.app = app
        self.docs_paths = docs_paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        header_set = (
            DOCS_SECURITY_HEADERS
            if scope.get("path") in self.docs_paths
            else SECURITY_HEADERS
        )

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in header_set.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_security_headers)
