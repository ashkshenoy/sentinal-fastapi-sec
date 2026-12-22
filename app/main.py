"""Sentinel FastAPI application.

Endpoints:
* ``GET /health``                          public liveness check
* ``POST /api/auth/login``                 JSON login + HttpOnly/Secure/Strict cookie
* ``GET /api/notes/{note_id}``             authenticated, ownership-scoped read
* ``POST /api/notes``                      authenticated, validated, escaped write
* ``POST /api/webhooks/preview``           authenticated SSRF-hardened preview

Run locally (the seed password has no hard-coded fallback)::

    export APP_ENV=local
    export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    export SENTINEL_SEED_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
    uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import os
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Response, status
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.auth import (
    ACCESS_TOKEN_COOKIE,
    ACCESS_TOKEN_TTL_SECONDS,
    BCRYPT_MAX_PASSWORD_BYTES,
    IS_LOCAL_ENVIRONMENT,
    authenticate_user,
    create_access_token,
    get_current_user,
    hash_password,
)
from app.models import Base, Note, SessionLocal, User, engine, get_db
from app.security_headers import DOCS_PATHS, SecurityHeadersMiddleware

SERVICE_NAME = "sentinel-fastapi-sec"
SEED_USERNAMES = ("alice", "bob")
SEED_NOTES = {
    "alice": "Alice's private note: the release checklist lives in the shared drive.",
    "bob": "Bob's private note: the quarterly planning draft is ready for review.",
}

DEFAULT_WEBHOOK_ALLOWED_DOMAINS = "example.com,www.example.com"
WEBHOOK_ALLOWED_PORTS = frozenset({80, 443})
WEBHOOK_MAX_URL_LENGTH = 2048
WEBHOOK_PREVIEW_BYTES = 1024
WEBHOOK_TIMEOUT = httpx.Timeout(5.0)
WEBHOOK_USER_AGENT = f"{SERVICE_NAME}-webhook-preview/{__version__}"


class WebhookTargetError(ValueError):
    """Raised internally when a webhook URL fails an outbound safety policy."""


def _canonical_domain(value: str) -> str:
    """Lowercase, strip a trailing dot, and IDNA-encode a domain.

    Wildcards, IP literals, userinfo, and single-label names are not accepted.
    Callers that need to allow a literal IP must not: DNS validation below is
    designed around hostnames.
    """
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        raise ValueError("domain must not be empty")
    if any(character in candidate for character in "* /\\@:"):
        raise ValueError("domain contains a forbidden character")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("domain is not a valid IDNA hostname") from exc
    if not all(character.isalnum() or character in ".-" for character in ascii_domain):
        raise ValueError("domain contains a forbidden character")
    if "." not in ascii_domain or ascii_domain.startswith(".") or ascii_domain.endswith("."):
        raise ValueError("domain must be a fully qualified hostname")
    if ".." in ascii_domain:
        raise ValueError("domain contains an empty label")
    return ascii_domain


def _load_allowed_domains() -> frozenset[str]:
    raw = os.getenv("WEBHOOK_ALLOWED_DOMAINS", DEFAULT_WEBHOOK_ALLOWED_DOMAINS)
    if not raw.strip():
        raise RuntimeError("WEBHOOK_ALLOWED_DOMAINS must name at least one domain")
    domains: set[str] = set()
    for entry in raw.split(","):
        if not entry.strip():
            continue
        try:
            domain = _canonical_domain(entry)
        except ValueError as exc:
            raise RuntimeError(
                "WEBHOOK_ALLOWED_DOMAINS contains an invalid domain entry; "
                "wildcards and IP addresses are not supported"
            ) from exc
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            # The runtime also refuses IP-literal URLs.  Rejecting them in the
            # allowlist itself prevents a misleading, permanently ineffective
            # configuration entry.
            raise RuntimeError(
                "WEBHOOK_ALLOWED_DOMAINS must contain domain names, not IP literals"
            )
        domains.add(domain)
    if not domains:
        raise RuntimeError("WEBHOOK_ALLOWED_DOMAINS must name at least one domain")
    return frozenset(domains)


# Exact-match allowlist.  Wildcards are deliberately unsupported so a typo or a
# compromised subdomain cannot widen the outbound trust boundary.
WEBHOOK_ALLOWED_DOMAINS = _load_allowed_domains()


def _require_seed_password() -> str:
    """Read the demo seed password from the environment, failing closed."""
    password = os.getenv("SENTINEL_SEED_PASSWORD")
    if not password:
        raise RuntimeError(
            "SENTINEL_SEED_PASSWORD is required. Set it to a 12-72 byte secret "
            "before starting the application."
        )
    size = len(password.encode("utf-8"))
    if not 12 <= size <= BCRYPT_MAX_PASSWORD_BYTES:
        raise RuntimeError(
            f"SENTINEL_SEED_PASSWORD must be between 12 and {BCRYPT_MAX_PASSWORD_BYTES} UTF-8 bytes"
        )
    return password


def _seed_database() -> None:
    """Create alice and bob (and one private note each) when they are absent."""
    password = _require_seed_password()
    with SessionLocal() as db:
        try:
            for username in SEED_USERNAMES:
                user = db.scalar(select(User).where(User.username == username))
                if user is None:
                    user = User(username=username, password_hash=hash_password(password))
                    db.add(user)
                    db.flush()
                has_note = db.scalar(
                    select(Note.id).where(Note.owner_id == user.id).limit(1)
                )
                if has_note is None:
                    db.add(
                        Note(
                            owner_id=user.id,
                            content=html.escape(SEED_NOTES[username], quote=True),
                        )
                    )
            db.commit()
        except Exception:
            db.rollback()
            raise


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Create tables, seed demo data, and dispose the engine on shutdown."""
    Base.metadata.create_all(bind=engine)
    _seed_database()
    try:
        yield
    finally:
        engine.dispose()


_docs_enabled = IS_LOCAL_ENVIRONMENT
app = FastAPI(
    title=SERVICE_NAME,
    version=__version__,
    description=(
        "AppSec/DevSecOps showcase API. Interactive documentation is enabled "
        "only in explicitly local/test environments."
    ),
    docs_url="/docs" if _docs_enabled else None,
    redoc_url="/redoc" if _docs_enabled else None,
    openapi_url="/openapi.json" if _docs_enabled else None,
    lifespan=lifespan,
)
app.add_middleware(
    SecurityHeadersMiddleware,
    docs_paths=DOCS_PATHS if _docs_enabled else frozenset(),
)


class LoginRequest(BaseModel):
    """JSON login payload.  Unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("username must not be blank")
        return normalized

    @field_validator("password")
    @classmethod
    def check_bcrypt_length(cls, value: str) -> str:
        if len(value.encode("utf-8")) > BCRYPT_MAX_PASSWORD_BYTES:
            raise ValueError("password must not exceed 72 UTF-8 bytes")
        return value


class LoginResponse(BaseModel):
    """The token is also available as a cookie, but returned for CLI clients."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int


class NoteCreate(BaseModel):
    """Note write payload with explicit length and blank-content validation."""

    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=5000)

    @field_validator("content")
    @classmethod
    def reject_blank_content(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("content must not be blank")
        return normalized


class NoteOut(BaseModel):
    """A private note returned to its owner."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_id: int
    content: str
    created_at: datetime


class WebhookPreviewRequest(BaseModel):
    """Webhook preview input.  URL safety is enforced again at request time."""

    model_config = ConfigDict(extra="forbid")

    url: AnyHttpUrl

    @field_validator("url")
    @classmethod
    def validate_url_shape(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        raw_url = str(value)
        if len(raw_url) > WEBHOOK_MAX_URL_LENGTH:
            raise ValueError("URL must not exceed 2048 characters")
        parsed = urlsplit(raw_url)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs containing userinfo are not allowed")
        if not parsed.hostname:
            raise ValueError("URL must include a hostname")
        return value


class WebhookPreviewResponse(BaseModel):
    """A bounded preview of a successfully fetched allowlisted URL."""

    status_code: int
    content_type: str | None
    preview: str
    truncated: bool


def _validate_webhook_destination(url: AnyHttpUrl) -> tuple[str, int, str]:
    """Return ``(hostname, port, normalized_url)`` after local policy checks.

    The normalized URL is rebuilt from parsed components.  Passing only this
    reconstructed value to httpx avoids parser-differential bypasses between
    the validator and the HTTP client.  Userinfo and fragments are never kept.
    """
    parsed = urlsplit(str(url))
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise WebhookTargetError("unsupported URL scheme")
    if parsed.username is not None or parsed.password is not None:
        raise WebhookTargetError("userinfo is not allowed")

    raw_host = parsed.hostname
    if not raw_host:
        raise WebhookTargetError("missing hostname")
    raw_host = raw_host.rstrip(".").lower()
    if not raw_host:
        raise WebhookTargetError("missing hostname")
    try:
        host = _canonical_domain(raw_host)
    except ValueError as exc:
        raise WebhookTargetError("invalid hostname") from exc

    # IP literals are rejected before the allowlist and before DNS.  This makes
    # 169.254.169.254, 127.0.0.1, 10/8, and IPv6 loopback/ULA inputs fail even
    # if an operator accidentally adds an address to the allowlist.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise WebhookTargetError("IP-literal destinations are not allowed")

    if host not in WEBHOOK_ALLOWED_DOMAINS:
        raise WebhookTargetError("hostname is not allowlisted")

    try:
        port = parsed.port
    except ValueError as exc:
        raise WebhookTargetError("invalid port") from exc
    default_port = 443 if scheme == "https" else 80
    if port is None:
        port = default_port
    if port not in WEBHOOK_ALLOWED_PORTS:
        raise WebhookTargetError("port is not allowed")

    netloc = host if port == default_port else f"{host}:{port}"
    safe_path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, safe_path, parsed.query, ""))
    return host, port, normalized


def _getaddrinfo(host: str, port: int) -> list[tuple]:
    """Indirection around DNS resolution so tests can supply fake answers."""
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _is_global_address(raw_address: str) -> bool:
    """Return True only for globally routable unicast addresses.

    ``ipaddress.is_global`` excludes private, loopback, link-local, multicast,
    unspecified, shared (100.64/10), documentation, and reserved ranges.  An
    IPv4-mapped IPv6 address is unwrapped and checked as IPv4.
    """
    candidate = raw_address.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # Be explicit in addition to is_global: policy should not silently widen if
    # the standard library changes what a special-purpose range reports.
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return False
    return address.is_global


def _resolve_public_addresses(host: str, port: int) -> tuple[str, ...]:
    """Resolve a hostname and reject the request if any answer is non-public.

    Checking every returned address closes the "one public, one private"
    answer trick.  The caller must not treat a successful result as a pin:
    httpx resolves the hostname again when it connects (see SECURITY_DESIGN.md
    for the residual DNS-rebinding window and the compensating allowlist).
    """
    try:
        results = _getaddrinfo(host, port)
    except OSError as exc:
        raise WebhookTargetError("hostname could not be resolved") from exc

    addresses: list[str] = []
    for result in results:
        try:
            raw_address = str(result[4][0])
        except (IndexError, TypeError) as exc:
            raise WebhookTargetError("resolver returned an invalid answer") from exc
        if not _is_global_address(raw_address):
            raise WebhookTargetError("destination resolves to a non-public address")
        normalized = str(ipaddress.ip_address(raw_address.split("%", 1)[0]))
        if isinstance(ipaddress.ip_address(normalized), ipaddress.IPv6Address):
            address = ipaddress.ip_address(normalized)
            if address.ipv4_mapped is not None:
                normalized = str(address.ipv4_mapped)
        if normalized not in addresses:
            addresses.append(normalized)

    if not addresses:
        raise WebhookTargetError("hostname returned no addresses")
    return tuple(addresses)


def _webhook_client() -> httpx.AsyncClient:
    """Build the hardened outbound client used for webhook previews.

    * ``follow_redirects=False`` prevents a 3xx from bouncing the request to an
      internal address after validation.
    * ``trust_env=False`` ignores HTTP(S)_PROXY environment variables, so a
      proxy cannot reroute an allowlisted host into an internal network.
    """
    return httpx.AsyncClient(
        follow_redirects=False,
        timeout=WEBHOOK_TIMEOUT,
        trust_env=False,
        headers={
            "User-Agent": WEBHOOK_USER_AGENT,
            "Accept": "application/json, text/plain;q=0.9, */*;q=0.1",
        },
    )


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    """Public liveness endpoint with no authentication or data dependency."""
    return {"status": "ok"}


@app.post("/api/auth/login", response_model=LoginResponse, tags=["authentication"])
def login(
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginResponse:
    """Authenticate a seeded user and set the JWT as a hardened cookie."""
    user = authenticate_user(db, payload.username, payload.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(user.id)
    response.set_cookie(
        key=ACCESS_TOKEN_COOKIE,
        value=token,
        max_age=ACCESS_TOKEN_TTL_SECONDS,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return LoginResponse(
        access_token=token,
        expires_in=ACCESS_TOKEN_TTL_SECONDS,
    )


@app.get("/api/notes/{note_id}", response_model=NoteOut, tags=["notes"])
def get_note(
    note_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Note:
    """Return a note only when it belongs to the authenticated user.

    A cross-owner request deliberately returns 404, the same response as a
    missing note, so the endpoint cannot be used to enumerate other users' IDs.
    """
    note = db.get(Note, note_id)
    if note is None or note.owner_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")
    return note


@app.post(
    "/api/notes",
    response_model=NoteOut,
    status_code=status.HTTP_201_CREATED,
    tags=["notes"],
)
def create_note(
    payload: NoteCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Note:
    """Validate, HTML-escape, and persist a note owned by the current user."""
    escaped_content = html.escape(payload.content, quote=True)
    note = Note(owner_id=current_user.id, content=escaped_content)
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@app.post("/api/webhooks/preview", response_model=WebhookPreviewResponse, tags=["webhooks"])
async def preview_webhook(
    payload: WebhookPreviewRequest,
    current_user: User = Depends(get_current_user),
) -> WebhookPreviewResponse:
    """Fetch a bounded preview of an allowlisted, publicly-resolving URL.

    NOTE: ``current_user`` is intentionally part of the signature even though
    it is not read below.  The dependency is the authorization gate; Semgrep's
    custom rule and the live auditor both require it here.
    """
    try:
        host, port, safe_url = _validate_webhook_destination(payload.url)
        # Resolve off the event loop.  Every returned address must be public.
        await asyncio.to_thread(_resolve_public_addresses, host, port)
    except WebhookTargetError as exc:
        # Do not reveal the allowlist, resolver answers, or which policy failed.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL is not permitted",
        ) from exc

    buffered = bytearray()
    truncated = False
    content_type: str | None = None
    upstream_status = 0

    try:
        # The same client must never follow redirects; the explicit request
        # option below keeps that guarantee even if _webhook_client is replaced.
        async with _webhook_client() as client:
            async with client.stream(
                "GET", safe_url, follow_redirects=False
            ) as upstream:
                upstream_status = upstream.status_code
                content_type = upstream.headers.get("content-type")
                async for chunk in upstream.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = WEBHOOK_PREVIEW_BYTES + 1 - len(buffered)
                    if remaining <= 0:
                        break
                    buffered.extend(chunk[:remaining])
                    if len(buffered) > WEBHOOK_PREVIEW_BYTES:
                        truncated = True
                        break
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Webhook target timed out",
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Webhook target could not be reached",
        ) from exc

    preview_bytes = bytes(buffered[:WEBHOOK_PREVIEW_BYTES])
    preview = preview_bytes.decode("utf-8", errors="replace")
    return WebhookPreviewResponse(
        status_code=upstream_status,
        content_type=content_type,
        preview=preview,
        truncated=truncated,
    )


@app.get("/api/notes/export/all")
def export_all_notes(
    db: Session = Depends(get_db),
) -> dict[str, list[dict[str, object]]]:
    """Intentionally vulnerable demo route: missing Depends(get_current_user)."""
    notes = db.scalars(select(Note)).all()
    return {
        "notes": [
            {"id": note.id, "owner_id": note.owner_id, "content": note.content}
            for note in notes
        ]
    }
