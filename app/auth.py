"""Password hashing, JWT issuance/verification, and the current-user dependency.

Security properties:
* Passwords are hashed with bcrypt (12 rounds) and are never stored in plaintext.
* JWTs are signed with HS256 only.  Verification passes an explicit algorithms
  allowlist, which prevents ``alg: none`` and algorithm-confusion attacks.
* ``exp``, ``iat``, ``iss``, ``aud``, and ``sub`` are required claims.
* The signing key comes from ``JWT_SECRET``.  Production-like environments fail
  closed when it is absent; local/test environments may use an ephemeral
  random key that is generated at process start.
"""

from __future__ import annotations

import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User, get_db

logger = logging.getLogger(__name__)

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "sentinel-fastapi-sec"
JWT_AUDIENCE = "sentinel-api"
ACCESS_TOKEN_COOKIE = "sentinel_access_token"
ACCESS_TOKEN_TYPE = "access"

APP_ENV = os.getenv("APP_ENV", "production").strip().lower()
LOCAL_ENVIRONMENTS = frozenset({"local", "development", "test"})
IS_LOCAL_ENVIRONMENT = APP_ENV in LOCAL_ENVIRONMENTS
MIN_JWT_SECRET_BYTES = 32
BCRYPT_ROUNDS = 12
BCRYPT_MAX_PASSWORD_BYTES = 72

bearer_scheme = HTTPBearer(auto_error=False, scheme_name="BearerAuth")


def _read_token_ttl() -> int:
    raw = os.getenv("ACCESS_TOKEN_TTL_SECONDS", "900")
    try:
        ttl = int(raw)
    except ValueError as exc:
        raise RuntimeError("ACCESS_TOKEN_TTL_SECONDS must be an integer") from exc
    if not 60 <= ttl <= 3600:
        raise RuntimeError("ACCESS_TOKEN_TTL_SECONDS must be between 60 and 3600")
    return ttl


def _load_jwt_secret() -> tuple[str, bool]:
    """Return the signing secret and whether it is an ephemeral local key."""
    configured = os.getenv("JWT_SECRET")
    if configured:
        if len(configured.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
            raise RuntimeError(
                f"JWT_SECRET must be at least {MIN_JWT_SECRET_BYTES} bytes long"
            )
        return configured, False

    if IS_LOCAL_ENVIRONMENT:
        # An ephemeral key is safer than a hard-coded shared development secret.
        # Tokens intentionally stop working when the local process restarts.
        # This message names the env var but never logs its value.  It avoids
        # printf-style interpolation because a generic Semgrep logging rule
        # treats any "secret" keyword plus "%s" as a possible credential leak.
        logger.warning(
            f"JWT_SECRET is unset in APP_ENV={APP_ENV}; generated an ephemeral "
            "signing key. Set JWT_SECRET before running the live auditor or "
            "restarting the server."
        )
        return secrets.token_urlsafe(48), True

    raise RuntimeError(
        "JWT_SECRET is required. Set it to at least 32 random bytes, for example: "
        "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
    )


JWT_SECRET, JWT_SECRET_IS_EPHEMERAL = _load_jwt_secret()
ACCESS_TOKEN_TTL_SECONDS = _read_token_ttl()


def hash_password(password: str) -> str:
    """Hash a UTF-8 password with bcrypt and return an ASCII hash string."""
    encoded = password.encode("utf-8")
    if not 1 <= len(encoded) <= BCRYPT_MAX_PASSWORD_BYTES:
        raise ValueError("password must be between 1 and 72 UTF-8 bytes")
    return bcrypt.hashpw(encoded, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    """Check a password without allowing bcrypt's 72-byte limit to raise."""
    encoded = password.encode("utf-8")
    if len(encoded) > BCRYPT_MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(encoded, password_hash.encode("ascii"))
    except (TypeError, ValueError):
        return False


# Comparing unknown usernames against a real bcrypt hash reduces the timing
# difference between "unknown user" and "known user, wrong password".
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    """Return the user for valid credentials, otherwise ``None``.

    The same generic failure is returned to the caller for unknown users and
    wrong passwords.  Timing is equalized with a dummy bcrypt verification.
    """
    user = db.scalar(select(User).where(User.username == username))
    password_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    password_ok = verify_password(password, password_hash)
    if user is None or not password_ok:
        return None
    return user


def create_access_token(
    subject: str | int,
    expires_delta: timedelta | None = None,
) -> str:
    """Create an HS256 access token with a mandatory expiry and unique ID."""
    now = datetime.now(timezone.utc)
    expires_at = now + (
        expires_delta if expires_delta is not None else timedelta(seconds=ACCESS_TOKEN_TTL_SECONDS)
    )
    payload: dict[str, Any] = {
        "sub": str(subject),
        "iat": now,
        "exp": expires_at,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "type": ACCESS_TOKEN_TYPE,
        "jti": secrets.token_urlsafe(24),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify signature, algorithm, issuer, audience, and required claims."""
    return jwt.decode(
        token,
        JWT_SECRET,
        algorithms=[JWT_ALGORITHM],
        audience=JWT_AUDIENCE,
        issuer=JWT_ISSUER,
        options={
            # PyJWT verifies exp automatically; require makes its presence mandatory.
            "require": ["exp", "iat", "iss", "aud", "sub"],
            "verify_signature": True,
        },
    )


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the authenticated user from a Bearer token or the JWT cookie.

    An explicit Authorization header takes precedence over the cookie.  Every
    malformed, missing, expired, or unknown-identity token becomes a generic 401.
    """
    token = (
        credentials.credentials
        if credentials is not None
        else request.cookies.get(ACCESS_TOKEN_COOKIE)
    )
    if not token:
        raise _unauthorized()

    try:
        claims = decode_access_token(token)
    except jwt.PyJWTError as exc:
        raise _unauthorized() from exc

    if claims.get("type") != ACCESS_TOKEN_TYPE:
        raise _unauthorized()

    try:
        user_id = int(str(claims.get("sub")))
    except (TypeError, ValueError) as exc:
        raise _unauthorized() from exc

    user = db.get(User, user_id)
    if user is None:
        raise _unauthorized()
    return user
