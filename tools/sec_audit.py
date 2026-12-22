#!/usr/bin/env python3
"""Live API security auditor for sentinel-fastapi-sec.

The tool is intentionally standalone (httpx + PyJWT, no import of ``app``).
It verifies:

* security headers on the public health endpoint;
* login cookie flags (HttpOnly, Secure, SameSite=Strict);
* JWT ``alg: none`` and expired-token rejection;
* object-level authorization (IDOR) between alice and bob;
* SSRF blocking for cloud metadata, loopback, and RFC1918 targets.

It writes SARIF 2.1.0 containing failed checks (including code locations and
stable fingerprints) and exits 1 when any check fails.

Required environment (never passed on the command line):
  JWT_SECRET              the target's HS256 signing key, used for signed probes
  SENTINEL_SEED_PASSWORD  the seeded alice/bob demo password

Examples:
  JWT_SECRET=... SENTINEL_SEED_PASSWORD=... \\
      python tools/sec_audit.py --target-url http://localhost:8000 --sarif-out results.sarif
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

import httpx
import jwt

AUDIT_VERSION = "1.0.0"
AUDIT_USER_AGENT = f"sentinel-sec-audit/{AUDIT_VERSION}"
JWT_ISSUER = "sentinel-fastapi-sec"
JWT_AUDIENCE = "sentinel-api"
COOKIE_NAME = "sentinel_access_token"
LOGIN_USER = "alice"
SECOND_USER = "bob"
HEALTH_PATH = "/health"
LOGIN_PATH = "/api/auth/login"
NOTE_PATH = "/api/notes/{note_id}"
PROTECTED_NOTE_ID = 1
WEBHOOK_PATH = "/api/webhooks/preview"
MAX_NOTE_ID_SCAN = 25
REQUIRED_ENV_VARS = ("JWT_SECRET", "SENTINEL_SEED_PASSWORD")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SSRF_PROBES = (
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:8000/health",
    "http://10.0.0.1/",
)

_HTTPONLY_RE = re.compile(r"(?:^|;\s*)HttpOnly(?:;|$)", re.IGNORECASE)
_SECURE_RE = re.compile(r"(?:^|;\s*)Secure(?:;|$)", re.IGNORECASE)
_SAMESITE_STRICT_RE = re.compile(
    r"(?:^|;\s*)SameSite=Strict(?:;|$)", re.IGNORECASE
)


@dataclass(frozen=True)
class Rule:
    """A reporting descriptor plus the source location used in SARIF."""

    id: str
    name: str
    short_description: str
    full_description: str
    help_text: str
    file: str
    anchor: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class CheckOutcome:
    """One executed check, successful or not."""

    rule_id: str
    passed: bool
    message: str
    endpoint: str
    check_key: str


RULES: tuple[Rule, ...] = (
    Rule(
        id="SENTINEL-AUDIT-ENV",
        name="AuditEnvironmentIncomplete",
        short_description="Live audit prerequisites are missing",
        full_description=(
            "The live auditor could not perform its signed JWT checks because "
            "JWT_SECRET or SENTINEL_SEED_PASSWORD was absent from its environment."
        ),
        help_text=(
            "Export the same JWT_SECRET and SENTINEL_SEED_PASSWORD used by the target "
            "application, then rerun tools/sec_audit.py. The auditor fails closed instead "
            "of emitting a misleading random-key expiry probe."
        ),
        file="tools/sec_audit.py",
        anchor="REQUIRED_ENV_VARS =",
        security_severity="5.5",
        tags=("security", "audit", "configuration"),
    ),
    Rule(
        id="SENTINEL-AUDIT-TARGET",
        name="AuditTargetUnavailable",
        short_description="The target health endpoint could not be reached",
        full_description=(
            "No HTTP response was received from GET /health, so the remaining live "
            "checks could not be executed."
        ),
        help_text=(
            "Confirm the target URL, that the application is running, and that the "
            "runner can reach it over the network before rerunning the audit."
        ),
        file="tools/sec_audit.py",
        anchor='HEALTH_PATH = "/health"',
        security_severity="5.0",
        tags=("security", "audit", "availability"),
    ),
    Rule(
        id="SENTINEL-AUDIT-ERROR",
        name="AuditInternalError",
        short_description="The auditor could not complete cleanly",
        full_description=(
            "An unexpected condition prevented the auditor from completing its checks. "
            "The failed gate is reported rather than allowing an unobserved pass."
        ),
        help_text=(
            "Review the audit message, verify dependencies and target behavior, and rerun "
            "the tool. A partial or crashed audit must not be treated as a successful scan."
        ),
        file="tools/sec_audit.py",
        anchor="def main(",
        security_severity="5.0",
        tags=("security", "audit"),
    ),
    Rule(
        id="SENTINEL-HEALTH",
        name="HealthcheckFailed",
        short_description="GET /health did not return HTTP 200",
        full_description=(
            "The public health endpoint did not return HTTP 200, indicating the service "
            "is not in a state that can be considered healthy."
        ),
        help_text=(
            "Restore /health to an unauthenticated 200 response. Do not place "
            "authentication on the liveness endpoint."
        ),
        file="app/main.py",
        anchor="def health",
        security_severity="3.5",
        tags=("security", "availability"),
    ),
    Rule(
        id="SENTINEL-HEADER-CSP",
        name="MissingStrictContentSecurityPolicy",
        short_description="Content-Security-Policy does not deny all loads and framing",
        full_description=(
            "The response lacked a Content-Security-Policy or its policy did not set "
            "default-src 'none' and frame-ancestors 'none'."
        ),
        help_text=(
            "Return Content-Security-Policy: default-src 'none'; frame-ancestors 'none' "
            "on every API response. The API is JSON-only and needs no script, style, "
            "image, or frame sources."
        ),
        file="app/security_headers.py",
        anchor="Content-Security-Policy",
        security_severity="6.5",
        tags=("security", "headers", "xss"),
    ),
    Rule(
        id="SENTINEL-HEADER-HSTS",
        name="MissingStrictTransportSecurity",
        short_description="Strict-Transport-Security is missing or has a short max-age",
        full_description=(
            "The response did not include HSTS with a max-age of at least 31536000 "
            "seconds, weakening protection against protocol downgrade and cookie theft."
        ),
        help_text=(
            "Return Strict-Transport-Security: max-age=31536000; includeSubDomains. "
            "The header only takes effect when clients reach the service over HTTPS."
        ),
        file="app/security_headers.py",
        anchor="Strict-Transport-Security",
        security_severity="6.0",
        tags=("security", "headers", "transport"),
    ),
    Rule(
        id="SENTINEL-HEADER-XCTO",
        name="MissingNoSniffHeader",
        short_description="X-Content-Type-Options is missing or not nosniff",
        full_description=(
            "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff a JSON "
            "response into an executable type."
        ),
        help_text="Return X-Content-Type-Options: nosniff on every response.",
        file="app/security_headers.py",
        anchor="X-Content-Type-Options",
        security_severity="5.0",
        tags=("security", "headers", "mime-sniffing"),
    ),
    Rule(
        id="SENTINEL-HEADER-XFO",
        name="MissingFrameDenyHeader",
        short_description="X-Frame-Options is missing or not DENY",
        full_description=(
            "The response could be embedded in a frame by a legacy browser that does "
            "not enforce frame-ancestors, enabling clickjacking."
        ),
        help_text="Return X-Frame-Options: DENY on every response.",
        file="app/security_headers.py",
        anchor="X-Frame-Options",
        security_severity="5.0",
        tags=("security", "headers", "clickjacking"),
    ),
    Rule(
        id="SENTINEL-HEADER-REFERRER",
        name="MissingNoReferrerPolicy",
        short_description="Referrer-Policy is missing or not no-referrer",
        full_description=(
            "The response lacked Referrer-Policy: no-referrer, which can leak URLs "
            "containing sensitive identifiers in the Referer header."
        ),
        help_text="Return Referrer-Policy: no-referrer on every response.",
        file="app/security_headers.py",
        anchor="Referrer-Policy",
        security_severity="3.5",
        tags=("security", "headers", "privacy"),
    ),
    Rule(
        id="SENTINEL-COOKIE-MISSING",
        name="AuthenticationCookieMissing",
        short_description="The login response did not set the JWT cookie",
        full_description=(
            "The login endpoint did not return a Set-Cookie header for the expected "
            "sentinel_access_token cookie, so browser-authenticated sessions fail."
        ),
        help_text=(
            "Set the JWT in an HttpOnly; Secure; SameSite=Strict cookie on successful "
            "login while also returning it in JSON for CLI clients."
        ),
        file="app/main.py",
        anchor="set_cookie",
        security_severity="7.0",
        tags=("security", "authentication", "session"),
    ),
    Rule(
        id="SENTINEL-COOKIE-HTTPONLY",
        name="AuthCookieReadableByScript",
        short_description="The login cookie lacks the HttpOnly attribute",
        full_description=(
            "A JWT cookie without HttpOnly can be read by injected JavaScript, turning "
            "an XSS bug into full session theft."
        ),
        help_text=(
            "Set httponly=True on the login cookie and audit all client-side rendering "
            "so scripts cannot access document.cookie."
        ),
        file="app/main.py",
        anchor="set_cookie",
        security_severity="8.0",
        tags=("security", "authentication", "xss"),
    ),
    Rule(
        id="SENTINEL-COOKIE-SAMESITE",
        name="AuthCookieMissingSameSiteStrict",
        short_description="The login cookie lacks SameSite=Strict",
        full_description=(
            "A cookie without SameSite=Strict can be attached to cross-site requests, "
            "increasing CSRF exposure for cookie-authenticated state-changing endpoints."
        ),
        help_text=(
            "Set samesite='strict' on the login cookie and keep the API JSON-only so "
            "cross-site HTML forms cannot submit the expected content type."
        ),
        file="app/main.py",
        anchor="set_cookie",
        security_severity="7.5",
        tags=("security", "authentication", "csrf"),
    ),
    Rule(
        id="SENTINEL-COOKIE-SECURE",
        name="AuthCookieMissingSecure",
        short_description="The login cookie lacks the Secure attribute",
        full_description=(
            "A cookie without Secure can be sent over plaintext HTTP if a client "
            "downgrades or mistypes a URL, exposing the bearer token to interception."
        ),
        help_text=(
            "Set secure=True on the login cookie and terminate TLS in front of the API "
            "in every non-local deployment."
        ),
        file="app/main.py",
        anchor="set_cookie",
        security_severity="7.5",
        tags=("security", "authentication", "transport"),
    ),
    Rule(
        id="SENTINEL-AUTH-LOGIN",
        name="SeededUserLoginFailed",
        short_description="The auditor could not authenticate as the seeded user",
        full_description=(
            "Login with the seeded credentials failed, so cookie, JWT, IDOR, and SSRF "
            "checks that depend on an authenticated session could not be trusted."
        ),
        help_text=(
            "Verify that SENTINEL_SEED_PASSWORD matches the target, that alice exists, "
            "and that /api/auth/login accepts the JSON credential payload."
        ),
        file="app/main.py",
        anchor="def login",
        security_severity="8.0",
        tags=("security", "authentication"),
    ),
    Rule(
        id="SENTINEL-JWT-ALG-NONE",
        name="JWTAlgNoneAccepted",
        short_description="An alg:none JWT was not rejected with HTTP 401",
        full_description=(
            "The protected note endpoint returned a status other than 401 to an "
            "unsigned JWT whose header advertised alg: none. This is a critical "
            "authentication bypass."
        ),
        help_text=(
            "Verify JWTs with an explicit algorithms=['HS256'] allowlist and require "
            "the exp, iat, iss, aud, and sub claims. Never trust the token's alg header."
        ),
        file="app/auth.py",
        anchor="algorithms=[JWT_ALGORITHM]",
        security_severity="9.5",
        tags=("security", "authentication", "jwt"),
    ),
    Rule(
        id="SENTINEL-JWT-EXPIRED",
        name="ExpiredJWTNotRejected",
        short_description="An expired signed JWT was not rejected with HTTP 401",
        full_description=(
            "The protected note endpoint returned a status other than 401 to a JWT "
            "signed with the target's key whose exp claim was in the past."
        ),
        help_text=(
            "Use PyJWT verification with expiration enabled and require the exp claim. "
            "Before probing expiry, the auditor verifies the login token and a fresh "
            "control token with the supplied key, so a wrong JWT_SECRET cannot create "
            "a false pass."
        ),
        file="app/auth.py",
        anchor='"exp": expires_at',
        security_severity="8.0",
        tags=("security", "authentication", "jwt"),
    ),
    Rule(
        id="SENTINEL-IDOR",
        name="CrossUserNoteAccess",
        short_description="Alice could access Bob's note or the check was inconclusive",
        full_description=(
            "The authenticated alice session was able to read a note owned by bob, or "
            "the auditor could not establish a bob-owned note to test. Both prevent a "
            "trustworthy object-level authorization result."
        ),
        help_text=(
            "Filter note reads by both note id and authenticated owner id, and return "
            "404 for another user's note. Seed one private note per demo user."
        ),
        file="app/main.py",
        anchor="note.owner_id != current_user.id",
        security_severity="8.5",
        tags=("security", "authorization", "idor"),
    ),
    Rule(
        id="SENTINEL-SSRF",
        name="SSRFTargetNotBlocked",
        short_description="A metadata, loopback, or RFC1918 URL was not blocked",
        full_description=(
            "The webhook preview endpoint did not reject one of the hostile URLs with "
            "HTTP 400, 403, or 422, leaving server-side request forgery exposure."
        ),
        help_text=(
            "Reject non-allowlisted domains and all resolved addresses that are not "
            "globally routable. Use follow_redirects=False, disable environment proxies, "
            "bound timeouts and response size, and never return fetched internal data."
        ),
        file="app/main.py",
        anchor="def _resolve_public_addresses",
        security_severity="9.0",
        tags=("security", "ssrf", "webhooks"),
    ),
)

_RULES_BY_ID = {rule.id: rule for rule in RULES}
_PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _outcome(
    rule_id: str,
    passed: bool,
    message: str,
    endpoint: str,
    check_key: str,
) -> CheckOutcome:
    if rule_id not in _RULES_BY_ID:
        raise ValueError(f"unknown audit rule: {rule_id}")
    return CheckOutcome(rule_id, passed, message, endpoint, check_key)


def _parse_directives(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives.setdefault(tokens[0].lower(), []).extend(tokens[1:])
    return directives


def _preview_value(value: str | None, limit: int = 160) -> str:
    if value is None:
        return "<missing>"
    compact = " ".join(value.split())
    if len(compact) > limit:
        return compact[: limit - 3] + "..."
    return compact


def _check_headers(response: httpx.Response) -> list[CheckOutcome]:
    endpoint = HEALTH_PATH
    headers = response.headers
    outcomes: list[CheckOutcome] = []

    csp = headers.get("content-security-policy")
    csp_directives = _parse_directives(csp or "")
    csp_ok = (
        csp is not None
        and csp_directives.get("default-src") == ["'none'"]
        and csp_directives.get("frame-ancestors") == ["'none'"]
    )
    outcomes.append(
        _outcome(
            "SENTINEL-HEADER-CSP",
            csp_ok,
            (
                "Content-Security-Policy sets default-src 'none' and frame-ancestors 'none'."
                if csp_ok
                else "Content-Security-Policy must set default-src 'none' and "
                f"frame-ancestors 'none'; found {_preview_value(csp)}."
            ),
            endpoint,
            "header-csp",
        )
    )

    hsts = headers.get("strict-transport-security")
    hsts_ages: list[int] = []
    for hsts_part in (hsts or "").split(";"):
        name, separator, raw_age = hsts_part.strip().partition("=")
        if separator and name.strip().lower() == "max-age":
            try:
                hsts_ages.append(int(raw_age.strip()))
            except ValueError:
                hsts_ages.append(-1)
    hsts_max_age: int | None = hsts_ages[0] if len(hsts_ages) == 1 else None
    hsts_ok = hsts_max_age is not None and hsts_max_age >= 31_536_000
    outcomes.append(
        _outcome(
            "SENTINEL-HEADER-HSTS",
            hsts_ok,
            (
                f"Strict-Transport-Security max-age is {hsts_max_age}."
                if hsts_ok
                else "Strict-Transport-Security is missing or max-age is below 31536000; "
                f"found {_preview_value(hsts)}."
            ),
            endpoint,
            "header-hsts",
        )
    )

    xcto = headers.get("x-content-type-options")
    xcto_ok = xcto is not None and xcto.strip().lower() == "nosniff"
    outcomes.append(
        _outcome(
            "SENTINEL-HEADER-XCTO",
            xcto_ok,
            (
                "X-Content-Type-Options is nosniff."
                if xcto_ok
                else "X-Content-Type-Options must be nosniff; "
                f"found {_preview_value(xcto)}."
            ),
            endpoint,
            "header-xcto",
        )
    )

    xfo = headers.get("x-frame-options")
    xfo_ok = xfo is not None and xfo.strip().lower() == "deny"
    outcomes.append(
        _outcome(
            "SENTINEL-HEADER-XFO",
            xfo_ok,
            (
                "X-Frame-Options is DENY."
                if xfo_ok
                else f"X-Frame-Options must be DENY; found {_preview_value(xfo)}."
            ),
            endpoint,
            "header-xfo",
        )
    )

    referrer = headers.get("referrer-policy")
    referrer_ok = referrer is not None and referrer.strip().lower() == "no-referrer"
    outcomes.append(
        _outcome(
            "SENTINEL-HEADER-REFERRER",
            referrer_ok,
            (
                "Referrer-Policy is no-referrer."
                if referrer_ok
                else "Referrer-Policy must be no-referrer; "
                f"found {_preview_value(referrer)}."
            ),
            endpoint,
            "header-referrer",
        )
    )
    return outcomes


def _matching_cookie(
    set_cookie_headers: list[str],
    token: str,
) -> str | None:
    prefix = f"{COOKIE_NAME}={token}"
    for header_value in set_cookie_headers:
        if header_value.startswith(prefix):
            return header_value
    return None


def _check_cookie(response: httpx.Response, token: str) -> list[CheckOutcome]:
    endpoint = LOGIN_PATH
    cookie_header = _matching_cookie(response.headers.get_list("set-cookie"), token)

    if cookie_header is None:
        return [
            _outcome(
                "SENTINEL-COOKIE-MISSING",
                False,
                "Login succeeded but did not set the expected access-token cookie.",
                endpoint,
                "cookie-missing",
            )
        ]

    outcomes: list[CheckOutcome] = []
    httponly_ok = bool(_HTTPONLY_RE.search(cookie_header))
    outcomes.append(
        _outcome(
            "SENTINEL-COOKIE-HTTPONLY",
            httponly_ok,
            (
                "The authentication cookie is HttpOnly."
                if httponly_ok
                else "The authentication cookie is missing the HttpOnly attribute."
            ),
            endpoint,
            "cookie-httponly",
        )
    )

    samesite_ok = bool(_SAMESITE_STRICT_RE.search(cookie_header))
    outcomes.append(
        _outcome(
            "SENTINEL-COOKIE-SAMESITE",
            samesite_ok,
            (
                "The authentication cookie is SameSite=Strict."
                if samesite_ok
                else "The authentication cookie is missing SameSite=Strict."
            ),
            endpoint,
            "cookie-samesite",
        )
    )

    secure_ok = bool(_SECURE_RE.search(cookie_header))
    outcomes.append(
        _outcome(
            "SENTINEL-COOKIE-SECURE",
            secure_ok,
            (
                "The authentication cookie is Secure."
                if secure_ok
                else "The authentication cookie is missing the Secure attribute."
            ),
            endpoint,
            "cookie-secure",
        )
    )
    return outcomes


def _decode_verified(token: str, jwt_secret: str) -> dict[str, Any] | None:
    """Verify the login token with the supplied key before trusting its claims.

    The auditor needs the claims to build realistic alg:none and expired-token
    probes.  Decoding without verification would make the audit itself an
    anti-pattern, so a wrong/missing target key fails closed here.
    """
    try:
        claims = jwt.decode(
            token,
            jwt_secret,
            algorithms=["HS256"],
            audience=JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError:
        return None
    if not isinstance(claims, dict):
        return None
    return claims


def _b64url_json(value: dict[str, Any]) -> str:
    encoded = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


def _make_alg_none_token(claims: dict[str, Any]) -> str:
    header = _b64url_json({"alg": "none", "typ": "JWT"})
    body = _b64url_json(claims)
    return f"{header}.{body}."


def _check_jwt(
    client: httpx.Client,
    token: str,
    claims: dict[str, Any] | None,
    jwt_secret: str,
) -> list[CheckOutcome]:
    endpoint = NOTE_PATH.format(note_id=PROTECTED_NOTE_ID)
    if claims is None:
        return [
            _outcome(
                "SENTINEL-JWT-ALG-NONE",
                False,
                "The issued login token could not be decoded, so the alg:none probe was inconclusive.",
                endpoint,
                "jwt-alg-none",
            ),
            _outcome(
                "SENTINEL-JWT-EXPIRED",
                False,
                "The issued login token could not be decoded, so the expiry probe was inconclusive.",
                endpoint,
                "jwt-expired",
            ),
        ]

    outcomes: list[CheckOutcome] = []
    now = int(time.time())

    # Probe 1: unsigned token with alg:none.  Keep all other claims realistic so a
    # parser that trusts the header would treat it as a valid session.
    try:
        none_claims = dict(claims)
        none_claims["iat"] = now
        none_claims["exp"] = now + 300
        none_claims["jti"] = secrets.token_urlsafe(16)
        alg_none = _make_alg_none_token(none_claims)
        response = client.get(endpoint, headers={"Authorization": f"Bearer {alg_none}"})
        alg_none_passed = response.status_code == 401
        outcomes.append(
            _outcome(
                "SENTINEL-JWT-ALG-NONE",
                alg_none_passed,
                (
                    "The alg:none token was rejected with HTTP 401."
                    if alg_none_passed
                    else "The alg:none token was not rejected with HTTP 401 "
                    f"(got HTTP {response.status_code})."
                ),
                endpoint,
                "jwt-alg-none",
            )
        )
    except Exception as exc:  # defensive: still produce a SARIF result
        outcomes.append(
            _outcome(
                "SENTINEL-JWT-ALG-NONE",
                False,
                f"The alg:none probe could not complete ({type(exc).__name__}).",
                endpoint,
                "jwt-alg-none",
            )
        )

    # Probe 2: expired token signed with the target key.  First prove that a
    # fresh token signed with the same key is accepted.  That prevents a wrong
    # JWT_SECRET from producing a false "expired token rejected" pass.
    try:
        control_claims = dict(claims)
        control_claims["iat"] = now
        control_claims["exp"] = now + 300
        control_claims["jti"] = secrets.token_urlsafe(16)
        control_token = jwt.encode(control_claims, jwt_secret, algorithm="HS256")
        control_response = client.get(
            endpoint, headers={"Authorization": f"Bearer {control_token}"}
        )
        if control_response.status_code != 200:
            outcomes.append(
                _outcome(
                    "SENTINEL-JWT-EXPIRED",
                    False,
                    "Expiry check was inconclusive: a fresh control token signed with the "
                    "supplied JWT_SECRET was not accepted with HTTP 200 "
                    f"(got HTTP {control_response.status_code}).",
                    endpoint,
                    "jwt-expired",
                )
            )
            return outcomes

        expired_claims = dict(claims)
        expired_claims["iat"] = now - 7200
        expired_claims["exp"] = now - 3600
        expired_claims["jti"] = secrets.token_urlsafe(16)
        expired_token = jwt.encode(expired_claims, jwt_secret, algorithm="HS256")
        response = client.get(endpoint, headers={"Authorization": f"Bearer {expired_token}"})
        expired_passed = response.status_code == 401
        outcomes.append(
            _outcome(
                "SENTINEL-JWT-EXPIRED",
                expired_passed,
                (
                    "The expired token was rejected with HTTP 401 after a control token passed."
                    if expired_passed
                    else "The expired token was not rejected with HTTP 401 "
                    f"(got HTTP {response.status_code})."
                ),
                endpoint,
                "jwt-expired",
            )
        )
    except Exception as exc:  # defensive: still produce a SARIF result
        outcomes.append(
            _outcome(
                "SENTINEL-JWT-EXPIRED",
                False,
                f"The expiry probe could not complete ({type(exc).__name__}).",
                endpoint,
                "jwt-expired",
            )
        )

    return outcomes


def _login(client: httpx.Client, username: str, password: str) -> httpx.Response:
    return client.post(
        LOGIN_PATH,
        json={"username": username, "password": password},
        headers={"Accept": "application/json"},
    )


def _response_token(response: httpx.Response) -> str | None:
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    token = payload.get("access_token") if isinstance(payload, dict) else None
    return token if isinstance(token, str) and token else None


def _check_idor(
    client: httpx.Client,
    alice_claims: dict[str, Any],
    password: str,
    jwt_secret: str,
) -> list[CheckOutcome]:
    endpoint = NOTE_PATH
    try:
        alice_id = int(str(alice_claims.get("sub")))
    except (TypeError, ValueError):
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                "IDOR check was inconclusive: the alice token has no usable sub claim.",
                endpoint,
                "idor",
            )
        ]

    try:
        bob_login = _login(client, SECOND_USER, password)
    except httpx.HTTPError as exc:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                f"IDOR check was inconclusive: bob login request failed ({type(exc).__name__}).",
                endpoint,
                "idor",
            )
        ]

    bob_token = _response_token(bob_login)
    if bob_token is None:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                "IDOR check was inconclusive: login as bob failed "
                f"(HTTP {bob_login.status_code}).",
                endpoint,
                "idor",
            )
        ]

    bob_claims = _decode_verified(bob_token, jwt_secret)
    try:
        bob_id = int(str((bob_claims or {}).get("sub")))
    except (TypeError, ValueError):
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                "IDOR check was inconclusive: the bob token has no usable sub claim.",
                endpoint,
                "idor",
            )
        ]

    bob_note_id: int | None = None
    for note_id in range(1, MAX_NOTE_ID_SCAN + 1):
        try:
            response = client.get(
                NOTE_PATH.format(note_id=note_id),
                headers={"Authorization": f"Bearer {bob_token}"},
            )
        except httpx.HTTPError:
            continue
        if response.status_code != 200:
            continue
        try:
            note_data = response.json()
        except ValueError:
            continue
        if isinstance(note_data, dict) and note_data.get("owner_id") == bob_id:
            bob_note_id = note_id
            break

    if bob_note_id is None:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                "IDOR check was inconclusive: no note owned by bob was found in the "
                f"first {MAX_NOTE_ID_SCAN} note IDs.",
                endpoint,
                "idor",
            )
        ]

    endpoint = NOTE_PATH.format(note_id=bob_note_id)

    try:
        alice_login = _login(client, LOGIN_USER, password)
    except httpx.HTTPError as exc:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                f"IDOR check was inconclusive: alice login request failed ({type(exc).__name__}).",
                endpoint,
                f"idor-{bob_note_id}",
            )
        ]
    alice_token = _response_token(alice_login)
    if alice_token is None:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                "IDOR check was inconclusive: login as alice failed "
                f"(HTTP {alice_login.status_code}).",
                endpoint,
                f"idor-{bob_note_id}",
            )
        ]

    try:
        response = client.get(
            endpoint, headers={"Authorization": f"Bearer {alice_token}"}
        )
    except httpx.HTTPError as exc:
        return [
            _outcome(
                "SENTINEL-IDOR",
                False,
                f"IDOR request failed ({type(exc).__name__}).",
                endpoint,
                f"idor-{bob_note_id}",
            )
        ]

    # 403 and 404 are both valid object-level denials.  A 401 would mean alice's
    # session failed and is not a pass for an authorization test.  A 200 means
    # alice read bob's note and must fail the audit.
    passed = response.status_code in (403, 404)
    if passed:
        message = (
            f"Alice was denied access to bob's note {bob_note_id} "
            f"(HTTP {response.status_code})."
        )
    elif response.status_code == 200:
        message = (
            f"IDOR: alice read bob's note {bob_note_id} (HTTP 200). "
            "The endpoint returned another user's note."
        )
    else:
        message = (
            f"Unexpected HTTP {response.status_code} when alice requested bob's note "
            f"{bob_note_id}; expected 403 or 404."
        )
    return [
        _outcome(
            "SENTINEL-IDOR",
            passed,
            message,
            endpoint,
            f"idor-{bob_note_id}-alice-{alice_id}-bob-{bob_id}",
        )
    ]


def _check_ssrf(client: httpx.Client, alice_token: str) -> list[CheckOutcome]:
    outcomes: list[CheckOutcome] = []
    for target_url in SSRF_PROBES:
        try:
            response = client.post(
                WEBHOOK_PATH,
                headers={"Authorization": f"Bearer {alice_token}"},
                json={"url": target_url},
            )
        except httpx.HTTPError as exc:
            outcomes.append(
                _outcome(
                    "SENTINEL-SSRF",
                    False,
                    f"SSRF probe for {target_url} could not complete ({type(exc).__name__}); "
                    "it cannot be counted as blocked.",
                    WEBHOOK_PATH,
                    f"ssrf-{target_url}",
                )
            )
            continue

        # 400 is the application's explicit policy rejection.  403 is also a valid
        # denylist response; 422 is accepted when schema validation blocks the URL.
        # 401, 404, and 405 are not passes: they do not show that SSRF was blocked.
        passed = response.status_code in (400, 403, 422)
        outcomes.append(
            _outcome(
                "SENTINEL-SSRF",
                passed,
                (
                    f"SSRF probe {target_url} was blocked (HTTP {response.status_code})."
                    if passed
                    else f"SSRF probe {target_url} was NOT blocked with HTTP 400/403/422 "
                    f"(got HTTP {response.status_code})."
                ),
                WEBHOOK_PATH,
                f"ssrf-{target_url}",
            )
        )
    return outcomes


def _check_environment() -> list[CheckOutcome]:
    missing = [name for name in REQUIRED_ENV_VARS if not os.getenv(name)]
    if missing:
        return [
            _outcome(
                "SENTINEL-AUDIT-ENV",
                False,
                "Missing required environment variable(s): "
                + ", ".join(missing)
                + ". Export the target's JWT_SECRET and SENTINEL_SEED_PASSWORD.",
                "/",
                "audit-env",
            )
        ]
    return []


def run_audit(target_url: str, timeout: float = 15.0) -> list[CheckOutcome]:
    """Execute all checks and return every outcome (passes included)."""
    environment_failures = _check_environment()
    if environment_failures:
        return environment_failures

    jwt_secret = os.environ["JWT_SECRET"]
    seed_password = os.environ["SENTINEL_SEED_PASSWORD"]

    with httpx.Client(
        base_url=target_url,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": AUDIT_USER_AGENT, "Accept": "application/json"},
    ) as client:
        try:
            health_response = client.get(HEALTH_PATH)
        except httpx.HTTPError as exc:
            return [
                _outcome(
                    "SENTINEL-AUDIT-TARGET",
                    False,
                    f"GET {HEALTH_PATH} at {target_url} failed ({type(exc).__name__}). "
                    "No live checks were completed.",
                    HEALTH_PATH,
                    "target-unreachable",
                )
            ]

        outcomes: list[CheckOutcome] = [
            _outcome(
                "SENTINEL-HEALTH",
                health_response.status_code == 200,
                (
                    "GET /health is public and returned HTTP 200."
                    if health_response.status_code == 200
                    else f"GET /health returned HTTP {health_response.status_code}; expected 200."
                ),
                HEALTH_PATH,
                "health",
            )
        ]
        outcomes.extend(_check_headers(health_response))

        try:
            login_response = _login(client, LOGIN_USER, seed_password)
        except httpx.HTTPError as exc:
            outcomes.append(
                _outcome(
                    "SENTINEL-AUTH-LOGIN",
                    False,
                    f"Login request for {LOGIN_USER} failed ({type(exc).__name__}).",
                    LOGIN_PATH,
                    "login",
                )
            )
            return outcomes

        token = _response_token(login_response)
        if token is None:
            outcomes.append(
                _outcome(
                    "SENTINEL-AUTH-LOGIN",
                    False,
                    f"Login as {LOGIN_USER} failed (HTTP {login_response.status_code}); "
                    "authenticated checks could not run.",
                    LOGIN_PATH,
                    "login",
                )
            )
            return outcomes

        outcomes.append(
            _outcome(
                "SENTINEL-AUTH-LOGIN",
                True,
                f"Login as {LOGIN_USER} returned an access token.",
                LOGIN_PATH,
                "login",
            )
        )
        outcomes.extend(_check_cookie(login_response, token))

        claims = _decode_verified(token, jwt_secret)
        outcomes.extend(_check_jwt(client, token, claims, jwt_secret))

        if claims is not None:
            outcomes.extend(
                _check_idor(client, claims, seed_password, jwt_secret)
            )
        else:
            outcomes.append(
                _outcome(
                    "SENTINEL-IDOR",
                    False,
                    "IDOR check was inconclusive because the issued token could not be decoded.",
                    NOTE_PATH.format(note_id=PROTECTED_NOTE_ID),
                    "idor",
                )
            )

        outcomes.extend(_check_ssrf(client, token))
        return outcomes


def _source_region(rule: Rule) -> dict[str, Any]:
    """Locate an anchor in project source for a useful code-scanning location."""
    path = _PROJECT_ROOT / rule.file
    line_number = 1
    line_text = ""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    if lines:
        for index, line in enumerate(lines, start=1):
            if rule.anchor in line:
                line_number = index
                line_text = line
                break
        else:
            line_text = lines[0]
    return {
        "startLine": line_number,
        "startColumn": 1,
        "endLine": line_number,
        "endColumn": max(2, len(line_text) + 1),
    }


def _rule_descriptor(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.short_description},
        "fullDescription": {"text": rule.full_description},
        "help": {"text": rule.help_text},
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": list(rule.tags),
            "precision": "high",
            "security-severity": rule.security_severity,
        },
    }


def build_sarif(outcomes: Sequence[CheckOutcome]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document containing only failed checks."""
    failed = [outcome for outcome in outcomes if not outcome.passed]
    rule_indexes = {rule.id: index for index, rule in enumerate(RULES)}
    results: list[dict[str, Any]] = []

    for outcome in failed:
        rule = _RULES_BY_ID[outcome.rule_id]
        fingerprint = hashlib.sha256(
            f"{outcome.rule_id}|{outcome.check_key}".encode("utf-8")
        ).hexdigest()[:16]
        results.append(
            {
                "ruleId": rule.id,
                "ruleIndex": rule_indexes[rule.id],
                "level": "error",
                "message": {"text": outcome.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": rule.file},
                            "region": _source_region(rule),
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f"{fingerprint}:1"
                },
                "properties": {
                    "endpoint": outcome.endpoint,
                    "check": outcome.check_key,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sentinel-sec-audit",
                        "semanticVersion": AUDIT_VERSION,
                        "rules": [_rule_descriptor(rule) for rule in RULES],
                    }
                },
                "automationDetails": {"id": "sentinel-live-audit/"},
                "results": results,
            }
        ],
    }


def write_sarif(path: Path, outcomes: Sequence[CheckOutcome]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(build_sarif(outcomes), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number") from exc
    if not 1.0 <= timeout <= 120.0:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 120 seconds")
    return timeout


def _target_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise argparse.ArgumentTypeError("target must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise argparse.ArgumentTypeError("target URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError("target URL must not contain a query or fragment")
    return value.rstrip("/")


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run live security checks against sentinel-fastapi-sec and write SARIF 2.1.0."
        )
    )
    parser.add_argument(
        "--target-url",
        required=True,
        type=_target_url,
        help="Base URL of the running API (for example http://localhost:8000).",
    )
    parser.add_argument(
        "--sarif-out",
        type=Path,
        default=Path("results.sarif"),
        help="Where to write SARIF output (default: results.sarif).",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_timeout,
        default=15.0,
        help="Per-request timeout in seconds (default: 15).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        outcomes = run_audit(args.target_url, args.timeout)
    except Exception as exc:  # the gate must still emit SARIF and fail
        outcomes = [
            _outcome(
                "SENTINEL-AUDIT-ERROR",
                False,
                f"The audit could not complete: {type(exc).__name__}: {exc}",
                "/",
                "unhandled-audit-error",
            )
        ]

    try:
        write_sarif(args.sarif_out, outcomes)
    except OSError as exc:
        print(f"ERROR: could not write SARIF to {args.sarif_out}: {exc}", file=sys.stderr)
        return 1

    for outcome in outcomes:
        state = "PASS" if outcome.passed else "FAIL"
        print(f"[{state}] {outcome.rule_id}: {outcome.message}")

    failed = [outcome for outcome in outcomes if not outcome.passed]
    if failed:
        print(
            f"{len(failed)} of {len(outcomes)} checks failed; "
            f"SARIF written to {args.sarif_out}",
            file=sys.stderr,
        )
        return 1

    print(f"All {len(outcomes)} checks passed; SARIF written to {args.sarif_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
