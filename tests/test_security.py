"""Security regression tests for sentinel-fastapi-sec.

Environment is configured before importing the application so the suite is
self-contained and never depends on a developer's shell secrets.  No literal
credentials are stored here: both secrets are generated per test process.
"""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import socket
from datetime import timedelta
from typing import Any

# Configure the app before importing it.
os.environ["APP_ENV"] = "test"
os.environ["JWT_SECRET"] = secrets.token_urlsafe(48)
os.environ["SENTINEL_SEED_PASSWORD"] = secrets.token_urlsafe(24)
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["WEBHOOK_ALLOWED_DOMAINS"] = "example.com,www.example.com"

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.main as main
from app import auth
from app.main import (
    app,
    WebhookTargetError,
    _is_global_address,
    _resolve_public_addresses,
)
from app.models import Note, SessionLocal, User
from tools import sec_audit

SEED_PASSWORD = os.environ["SENTINEL_SEED_PASSWORD"]
AUTH_COOKIE = auth.ACCESS_TOKEN_COOKIE
ALICE_NOTE_ID = 1
BOB_NOTE_ID = 2


@pytest.fixture(scope="module")
def client() -> TestClient:
    # HTTPS base URL is required to exercise the Secure cookie over the test transport.
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def _clean_cookie_jar(client: TestClient) -> Any:
    client.cookies.clear()
    yield
    client.cookies.clear()


def _login(client: TestClient, username: str, *, keep_cookie: bool = False) -> tuple[Any, str]:
    response = client.post(
        "/api/auth/login",
        json={"username": username, "password": SEED_PASSWORD},
    )
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    if not keep_cookie:
        client.cookies.clear()
    return response, token


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _user_id(username: str) -> int:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.username == username))
        assert user is not None
        return user.id


def _b64url(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _alg_none_token(claims: dict[str, Any]) -> str:
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    body = _b64url(json.dumps(claims).encode("utf-8"))
    return f"{header}.{body}."


def _verified_claims(token: str) -> dict[str, Any]:
    """Decode a login token legitimately so tests can build tampered variants."""
    return jwt.decode(
        token,
        auth.JWT_SECRET,
        algorithms=[auth.JWT_ALGORITHM],
        audience=auth.JWT_AUDIENCE,
        issuer=auth.JWT_ISSUER,
    )


def test_startup_seeds_two_users_and_hashes_passwords() -> None:
    with SessionLocal() as db:
        users = db.scalars(select(User).order_by(User.username)).all()
        assert [user.username for user in users] == ["alice", "bob"]
        for user in users:
            assert user.password_hash != SEED_PASSWORD
            assert user.password_hash.startswith("$2")
            assert SEED_PASSWORD not in user.password_hash
            note = db.scalar(select(Note).where(Note.owner_id == user.id))
            assert note is not None
            assert note.owner_id == user.id


def test_health_is_public_and_sets_hardened_headers(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

    assert response.headers["content-security-policy"] == (
        "default-src 'none'; frame-ancestors 'none'"
    )
    assert response.headers["strict-transport-security"] == (
        "max-age=31536000; includeSubDomains"
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_security_headers_are_present_on_errors(client: TestClient) -> None:
    response = client.get("/api/notes/1")
    assert response.status_code == 401
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"].startswith("default-src 'none'")
    assert response.headers["strict-transport-security"].startswith("max-age=")


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_local_docs_csp_allows_only_required_ui_assets(
    client: TestClient,
    path: str,
) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]

    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'unsafe-inline' https://cdn.jsdelivr.net" in csp
    assert "style-src 'unsafe-inline' https://cdn.jsdelivr.net" in csp
    assert "style-src 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com" in csp
    assert "font-src https://cdn.jsdelivr.net data: https://fonts.gstatic.com" in csp
    assert "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp

    # The OpenAPI document and all API responses keep the strict JSON-only policy.
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert openapi.headers["content-security-policy"] == (
        "default-src 'none'; frame-ancestors 'none'"
    )


def test_login_sets_httponly_secure_strict_cookie_and_returns_token(client: TestClient) -> None:
    response, token = _login(client, "alice", keep_cookie=True)
    payload = response.json()
    assert payload["token_type"] == "bearer"
    assert payload["expires_in"] == auth.ACCESS_TOKEN_TTL_SECONDS

    set_cookie = response.headers.get("set-cookie", "")
    assert set_cookie.startswith(f"{AUTH_COOKIE}=")
    assert "HttpOnly" in set_cookie
    assert re.search(r"SameSite=strict", set_cookie, flags=re.IGNORECASE)
    assert re.search(r"(?:^|;\s*)Secure(?:;|$)", set_cookie, flags=re.IGNORECASE)
    assert "Path=/" in set_cookie
    assert f"Max-Age={auth.ACCESS_TOKEN_TTL_SECONDS}" in set_cookie

    # The cookie authenticates without any Authorization header.
    cookie_response = client.get("/api/notes/1")
    assert cookie_response.status_code == 200
    assert cookie_response.json()["id"] == ALICE_NOTE_ID

    # A Bearer token works even though clients targeting HTTP must use the JSON token.
    client.cookies.clear()
    bearer_response = client.get("/api/notes/1", headers=_bearer(token))
    assert bearer_response.status_code == 200


def test_login_failure_is_generic_and_sets_no_cookie(client: TestClient) -> None:
    alice_failure = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": secrets.token_urlsafe(16)},
    )
    unknown_failure = client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": secrets.token_urlsafe(16)},
    )

    assert alice_failure.status_code == 401
    assert unknown_failure.status_code == 401
    assert alice_failure.json()["detail"] == unknown_failure.json()["detail"]
    assert "set-cookie" not in alice_failure.headers
    assert "set-cookie" not in unknown_failure.headers
    assert alice_failure.json()["detail"] == "Invalid username or password"


def test_login_rejects_overlong_passwords_and_unknown_fields(client: TestClient) -> None:
    too_long = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "a" * 73},
    )
    extra_field = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": SEED_PASSWORD, "is_admin": True},
    )
    assert too_long.status_code == 422
    assert extra_field.status_code == 422


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("get", "/api/notes/1", None),
        ("post", "/api/notes", {"content": "hello"}),
        ("post", "/api/webhooks/preview", {"url": "https://example.com/"}),
    ],
)
def test_business_endpoints_require_authentication(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    kwargs: dict[str, Any] = {}
    if body is not None:
        kwargs["json"] = body
    response = client.request(method, path, **kwargs)
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_notes_enforce_object_level_ownership(client: TestClient) -> None:
    _, alice_token = _login(client, "alice")
    _, bob_token = _login(client, "bob")
    alice_id = _user_id("alice")
    bob_id = _user_id("bob")

    alice_note = client.get(f"/api/notes/{ALICE_NOTE_ID}", headers=_bearer(alice_token))
    assert alice_note.status_code == 200
    assert alice_note.json()["owner_id"] == alice_id

    # Alice must not be able to read Bob's seeded note.  The server returns 404
    # rather than 403 so note IDs cannot be enumerated across tenants.
    idor_attempt = client.get(f"/api/notes/{BOB_NOTE_ID}", headers=_bearer(alice_token))
    assert idor_attempt.status_code == 404
    assert idor_attempt.json()["detail"] == "Note not found"

    bob_note = client.get(f"/api/notes/{BOB_NOTE_ID}", headers=_bearer(bob_token))
    assert bob_note.status_code == 200
    assert bob_note.json()["owner_id"] == bob_id

    missing = client.get("/api/notes/999999", headers=_bearer(alice_token))
    assert missing.status_code == 404


def test_note_creation_escapes_html_before_storage(client: TestClient) -> None:
    _, alice_token = _login(client, "alice")
    alice_id = _user_id("alice")
    raw_content = '<img src=x onerror="alert(1)"> & <script>alert(2)</script>'
    expected = html.escape(raw_content, quote=True)

    response = client.post(
        "/api/notes",
        headers=_bearer(alice_token),
        json={"content": raw_content},
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["owner_id"] == alice_id
    assert payload["content"] == expected
    assert "<img" not in payload["content"]
    assert "<script" not in payload["content"]

    fetched = client.get(f"/api/notes/{payload['id']}", headers=_bearer(alice_token))
    assert fetched.status_code == 200
    assert fetched.json()["content"] == expected

    with SessionLocal() as db:
        stored = db.get(Note, payload["id"])
        assert stored is not None
        assert stored.content == expected


@pytest.mark.parametrize("content", ["", "   \n\t  ", "x" * 5001])
def test_note_creation_rejects_invalid_content(client: TestClient, content: str) -> None:
    _, alice_token = _login(client, "alice")
    response = client.post(
        "/api/notes",
        headers=_bearer(alice_token),
        json={"content": content},
    )
    assert response.status_code == 422


def test_note_creation_rejects_mass_assignment(client: TestClient) -> None:
    _, alice_token = _login(client, "alice")
    response = client.post(
        "/api/notes",
        headers=_bearer(alice_token),
        json={"content": "legitimate note", "owner_id": _user_id("bob")},
    )
    assert response.status_code == 422


def test_jwt_alg_none_is_rejected(client: TestClient) -> None:
    _, token = _login(client, "alice")
    claims = _verified_claims(token)
    forged = _alg_none_token(claims)

    response = client.get("/api/notes/1", headers=_bearer(forged))
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_expired_jwt_is_rejected(client: TestClient) -> None:
    expired = auth.create_access_token(_user_id("alice"), expires_delta=timedelta(seconds=-5))
    response = client.get("/api/notes/1", headers=_bearer(expired))
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_jwt_requires_exp_and_correct_algorithm_and_signature(client: TestClient) -> None:
    _, token = _login(client, "alice")
    claims = _verified_claims(token)
    endpoints = f"/api/notes/{ALICE_NOTE_ID}"

    no_exp = dict(claims)
    no_exp.pop("exp")
    missing_exp_token = jwt.encode(no_exp, auth.JWT_SECRET, algorithm="HS256")
    assert client.get(endpoints, headers=_bearer(missing_exp_token)).status_code == 401

    wrong_alg_token = jwt.encode(dict(claims), auth.JWT_SECRET, algorithm="HS384")
    assert client.get(endpoints, headers=_bearer(wrong_alg_token)).status_code == 401

    wrong_key_token = jwt.encode(
        dict(claims), secrets.token_urlsafe(64), algorithm="HS256"
    )
    assert client.get(endpoints, headers=_bearer(wrong_key_token)).status_code == 401

    malformed = client.get(endpoints, headers=_bearer("this-is-not-a-jwt"))
    assert malformed.status_code == 401


@pytest.mark.parametrize(
    "allowlist",
    ["127.0.0.1", "169.254.169.254", "*.example.com", "example.com/evil", ""],
)
def test_webhook_allowlist_config_rejects_unsafe_entries(
    monkeypatch: pytest.MonkeyPatch,
    allowlist: str,
) -> None:
    monkeypatch.setenv("WEBHOOK_ALLOWED_DOMAINS", allowlist)
    with pytest.raises(RuntimeError):
        main._load_allowed_domains()


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/health",
        "http://10.0.0.1/",
        "https://example.org/hook",
        "https://example.com.attacker.test/hook",
    ],
)
def test_ssrf_blocked_urls_are_rejected(client: TestClient, url: str) -> None:
    _, alice_token = _login(client, "alice")
    response = client.post(
        "/api/webhooks/preview",
        headers=_bearer(alice_token),
        json={"url": url},
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "URL is not permitted"


def test_ssrf_rejects_urls_with_credentials_or_bad_schemes(client: TestClient) -> None:
    _, alice_token = _login(client, "alice")
    for url in ("ftp://example.com/file", "http://user:pass@example.com/hook"):
        response = client.post(
            "/api/webhooks/preview",
            headers=_bearer(alice_token),
            json={"url": url},
        )
        assert response.status_code == 422


def test_ssrf_domain_allowlist_blocks_private_dns_answer(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, alice_token = _login(client, "alice")
    monkeypatch.setattr(main, "WEBHOOK_ALLOWED_DOMAINS", frozenset({"hooks.example.test"}))
    monkeypatch.setattr(
        main,
        "_getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", port))
        ],
    )

    response = client.post(
        "/api/webhooks/preview",
        headers=_bearer(alice_token),
        json={"url": "https://hooks.example.test/latest/meta-data/"},
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "URL is not permitted"


def test_ssrf_mixed_public_and_private_answers_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: int) -> list[tuple[Any, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.5", port)),
        ]

    monkeypatch.setattr(main, "_getaddrinfo", fake_getaddrinfo)
    with pytest.raises(WebhookTargetError):
        _resolve_public_addresses("hooks.example.test", 443)


def test_ssrf_does_not_follow_redirects(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _, alice_token = _login(client, "alice")
    monkeypatch.setattr(main, "WEBHOOK_ALLOWED_DOMAINS", frozenset({"hooks.example.test"}))
    monkeypatch.setattr(
        main,
        "_getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))
        ],
    )

    requested_urls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            content=b"redirect-body",
        )

    def fake_client() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        )

    monkeypatch.setattr(main, "_webhook_client", fake_client)
    response = client.post(
        "/api/webhooks/preview",
        headers=_bearer(alice_token),
        json={"url": "https://hooks.example.test/redirect?probe=1#fragment"},
    )

    assert response.status_code == 200
    assert response.json()["status_code"] == 302
    assert response.json()["preview"] == "redirect-body"
    # The outbound request keeps the query string, drops the fragment, and is
    # made exactly once; the 302 target is never followed.
    assert requested_urls == ["https://hooks.example.test/redirect?probe=1"]
    assert len(requested_urls) == 1


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("169.254.169.254", False),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("255.255.255.255", False),
        ("::1", False),
        ("fc00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),
    ],
)
def test_public_ip_policy(address: str, expected: bool) -> None:
    assert _is_global_address(address) is expected


def test_auditor_verifies_issued_tokens_before_using_claims() -> None:
    token = auth.create_access_token(_user_id("alice"))
    claims = sec_audit._decode_verified(token, auth.JWT_SECRET)
    assert claims is not None
    assert claims["sub"] == str(_user_id("alice"))
    assert sec_audit._decode_verified(token, secrets.token_urlsafe(64)) is None


@pytest.mark.parametrize("rule", sec_audit.RULES, ids=lambda rule: rule.id)
def test_auditor_source_locations_resolve(rule: sec_audit.Rule) -> None:
    region = sec_audit._source_region(rule)
    lines = (sec_audit._PROJECT_ROOT / rule.file).read_text(encoding="utf-8").splitlines()
    line = lines[region["startLine"] - 1]
    assert rule.anchor in line
    assert region["endLine"] == region["startLine"]
    assert region["startColumn"] == 1
    assert region["endColumn"] == len(line) + 1


def test_auditor_parses_hsts_and_builds_code_scanning_sarif() -> None:
    response = httpx.Response(
        200,
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        },
    )
    outcomes = sec_audit._check_headers(response)
    hsts = next(outcome for outcome in outcomes if outcome.rule_id == "SENTINEL-HEADER-HSTS")
    assert hsts.passed is True

    failure = sec_audit.CheckOutcome(
        rule_id="SENTINEL-HEADER-CSP",
        passed=False,
        message="Content-Security-Policy is missing.",
        endpoint="/health",
        check_key="header-csp",
    )
    sarif = sec_audit.build_sarif([failure])
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == sec_audit.SARIF_SCHEMA
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == len(sec_audit.RULES)
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] == "SENTINEL-HEADER-CSP"
    assert result["message"]["text"] == "Content-Security-Policy is missing."
    assert result["partialFingerprints"]["primaryLocationLineHash"].endswith(":1")

    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "app/security_headers.py"
    region = location["region"]
    assert region["startLine"] >= 1
    assert region["startColumn"] == 1
    assert region["endLine"] == region["startLine"]
    assert region["endColumn"] >= 2
