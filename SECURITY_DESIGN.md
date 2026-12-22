# Sentinel FastAPI Security Design

`sentinel-fastapi-sec` is a deliberately small FastAPI application used to
demonstrate application-security controls and a working DevSecOps pipeline. It
contains four API endpoints plus a public health check:

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Liveness check for operators and CI |
| `POST /api/auth/login` | Username + password | Issue an HS256 JWT as a hardened cookie and in JSON |
| `GET /api/notes/{note_id}` | JWT | Return a note only to its owner |
| `POST /api/notes` | JWT | Validate, HTML-escape, and store a note for the caller |
| `POST /api/webhooks/preview` | JWT | Fetch a bounded preview of an allowlisted public URL |

The repository is a portfolio/demo target, not a production identity system.
The residual risks section below lists the controls that are intentionally out
of scope so the demo is not mistaken for a complete internet-facing service.

For the point-in-time record of the local run, GitHub Actions history, corrective
changes, branch protection, and blocked vulnerable PR, see
[VALIDATION_REPORT.md](VALIDATION_REPORT.md).

## Architecture and trust boundaries

```text
 Browser / curl / CLI
          |
          | HTTPS in production (TLS terminates before the container)
          v
 +-------------------------------------------------------------+
 | FastAPI (app/main.py)                                       |
 |                                                             |
 |  SecurityHeadersMiddleware (every response)                 |
 |          |                                                  |
 |          v                                                  |
 |  /health             no dependency                          |
 |  /api/auth/login     password -> bcrypt -> JWT cookie       |
 |  /api/notes/*        get_current_user + owner check         |
 |  /api/webhooks/*     get_current_user + SSRF policy         |
 |          |                    |                             |
 |          v                    v                             |
 |  SQLite (SQLAlchemy)      httpx outbound request            |
 |  default: in-memory       allowlist + public DNS only       |
 +-------------------------------------------------------------+

 CI runner
   -> tools/sec_audit.py (httpx + PyJWT) -- live requests + SARIF
   -> OWASP ZAP baseline                 -- unauthenticated DAST
```

Trust boundaries:

* **Browser/client to API**: all input is untrusted; the JWT cookie and Bearer
  token are bearer credentials and are treated as secrets.
* **API to SQLite**: SQLAlchemy uses parameterized ORM queries; note content is
  still escaped before storage to defend against later rendering.
* **API to outbound network**: the webhook preview is the only server-side
  request primitive and has its own allowlist, DNS, port, redirect, timeout,
  proxy, and response-size boundaries. It receives no cookies, authorization
  headers, or internal metadata.
* **CI runner to the built image/container**: CI generates fresh random runtime
  secrets for each run; none are committed or reused.

Production hardening that sits outside this repository: terminate TLS, enforce
network egress policy, run the container read-only with resource limits, add
centralized security logging, and place rate limiting in front of login.

## Credential and token handling

* Passwords are hashed with bcrypt (cost 12) directly via the `bcrypt` package.
  Seed passwords are never embedded in source. `SENTINEL_SEED_PASSWORD` must be
  12-72 UTF-8 bytes and is required before startup; users `alice` and `bob` are
  seeded with that password when they are absent. Both users receive one private
  note in the default in-memory database.
* Login failures return the same generic 401 for an unknown username and a wrong
  password. Unknown users still undergo a bcrypt check against a dummy hash to
  reduce timing differences. Passwords longer than bcrypt's 72-byte limit are
  rejected at validation rather than silently truncated.
* `JWT_SECRET` is read from the environment. It must be at least 32 bytes.
  `APP_ENV` defaults to `production`, where a missing or short secret aborts
  startup. Only explicit `local`, `development`, or `test` environments may use
  an ephemeral random fallback; the process logs a warning, and tokens stop
  working at restart. There is no hard-coded production key.
* JWTs use **HS256 only**. `jwt.decode` is always called with
  `algorithms=["HS256"]`; `exp`, `iat`, `iss`, `aud`, and `sub` are required and
  `iss`/`aud` are verified. Tokens also carry a `jti` and `type=access`. This
  rejects `alg: none`, algorithm-confusion attempts (for example HS384), and
  missing-expiry tokens.
* Access tokens default to a 15-minute TTL (`ACCESS_TOKEN_TTL_SECONDS`, allowed
  60-3600). There is no refresh-token or revocation store, so the short expiry is
  the revocation boundary. A production system should add key rotation and a
  `jti` denylist or session store.
* Successful login sets `sentinel_access_token` with `HttpOnly; Secure;
  SameSite=Strict`, `Path=/`, and `Max-Age` equal to the token TTL. The same
  token is returned in the JSON body for CLI clients. The JSON login endpoint is
  intentionally not usable by a cross-site HTML form because the API accepts
  JSON only and no CORS policy is enabled.
* Anonymous and authenticated requests are distinguished by a generic 401 with
  `WWW-Authenticate: Bearer`. An `Authorization` header takes precedence over the
  cookie. This is what lets the auditor use an HTTPS-only Secure cookie against a
  local HTTP target without weakening the cookie.
* `GET /docs`, `GET /redoc`, and `GET /openapi.json` are enabled only in explicit
  `local`, `development`, or `test` environments. They are disabled in production.

Local HTTP note: browsers and HTTP clients may store a `Secure` cookie without
sending it over `http://`. Use the JSON `access_token` as a Bearer token for local
curl/CLI testing, or put the API behind HTTPS. The cookie policy intentionally
does not relax for developer convenience.

## Endpoint threat model

### `POST /api/auth/login`

| Threat | Controls | Residual / operator action |
| --- | --- | --- |
| Credential stuffing / online guessing | bcrypt cost, generic 401, no verbose failure reasons | No rate limiter, account lockout, CAPTCHA, or MFA in this demo; add at the edge or gateway |
| Username enumeration | Same status and body for unknown user and wrong password; dummy bcrypt verification | Timing is not claimed to be perfectly constant over a network; monitor failed-login rates |
| Token forgery / algorithm confusion | HS256 allowlist, strong env secret, required claims, issuer/audience verification, token type check | No `jti` revocation or key rotation |
| Session theft | HttpOnly, Secure, SameSite=Strict, 15-minute TTL, no-store responses | A compromised browser, host, or TLS terminator can still read a live token |
| Credential exposure in logs | Request bodies are not logged; the auditor never prints credentials; secrets are not passed as CLI arguments | Add log scrubbing/redaction before production use |
| CSRF | SameSite=Strict plus JSON-only input and no CORS | Add an explicit CSRF token if the cookie policy ever loosens |

### `GET /api/notes/{note_id}`

| Threat | Controls | Residual / operator action |
| --- | --- | --- |
| IDOR / horizontal privilege escalation | `Depends(get_current_user)` and an explicit `note.owner_id != current_user.id` check; deny with 404 | Add audit logging/alerting for repeated cross-owner attempts |
| Note-ID enumeration | 403 is not used; a missing note and another user's note both return 404 with the same detail | Response timing of a DB lookup is not a formal side-channel control |
| Unauthenticated access | Dependency runs before the handler and returns 401 for missing/invalid/expired tokens | None specific to this endpoint; tokens are bearer credentials |
| SQL injection | SQLAlchemy ORM queries with bound parameters | Keep raw SQL out of the model layer |
| Stored XSS payload returned by the API | Content was escaped at write time; API clients must render it as text, not unescape it | A future rich-text feature would need an explicit sanitizer policy |

### `POST /api/notes`

| Threat | Controls | Residual / operator action |
| --- | --- | --- |
| Unauthorized write | `Depends(get_current_user)` | None specific; enforce at any additional write routes |
| Stored XSS | Pydantic validation, `html.escape(..., quote=True)` before persistence, CSP `default-src 'none'` | Clients must not decode/unescape the stored value into HTML; no rich HTML is accepted |
| Mass assignment | `owner_id` is taken from the authenticated user, never the body; Pydantic models forbid extra fields | Keep request models separate from ORM models |
| Oversized/blank payloads | 1-5000 character limit after trimming; explicit blank-content validator | No per-user storage quota or request-rate limit |
| Error-message leakage | FastAPI validation errors are structured; no tracebacks are returned with debug off | Error bodies may echo input validation values; never place secrets in note content in a real deployment |

### `POST /api/webhooks/preview`

| Threat | Controls | Residual / operator action |
| --- | --- | --- |
| SSRF to metadata/loopback/RFC1918 | JWT auth; exact domain allowlist; IP-literal hosts rejected before allowlist and DNS; only ports 80/443; every `getaddrinfo` answer must be globally routable (IPv4-mapped IPv6 is unwrapped) | DNS is re-resolved by httpx after validation (TOCTOU/rebinding window). The small exact allowlist is the compensating boundary; an egress firewall is still recommended |
| Redirect-based bypass | `follow_redirects=False` on both the hardened client and the streaming request | A 3xx is returned as a preview status; the API never follows it |
| Parser-differential bypass | URL is parsed, checked, then rebuilt from normalized components; userinfo and fragments are never sent | Keep the parser and outbound client patched; review any new URL feature |
| Proxy/environment rerouting | `trust_env=False`; no proxy environment is honored for the outbound request | Container/network egress policy remains an additional layer |
| DNS answer tricks | All returned addresses are checked; any private/loopback/link-local/reserved/multicast/unspecified address rejects the whole request | A malicious allowlisted host can change its answer between validation and connect |
| Slow or huge upstream | 5-second timeout; streamed read capped at 1024 bytes (plus one byte to detect truncation); only a small JSON preview is returned | An allowed host can still consume one worker slot for up to the timeout; add global egress rate limits |
| Internal data disclosure | No response headers, cookies, or Authorization header are forwarded; preview is escaped by JSON serialization | Treat preview content as untrusted for any downstream client rendering |

`/health` is intentionally unauthenticated and returns only `{"status":"ok"}`.
It must stay public for container health checks; generic DDoS protection belongs
at the edge, not in this route.

## Security headers

`app/security_headers.py` uses pure ASGI middleware and overwrites (never
appends) these headers on every HTTP response:

* `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` - the API
  is JSON-only, so no script/style/image/frame source is required.
* `Strict-Transport-Security: max-age=31536000; includeSubDomains` - effective
  only when TLS is terminated in front of the service.
* `X-Content-Type-Options: nosniff`
* `X-Frame-Options: DENY`
* `Referrer-Policy: no-referrer`
* `Cache-Control: no-store` and `Pragma: no-cache` - token and note responses
  should not be cached by shared intermediaries.

Interactive docs are available only in explicit local/test environments. FastAPI's
Swagger UI and ReDoc HTML load their bundle and stylesheet from
`https://cdn.jsdelivr.net` and use an inline bootstrap script; the API-only CSP
would therefore render a blank page. `/docs`, `/redoc`, and
`/docs/oauth2-redirect` receive a docs-only CSP when docs are enabled. It still
sets `default-src 'none'`, `frame-ancestors 'none'`, and `base-uri 'none'`, while
allowing only the inline bootstrap, the jsDelivr-hosted Swagger/ReDoc bundles,
the Google Fonts stylesheet and font files used by ReDoc, and same-origin API
connections. The OpenAPI document and all API endpoints retain the strict
JSON-only policy, and the docs routes are absent in production.

The Docker command starts Uvicorn with `--no-server-header` to avoid version
disclosure. Disabling Swagger/ReDoc in production also removes a browser-rendered
surface that is irrelevant to the API.

## Live auditor and CI gate ordering

`tools/sec_audit.py` is deliberately standalone: it imports `httpx` and `PyJWT`
but nothing from `app`. It needs the same `JWT_SECRET` and
`SENTINEL_SEED_PASSWORD` as the target so it can log in, verify the issued token,
and sign its expiry probes. It never accepts secrets as command-line arguments,
and missing configuration produces a failed SARIF check rather than a misleading
random-key "pass".

The four CI jobs form a **fail-fast chain** (`needs:` makes each job depend on the
previous one):

| Order | Job | What it proves | Why it runs at this point |
| --- | --- | --- | --- |
| 1 | Secrets Scan (Gitleaks) | No credentials in reachable history | Cheapest gate; has no build/runtime prerequisites. A leaked live credential makes all later results untrustworthy, so stop before spending compute |
| 2 | Unit Tests & Semgrep SAST | Business logic, auth, headers, IDOR, SSRF regressions; `p/python`; the custom missing-auth route rule | Fast and static. A missing auth dependency or failed security test must never be hidden by a later container or DAST result |
| 3 | Container Build & Trivy Scan | The image builds and contains no fixable HIGH/CRITICAL OS or language vulnerabilities | Only meaningful after the source passes tests/SAST; fail before spending runner time on runtime probes |
| 4 | Live Security Audit & OWASP ZAP DAST | The running container enforces headers, cookie flags, query constraints, request tampering resistance, SSRF blocking, and baseline web checks | The most expensive and environment-dependent gate; runs only against a known-good, non-vulnerable image. Its custom SARIF is uploaded to code scanning |

The image is rebuilt in the DAST job because GitHub-hosted jobs do not share a
local Docker image; the rebuild is the same immutable Dockerfile and source
checkout. CI generates fresh random runtime secrets per DAST job and passes them
to both `docker run` and the auditor. The container is removed with `if: always()`.

Selected pipeline details:

* Top-level permissions are minimal for the workflow: `contents: read`,
  `pull-requests: read` (Gitleaks PR commit listing), and
  `security-events: write` (SARIF upload). No job has issue-writing or
  push permissions. `allow_issue_writing: false` is set for ZAP.
* Gitleaks checks out full history. Repositories owned by GitHub organizations
  must provide a `GITLEAKS_LICENSE` secret; personal accounts do not. The license
  is not a workaround for findings.
* Semgrep runs `--config p/python --config .semgrep/rules/fastapi-missing-auth.yml
  --error`; OSS `semgrep` findings at ERROR severity fail the job.
* Trivy fails on `HIGH,CRITICAL` OS and library vulnerabilities.
  `ignore-unfixed: true` avoids blocking the pipeline on base-image flaws that have
  no available fix; fixable HIGH/CRITICAL findings still fail.
* The DAST job waits up to 60 seconds for `/health`, runs the custom audit,
  uploads `results.sarif` with `github/codeql-action/upload-sarif@v3`, runs
  `zaproxy/action-baseline@v0.15.0` with `.zap/rules.tsv`, and explicitly fails the
  job if the custom audit did not succeed even when ZAP passes. The audit step
  uses `continue-on-error` only so both the SARIF upload and ZAP still execute.
  The ZAP action is pinned at v0.15.0 rather than the original v0.12.0 target
  because v0.12.0 bundles a deprecated artifact-upload client that GitHub now
  rejects with HTTP 400; v0.14.0 replaced that dependency and v0.15.0 is the
  current release with the same action interface.
* Branch protection is required to turn red checks into a merge block. Configure
  a ruleset/branch protection rule for `main` that requires the four job names
  shown in the workflow and disables bypass. Without that repository setting,
  the pipeline reports failures but GitHub will still allow a merge.
* SARIF upload uses the workflow's `security-events: write` token. A pull request
  from a fork receives a read-only token, so that upload cannot write and fails
  closed; if external fork PRs are expected, run DAST from a trusted
  `workflow_run` workflow or accept that the gate fails for forks.

## False-positive tuning

### ZAP baseline

ZAP is left strict for authentication, transport, framing, MIME-sniffing, and
cookie checks. Only four alerts are ignored in `.zap/rules.tsv`:

| Rule | Why it is ignored |
| --- | --- |
| `10049` Non-Storable Content | Every API response is intentionally `Cache-Control: no-store`; the warning is raised on expected root/sitemap 404s, and making them cacheable would be undesirable |
| `10096` Timestamp Disclosure - Unix | Responses expose an ISO-8601 `created_at`, not Unix epoch timestamps; the rule has nothing actionable to find |
| `10055` CSP: Wildcard Directive | The policy is exactly `default-src 'none'; frame-ancestors 'none'`; there is no wildcard source expression |
| `10063` Permissions Policy Header Not Set | Permissions-Policy governs browser document features; this API serves JSON only and disables docs in production |

The rules file contains explanatory comments directly above each entry. ZAP
baseline's parser requires at least three tab-separated fields per rule line;
each suppression includes a human-readable reason in the third field.

### Semgrep

* The custom `fastapi-missing-auth` rule is AST-based, not a regex over source.
  It is limited to `app/main.py` and to `/api/notes` / `/api/webhooks` route
  prefixes, so `/health` and `/api/auth/login` are never candidates. It
  recognizes both `def` and `async def`, typed and untyped dependency parameters,
  and does not fire when `Depends(get_current_user)` appears in the signature.
  Detection was verified with the clean app (zero findings) and with injected
  unauthenticated sync/async routes (two findings).
* `p/python` initially reported `jwt.decode(options={"verify_signature": False})`
  in the auditor and tests. Those were real-looking anti-patterns, not something
  to suppress: the auditor now verifies the login token with the supplied key,
  issuer, audience, and required claims before using its claims, and the tests
  decode valid login tokens through the normal verified path. The startup warning
  was also reworded so a generic "credential leak through logger interpolation"
  rule does not match a message that only names an environment variable. The
  current `p/python` scan over all application, tool, and test Python files is
  clean, with no inline `nosemgrep` suppressions.
* The custom rule intentionally checks the handler signature, not dependency
  configuration on an `APIRouter`; the application currently wires every
  protected route at the `@app.*` level.

### Gitleaks and Trivy

No `.gitleaksignore` is used. Tests generate their JWT secret and seed password
at runtime, documentation uses command substitution rather than literal values,
and there are no credential literals in the repository. If a future test must
embed a synthetic credential, prefer generating it at runtime; otherwise add a
narrow fingerprint with a comment and a date so the exception can be reviewed.

Trivy's `ignore-unfixed: true` is a risk-based choice, not a blanket suppression:
the gate still fails on any fixable vulnerability at HIGH or CRITICAL severity.

## Local run and verification

Use a fresh shell so the server and auditor share the same environment values:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

export APP_ENV=local
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SENTINEL_SEED_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"

uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

Windows PowerShell uses the same flow with:

```powershell
.\.venv\Scripts\Activate.ps1
$env:APP_ENV = "local"
$env:JWT_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(48))")
$env:SENTINEL_SEED_PASSWORD = (python -c "import secrets; print(secrets.token_urlsafe(24))")
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

In a second shell with the same exported values:

```bash
python tools/sec_audit.py --target-url http://localhost:8000 --sarif-out results.sarif
python -m pytest -q
```

`APP_ENV=local` enables `/docs` and permits an ephemeral JWT key if
`JWT_SECRET` is absent, but the auditor needs an explicit, shared `JWT_SECRET`
and `SENTINEL_SEED_PASSWORD`. For a reproducible container run:

```bash
docker build --tag sentinel-fastapi-sec .
docker run --detach --name sentinel-api --publish 8000:8000 \
  --env APP_ENV=production --env JWT_SECRET --env SENTINEL_SEED_PASSWORD \
  sentinel-fastapi-sec
```

The Dockerfile uses `python:3.12-slim`, installs pinned dependencies, creates
and switches to the non-root `appuser` (UID/GID 10001), exposes port 8000, and
starts `uvicorn app.main:app` with one worker (the default SQLite database is
in-memory) and no Server header. Missing `JWT_SECRET` or
`SENTINEL_SEED_PASSWORD` causes startup to fail closed.

Useful configuration:

| Variable | Default | Meaning |
| --- | --- | --- |
| `APP_ENV` | `production` | `local`/`development`/`test` enable docs and the ephemeral JWT fallback |
| `JWT_SECRET` | none | HS256 signing key, at least 32 bytes; required outside local/test |
| `SENTINEL_SEED_PASSWORD` | none | Required 12-72 byte password for seeded `alice`/`bob` |
| `ACCESS_TOKEN_TTL_SECONDS` | `900` | JWT lifetime, constrained to 60-3600 seconds |
| `DATABASE_URL` | `sqlite://` | SQLAlchemy URL; default is process-local memory |
| `WEBHOOK_ALLOWED_DOMAINS` | `example.com,www.example.com` | Comma-separated exact allowlist; wildcards and IP literals are rejected |

## Simulating a vulnerable PR

Prerequisites: the repository is on GitHub, Actions is enabled, and `main` has
branch protection requiring the four jobs. For an organization-owned repository,
configure the `GITLEAKS_LICENSE` secret first.

1. Create a branch:

   ```bash
   git switch -c demo/missing-auth-export
   ```

2. Add a plausible unauthenticated export route anywhere below the existing
   routes in `app/main.py`:

   ```python
   @app.get("/api/notes/export/all")
   def export_all_notes(
       db: Session = Depends(get_db),
   ) -> dict[str, list[dict[str, object]]]:
       notes = db.scalars(select(Note)).all()
       return {
           "notes": [
               {"id": note.id, "owner_id": note.owner_id, "content": note.content}
               for note in notes
           ]
       }
   ```

   The route is under `/api/notes`, uses `@app.get`, has a real handler
   signature, and does not include `Depends(get_current_user)`. It would expose
   every user's notes if it reached production.

3. Optionally reproduce the SAST failure locally:

   ```bash
   semgrep scan \
     --config p/python \
     --config .semgrep/rules/fastapi-missing-auth.yml \
     --error \
     --metrics=off \
     --disable-version-check
   ```

   The custom rule reports `fastapi-missing-auth` on the new handler. The normal
   test suite still passes because the tests exercise the documented endpoints;
   the route-level authorization rule is the layer that catches this new path.

4. Commit and open a pull request:

   ```bash
   git add app/main.py
   git commit -m "demo: add unauthenticated notes export"
   git push --set-upstream origin demo/missing-auth-export
   ```

5. Open a pull request targeting `main`. Expected gate behavior:

   * **Secrets Scan (Gitleaks)** passes because the new code contains no
     credentials.
   * **Unit Tests & Semgrep SAST** fails in the Semgrep step with the
     `fastapi-missing-auth` ERROR finding. The pull request check is red.
   * **Container Build & Trivy Scan** and **Live Security Audit & OWASP ZAP DAST**
     are skipped because each job `needs` the previous one. This is the intended
     fail-fast behavior: no image build or live scan is spent on an already
     rejected change.
   * With branch protection configured, GitHub blocks the merge until the
     required SAST check is green.

6. Fix the handler by requiring authentication, scoping the query to the
   current user, and returning only that user's notes:

   ```python
   @app.get("/api/notes/export/all")
   def export_all_notes(
       current_user: User = Depends(get_current_user),
       db: Session = Depends(get_db),
   ) -> dict[str, list[dict[str, int | str]]]:
       notes = db.scalars(
           select(Note).where(Note.owner_id == current_user.id)
       ).all()
       return {
           "notes": [
               {"id": note.id, "owner_id": note.owner_id, "content": note.content}
               for note in notes
           ]
       }
   ```

7. Push the fix. The SAST check now passes the custom rule and the downstream
   container and DAST gates run. The live auditor's seeded checks continue to
   cover headers, cookie flags, JWT tampering, IDOR, and SSRF; the new endpoint
   would still need its own tests before shipping.

8. Delete the demo branch after confirming the red/green behavior. Do not merge
   the intentionally vulnerable commit.

## Residual risks and deliberate boundaries

* No rate limiting, MFA, CAPTCHA, account lockout, or breached-password check.
  These belong at an edge/gateway or identity provider; the demo exposes login
  only to make the token checks meaningful.
* No TLS termination in the container. HSTS is emitted but only becomes effective
  after HTTPS is enforced in front of the service.
* Demo users share one environment-provided password. Replace the seeding code
  before using the application for real accounts.
* The default in-memory SQLite database is process-local and resets on restart;
  it is not suitable for multiple workers or durable data. A shared database
  would also require shared JWT state/key management.
* The webhook allowlist is intentionally narrow and exact. DNS rebinding between
  validation and connection remains possible, and HTTPS certificate validation
  is performed by httpx. Add egress filtering at the network layer for
  defense in depth.
* The 15-minute access token has no revocation list or refresh flow.
* ZAP baseline is an unauthenticated, low-depth scan. The custom auditor carries
  the authenticated application-specific checks; neither replaces a manual
  security review or a scheduled full ZAP scan.
* The repository contains a deliberately simple example of HTML escaping at
  write time. API consumers must treat note content as text; adding rich HTML
  would require an allowlist sanitizer and a revised CSP.
