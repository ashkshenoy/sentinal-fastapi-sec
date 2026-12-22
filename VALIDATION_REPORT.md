# Validation Report

This document records the end-to-end validation of the `sentinel-fastapi-sec`
repository and its GitHub Actions pipeline. It reflects observed local and
GitHub results; no credentials, tokens, JWT secrets, or demo passwords are
recorded here.

- **Repository:** <https://github.com/ashkshenoy/sentinal-fastapi-sec>
- **Branch:** `main`
- **Report date:** 2026-12-22
- **Validated application commit before this report:** `64cfbf8`
- **Application:** FastAPI, SQLAlchemy, PyJWT, bcrypt, Pydantic v2, httpx

## 1. Local validation

Environment: Windows, Python 3.12.6, dependencies installed from the pinned
`requirements.txt` into a local `.venv`.

### Application startup

The API was started directly with Uvicorn:

```powershell
$env:APP_ENV = "local"
$env:JWT_SECRET = "<generated locally>"
$env:SENTINEL_SEED_PASSWORD = "<generated locally>"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

Observed:

- `GET /health` returned HTTP 200 with `{"status":"ok"}`.
- `GET /docs` returned HTTP 200 and rendered after the docs CSP fix described below.
- Seeded users `alice` and `bob` logged in through `POST /api/auth/login`.
- Browser requests after login were authenticated by the `HttpOnly`, `Secure`,
  `SameSite=Strict` JWT cookie, so no explicit Bearer header was needed in
  Swagger. The CLI auditor uses the JSON token as a Bearer header.

### Swagger CSP fix

During local use, `/docs` returned HTML but rendered blank. The API-wide
`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` was also
applied to `/docs`, which blocked Swagger UI's CDN JavaScript/CSS and inline
bootstrap.

The middleware was updated so explicit local/test docs routes (`/docs`,
`/redoc`, `/docs/oauth2-redirect`) receive a docs-only CSP that still denies by
default and blocks framing, while allowing the required jsDelivr, Google Fonts,
and same-origin resources. The OpenAPI document and every API route retain the
strict policy; docs remain disabled in production. Regression tests for the docs
CSP were added.

### Test suite

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

Observed:

```text
68 passed, 1 warning
```

The warning is the upstream Starlette `TestClient` deprecation notice about
`httpx` and does not affect the application or test results.

### Live security auditor

Command (with the same runtime environment as the server and SARIF written to a
local, untracked output directory):

```powershell
.\.venv\Scripts\python.exe tools\sec_audit.py \
  --target-url http://localhost:8000 \
  --sarif-out C:\sec-p1\local-run\results.sarif
```

Observed:

- **16 of 16 checks passed.**
- Security headers verified: CSP, HSTS, `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`.
- Login cookie verified: `HttpOnly`, `Secure`, `SameSite=Strict`.
- JWT tampering rejected: `alg:none` and expired signed token both returned 401.
- IDOR: Alice was denied Bob's note with 404.
- SSRF: metadata, loopback, and RFC1918 probes were blocked with 400.
- The generated SARIF passed JSON Schema validation against SARIF 2.1.0.
- A deliberately wrong `JWT_SECRET` produced a failed audit with exit code 1
  and a schema-valid SARIF file containing the expected inconclusive findings.

## 2. Git history and push

The published history on `main` is:

```text
64cfbf8 Update ZAP baseline action for current artifact API
da2db55 Fix expected ZAP warning and legacy artifact name
20cb537 Initial commit: Sentinel FastAPI AppSec showcase
```

`.gitignore` and `.dockerignore` were added before the initial commit so `.venv`,
caches, local secrets, generated SARIF, and other local artifacts are not
committed. The local clone is clean and tracks `origin/main`.

The initial push triggered the `DevSecOps Pipeline` workflow. The workflow runs
on pushes to `main` and pull requests targeting `main`.

## 3. GitHub Actions history

The workflow has four sequential jobs:

1. Secrets Scan (Gitleaks)
2. Unit Tests & Semgrep SAST
3. Container Build & Trivy Scan
4. Live Security Audit & OWASP ZAP DAST

Each job depends on the previous one, so a failed gate prevents later jobs from
running.

### Run 1: initial push (failed at ZAP)

- **Run:** <https://github.com/ashkshenoy/sentinal-fastapi-sec/actions/runs/51080189700>
- **Commit:** `20cb537`
- **Result:** failure

Gate results:

| Gate | Result |
| --- | --- |
| Secrets Scan (Gitleaks) | success |
| Unit Tests & Semgrep SAST | success |
| Container Build & Trivy Scan | success |
| Live Security Audit & OWASP ZAP DAST | failure |

Details:

- The application container built, started, passed `/health`, and passed the
  custom live audit.
- Custom audit SARIF uploaded successfully.
- ZAP reported `FAIL-NEW: 0`, `WARN-NEW: 1` for `10049 Non-Storable Content`
  on two expected 404 responses. Those 404s are intentional and carry
  `Cache-Control: no-store`, so the warning was suppressed in
  `.zap/rules.tsv` with a written rationale.
- The ZAP step also failed while uploading its report artifact. The ZAP scan
  itself had run; the failure was in the action's artifact publisher.

### Run 2: ZAP rule correction (failed at old ZAP action)

- **Run:** <https://github.com/ashkshenoy/sentinal-fastapi-sec/actions/runs/51082524471>
- **Commit:** `da2db55`
- **Result:** failure

Gate results:

| Gate | Result |
| --- | --- |
| Secrets Scan (Gitleaks) | success |
| Unit Tests & Semgrep SAST | success |
| Container Build & Trivy Scan | success |
| Live Security Audit & OWASP ZAP DAST | failure |

Details:

- ZAP now reported `FAIL-NEW: 0`, `WARN-NEW: 0`, `IGNORE: 1`, `PASS: 67`.
- The step still failed because `zaproxy/action-baseline@v0.12.0` bundles a
  deprecated artifact-upload client. GitHub returned HTTP 400
  (`Create Artifact Container failed`) when that action tried to publish its
  report.
- This is an action-version issue, not an application finding. `v0.14.0` of the
  action updated the deprecated artifact dependency; `v0.15.0` is the current
  release and keeps the same inputs. The workflow was updated to
  `zaproxy/action-baseline@v0.15.0`. The deviation from the original v0.12.0
  target and the reason are recorded in `SECURITY_DESIGN.md`.
- The report artifact name was also simplified from `zap-baseline` to
  `zapbaseline` during troubleshooting. It is not relied on for control flow.

### Run 3: final main-branch validation (success)

- **Run:** <https://github.com/ashkshenoy/sentinal-fastapi-sec/actions/runs/51084157260>
- **Commit:** `64cfbf8`
- **Result:** success

Gate results:

| Gate | Result |
| --- | --- |
| Secrets Scan (Gitleaks) | success |
| Unit Tests & Semgrep SAST | success |
| Container Build & Trivy Scan | success |
| Live Security Audit & OWASP ZAP DAST | success |

Artifacts published by this run:

- `zapbaseline` — ZAP baseline reports.
- `gitleaks-results.sarif` — Gitleaks SARIF.

The custom audit's `results.sarif` is uploaded directly to GitHub code scanning
through `github/codeql-action/upload-sarif@v3`; the step completed successfully
and the custom auditor's follow-up enforcement step confirmed the result.

## 4. Branch protection

Protected branch: `main`.

The following status checks are required before a pull request can merge:

```text
Secrets Scan (Gitleaks)
Unit Tests & Semgrep SAST
Container Build & Trivy Scan
Live Security Audit & OWASP ZAP DAST
```

Additional settings verified through the GitHub API:

- Require branches to be up to date before merging: **true**
- Enforce for administrators: **true**
- Force pushes: **disabled**
- Branch deletion: **disabled**

Not enabled: required approving reviews. Although a separate "Require a pull
request before merging" rule was not enabled, GitHub enforces the four required
checks on direct updates as well: an attempted direct push of this report to
`main` was rejected with `GH006 ("4 of 4 required status checks are expected")`.
Changes must therefore pass the required checks before they can land; the report
itself was delivered through a pull request for that reason.

## 5. Vulnerable PR demonstration

An intentionally vulnerable branch was created from `main` to verify that the
merge gate works.

- **Branch:** `demo/missing-auth-export`
- **Demo commit:** `804a64c` (`demo: add unauthenticated notes export`)
- **Pull request:** <https://github.com/ashkshenoy/sentinal-fastapi-sec/pull/1>
- **Run:** <https://github.com/ashkshenoy/sentinal-fastapi-sec/actions/runs/51087283608>
- **PR result:** checks failed and the PR was blocked
- **Disposition:** PR closed, remote and local branches deleted; never merged

The demo added this handler under `/api/notes` without the required dependency:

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

Observed check results:

| Check | Result |
| --- | --- |
| Secrets Scan (Gitleaks) | success |
| Unit Tests & Semgrep SAST | **failure** |
| Container Build & Trivy Scan | skipped |
| Live Security Audit & OWASP ZAP DAST | skipped |
| GitHub PR merge state | **BLOCKED** |

The Semgrep log reported:

```text
semgrep.rules.fastapi-missing-auth
FastAPI handler export_all_notes for get /api/notes/export/all is missing Depends(get_current_user)
Findings: 1 (1 blocking)
```

This confirms the intended fail-fast behavior: the front-end secret scan ran,
the SAST layer caught the unauthenticated route, the Docker and DAST layers were
skipped because they depend on SAST, and branch protection prevented merging.

## 6. Post-run cleanup and current state

- The local Uvicorn server was stopped; port 8000 is no longer listening.
- The demo PR is closed and both local and remote demo branches are gone.
- `main` is the only local and remote branch.
- Temporary GitHub CLI auth and tooling used to publish and validate the work
  were revoked and removed from the workspace.
- No credentials or local-only environment values are committed. The local
  `.venv` and local SARIF output are untracked working aids, not repository
  content.
- The application source did not change after the successful main-branch run;
  this report and its link in `SECURITY_DESIGN.md` are documentation-only
  follow-ups.

## 7. Summary

| Objective | Status |
| --- | --- |
| FastAPI security controls implemented | Complete |
| Local tests and live auditor | 68 passed; 16/16 checks |
| Push to GitHub | Complete |
| All four CI gates green on `main` | Complete |
| Required checks on `main` | Complete |
| Vulnerable PR blocked by branch protection | Verified and closed |
| Clean working tree and local server stopped | Complete |
