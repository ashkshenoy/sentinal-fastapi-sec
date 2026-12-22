# syntax=docker/dockerfile:1
FROM python:3.12-slim

# APP_ENV=production makes JWT_SECRET mandatory and disables interactive docs.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production

WORKDIR /app

# Dedicated unprivileged runtime account. No login shell and no home directory.
RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --no-create-home \
       --shell /usr/sbin/nologin appuser

# Dependencies are fully pinned in requirements.txt and installed before source
# so that source-only changes do not invalidate the dependency layer.
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

# Application files are owned by appuser but remain read-only at runtime.
COPY --chown=appuser:appgroup app ./app

# The named account was created immediately above with fixed UID/GID 10001.
# hadolint ignore=DL3066
USER appuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

# One worker is intentional: the default SQLite store is in-process memory.
# Suppress the Server header so version disclosure does not depend on a proxy.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header"]
