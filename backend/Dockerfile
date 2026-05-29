# ── Stage 1: Builder ──────────────────────────────────────────────────────
FROM python:3.12-slim-bookworm AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev git curl wget && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ── Stage 2: Security Tools ───────────────────────────────────────────────
FROM python:3.12-slim-bookworm AS security-tools

RUN apt-get update && apt-get install -y --no-install-recommends curl wget git && \
    rm -rf /var/lib/apt/lists/*

# Semgrep
RUN pip install --no-cache-dir semgrep detect-secrets

# Gitleaks
RUN wget -qO /tmp/gitleaks.tar.gz \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz" && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks && \
    rm /tmp/gitleaks.tar.gz

# OSV Scanner
RUN wget -qO /usr/local/bin/osv-scanner \
    "https://github.com/google/osv-scanner/releases/download/v1.8.5/osv-scanner_linux_amd64" && \
    chmod +x /usr/local/bin/osv-scanner

# ── Stage 3: Runtime ─────────────────────────────────────────────────────
FROM python:3.12-slim-bookworm AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 git curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r appuser && useradd -r -g appuser -u 1000 appuser

COPY --from=builder /install /usr/local
COPY --from=security-tools /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=security-tools /usr/local/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=security-tools /usr/local/lib/python3.12/site-packages/semgrep /usr/local/lib/python3.12/site-packages/semgrep

WORKDIR /app
COPY app/ ./app/
COPY alembic/ ./alembic/
COPY alembic.ini .

RUN mkdir -p /tmp/secureguard/repos && chown -R appuser:appuser /tmp/secureguard /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--log-config", "/app/log-config.json"]
