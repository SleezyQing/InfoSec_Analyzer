FROM python:3.13-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN pip install --user --no-cache-dir -r requirements.txt && \
    pip install --user --no-cache-dir bandit safety

FROM python:3.13-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -r infosec && \
    useradd -r -g infosec -d /app -s /sbin/nologin infosec

WORKDIR /app

COPY --from=builder /root/.local /usr/local

COPY . .
RUN mkdir -p instance logs data && \
    chown -R infosec:infosec /app && \
    chmod 750 instance logs data && \
    chmod 640 .env 2>/dev/null || true

USER infosec

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

CMD ["gunicorn", "app:create_app()", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "4", \
     "--timeout", "120", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "--worker-class", "sync"]
