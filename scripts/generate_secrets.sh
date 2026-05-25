#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# InfoSec Analyzer — Production Secret Generator
# ============================================================
# Run once before first deployment to generate cryptographically
# secure random values for all required secrets.
#
# Usage:  bash scripts/generate_secrets.sh
# Output: prints exportable env vars (redirect to .env or source)
# ============================================================

if ! command -v openssl &>/dev/null; then
    echo "Error: openssl is required but not installed." >&2
    exit 1
fi

echo "# ============================================================"
echo "# InfoSec Analyzer — Production Secrets"
echo "# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# ============================================================"
echo ""

# 64-byte hex = 128 chars — sufficient for HMAC-SHA256
echo "export SECRET_KEY=\"$(openssl rand -hex 64)\""
echo "export JWT_SECRET_KEY=\"$(openssl rand -hex 64)\""

# 32-byte hex for health check token
echo "export HEALTH_CHECK_TOKEN=\"$(openssl rand -hex 32)\""

# Random alphanumeric passwords (32 chars)
echo "export ADMIN_PASSWORD=\"$(openssl rand -base64 32 | tr -dc A-Za-z0-9 | head -c32)\""
echo "export DB_PASSWORD=\"$(openssl rand -base64 32 | tr -dc A-Za-z0-9 | head -c32)\""
echo "export REDIS_PASSWORD=\"$(openssl rand -base64 32 | tr -dc A-Za-z0-9 | head -c32)\""

# Random 16-char Django-style secret key for sessions
echo "export SENTRY_DSN=\"\""

echo ""
echo "# Paste the output above into your .env file or CI/CD secrets."
echo "# For local dev:  scripts/generate_secrets.sh > .env"
