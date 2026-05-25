# InfoSec Controls Analyzer

A security-hardened web application that analyzes an organization's information security
controls against **ISO 27001:2022** (93 Annex A controls across 4 domains) and legal
regulations (**GDPR**, **NIST CSF**, **PCI DSS**), highlighting compliance gaps and
remediation guidance.

---

## Architecture Overview

```
                          +---------------------------+
                          |      Browser (TLS 1.3)    |
                          +----------+----------------+
                                     |
                          HTTPS (HSTS, CSP, XSS)
                                     |
                          +----------v----------------+
                          |    Flask (Gunicorn)        |
                          |  Talisman | Limiter | CORS |
                          +------+---------------------+
                                 |            |
                    +------------v---+  +-----v--------+
                    | PostgreSQL 16  |  | Redis 7       |
                    | (encrypted)    |  | (rate limit)  |
                    +----------------+  +--------------+
```

### Security Layers Implemented

| Layer            | Technology                          | OWASP Mapping             |
|------------------|-------------------------------------|---------------------------|
| Transport        | Flask-Talisman, HSTS, CSP, TLS 1.3  | A3 (Sensitive Exposure)   |
| Authentication   | JWT (HS256), bcrypt (12 rounds)     | A2 (Broken Auth)          |
| Authorization    | RBAC (Admin, Auditor, User)         | A1 (Broken Access Control)|
| Rate Limiting    | Flask-Limiter (Redis-backed)        | A4 (Insecure Design)      |
| Input Validation | Bleach (XSS sanitization)           | A3 (Injection)            |
| Secret Mgmt      | python-dotenv, .env, env vars       | A5 (Security Misconfig)   |
| Database         | SQLAlchemy (SQLite/PostgreSQL)      | A8 (Software Integrity)   |
| Audit Logging    | Rotating file + AuditLog table      | A9 (Logging Failures)     |
| Monitoring       | Prometheus metrics, health checks   | A7 (Identification Fail)  |
| SAST             | Bandit                              | Secure Development        |
| Dependency Scan  | Safety                              | A6 (Vulnerable Components)|

---

## File Structure

```text
.
+-- app.py                  # Flask application factory + all routes
+-- config.py               # Environment-based configuration
+-- models.py               # SQLAlchemy models (User, Assessment, AuditLog)
+-- auth.py                 # JWT authentication, RBAC decorators, input sanitization
+-- middleware.py            # Security headers, audit logging, rate limiting
+-- requirements.txt        # All dependencies
+-- Dockerfile              # Multi-stage secure Docker build
+-- docker-compose.yml      # PostgreSQL + Redis + App stack
+-- .env.example            # Environment variable template
+-- .bandit                 # Bandit SAST configuration
+-- .gitignore
+-- data/
|   +-- iso_27001_controls.json   # All 93 ISO 27001 controls with mappings
|   +-- regulations.json          # GDPR, NIST CSF, PCI DSS mappings
+-- static/
|   +-- css/style.css             # Responsive design with auth/admin styles
|   +-- js/main.js                # JWT auth, gap analysis, dashboard, reports
+-- templates/
    +-- base.html                 # Auth-aware navbar
    +-- index.html                # Landing page
    +-- login.html                # JWT login form
    +-- register.html             # Registration form (min 12 char password)
    +-- dashboard.html            # Compliance overview charts
    +-- assessment.html           # Control self-assessment (93 controls)
    +-- report.html               # Gap analysis report
    +-- admin.html                # User mgmt + audit log viewer
```

---

## Quick Start

### Prerequisites

- Python 3.11+
- pip / venv

### Setup

```bash
cp .env.example .env          # Edit with your values
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
flask run                     # http://localhost:5000
```

The default admin account is auto-created on first run:

| Field    | Value                  |
|----------|------------------------|
| Email    | `admin@infosec.local`  |
| Password | `ChangeMe123!!`        |

**Change the admin password immediately after first login.**

### Docker Deployment

```bash
cp .env.example .env          # Set DB_PASSWORD, SECRET_KEY, etc.
docker compose up -d          # http://localhost:5000
```

---

## Free Hosting Options

### 1. Render (Python + PostgreSQL)

1. Push to GitHub
2. Create a **Render Web Service**:
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn app:create_app --bind 0.0.0.0:$PORT --workers 2`
3. Create a **Render PostgreSQL** (free tier: 1 GB)
4. Set environment variables in Render dashboard:

```env
FLASK_ENV=production
SECRET_KEY=<random-64-hex>
JWT_SECRET_KEY=<random-64-hex>
DATABASE_URL=postgresql://...
SESSION_COOKIE_SECURE=true
CORS_ORIGINS=https://your-app.onrender.com
HEALTH_CHECK_TOKEN=<random-token>
```

### 2. Fly.io

```bash
fly launch
fly postgres create
fly secrets set SECRET_KEY=... JWT_SECRET_KEY=... DATABASE_URL=...
fly deploy
```

### 3. Railway

One-click deploy with PostgreSQL and Redis add-ons. Free tier includes $5 credit monthly.

### 4. PythonAnywhere

- Use SQLite (no PostgreSQL on free tier)
- Set up a **Always-on task** for the web app
- Limited to 1 web app on free tier

---

## Security Architecture Details

### Authentication & Authorization

- **JWT tokens** with separate access (1h) and refresh (7d) tokens
- **bcrypt** password hashing with 12 rounds
- **Minimum 12-character password** policy with complexity requirements
- **RBAC** with three roles:
  - `admin` — full access, user management, audit log viewer
  - `auditor` — read-only access to assessments and reports
  - `user` — create and manage own assessments
- Token rotation on refresh
- Brute-force protection via Flask-Limiter

### Transport Security (Flask-Talisman)

```python
Talisman(app,
    force_https=True,
    strict_transport_security=True,       # HSTS
    strict_transport_security_max_age=31536000,  # 1 year
    content_security_policy={
        "default-src": "'self'",
        "script-src": ["'self'", "'unsafe-inline'"],
        "style-src": ["'self'", "'unsafe-inline'"],
        "form-action": "'self'",
        "frame-ancestors": "'none'",
    },
    frame_options="DENY",
    referrer_policy="strict-origin-when-cross-origin",
)
```

Additional headers added in `middleware.py`:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), ...`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Embedder-Policy: require-corp`
- `Cache-Control: no-store`

### Rate Limiting (OWASP Automated Threats)

| Endpoint                 | Limit                  |
|--------------------------|------------------------|
| POST /api/auth/login     | 10/min, 100/hour       |
| POST /api/auth/register  | 5/hour                 |
| POST /api/auth/refresh   | 5/min                  |
| POST /api/assess         | 10/hour                |
| GET /api/controls        | 30/min                 |
| All other endpoints      | 200/day, 50/hour       |

Rate limiting is backed by **Redis** in production (`memory://` in development).

### Input Validation & Sanitization

- **Bleach** strips all HTML tags from user inputs (XSS prevention)
- Email validation via regex
- Password strength validation (12+ chars, upper, lower, digit, special)
- All string inputs truncated to max length (255 chars default)

### Secret Management

- All secrets via environment variables (`.env` file for local dev)
- `SECRET_KEY` — Flask session signing
- `JWT_SECRET_KEY` — Token signing (separate from SECRET_KEY)
- `DATABASE_URL` — connection string (never hardcoded)
- `HEALTH_CHECK_TOKEN` — protects health endpoint
- Secrets never logged or exposed in error messages

### Database Security

- **SQLite** in development (auto-created in `instance/`)
- **PostgreSQL 16** in production (Docker Compose)
- Connection pooling with `pool_pre_ping=True` to detect stale connections
- Password stored as bcrypt hash (never plaintext)
- Audit logs in separate table with indexed queries
- SQLAlchemy parameterized queries (no raw SQL — prevents SQL injection)

### Monitoring & Observability

- **Prometheus metrics** via `prometheus_flask_exporter` at `/metrics`
- **Health check** at `/health` (requires token)
- **Rotating log files** (10 MB per file, 10 backups)
- **Audit log file** (25 MB per file, 20 backups)
- **Structured logging** with timestamps, levels, caller info

### Audit Trail

Every security-relevant action is logged:

| Action               | Severity | Detail                          |
|----------------------|----------|----------------------------------|
| LOGIN_SUCCESS        | info     | Username + timestamp             |
| LOGIN_FAILED         | warning  | Email used in attempt            |
| USER_REGISTER        | info     | New username                     |
| USER_UPDATED         | info     | Admin who made the change        |
| ASSESSMENT_CREATED   | info     | Score, gap count                 |
| LOGOUT               | info     | Username                         |

Audit logs include: user ID, IP address, User-Agent, action, resource, status.

---

## OWASP Top 10 (2021) Compliance

| OWASP Category       | Implemented Controls                                    |
|----------------------|--------------------------------------------------------|
| A01: Broken Access   | RBAC, JWT validation, login_required decorator          |
| A02: Crypto Failure  | HTTPS, HSTS, bcrypt, JWT HS256                          |
| A03: Injection       | Bleach sanitization, parameterized SQLAlchemy queries   |
| A04: Insecure Design | Rate limiting, input validation, audit logging          |
| A05: Security Misconfig | Centralized config, env-based secrets, Talisman     |
| A06: Vulnerable Components | Safety scans, pinned pip versions                |
| A07: Auth Failures   | JWT expiry, refresh tokens, bcrypt(12), password policy |
| A08: Integrity Failures | SAST via Bandit in CI/CD                           |
| A09: Logging Failures| Structured audit logs, Prometheus metrics               |
| A10: SSRF            | No external fetch endpoints in application              |

---

## SAST & Dependency Scanning

### Bandit (Static Analysis)

```bash
pip install bandit
bandit -r . -c .bandit
```

### Safety (Dependency Scan)

```bash
pip install safety
safety check -r requirements.txt
```

### CI/CD Integration (GitHub Actions example)

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - run: pip install bandit safety
      - run: bandit -r . -c .bandit
      - run: safety check -r requirements.txt
```

---

## API Reference

### Authentication

| Method | Endpoint              | Auth     | Description               |
|--------|-----------------------|----------|---------------------------|
| POST   | /api/auth/register    | Public   | Create account            |
| POST   | /api/auth/login       | Public   | Get JWT tokens            |
| POST   | /api/auth/refresh     | Public   | Refresh access token      |
| GET    | /api/auth/me          | Bearer   | Current user info         |
| POST   | /api/auth/logout      | Bearer   | Invalidate session        |

### Assessments

| Method | Endpoint                      | Auth     | Description                    |
|--------|-------------------------------|----------|--------------------------------|
| GET    | /api/controls                 | Public*  | All 93 ISO 27001 controls      |
| GET    | /api/regulations              | Public*  | All regulations with mappings  |
| POST   | /api/assess                   | Bearer   | Run gap analysis               |
| GET    | /api/assessments              | Bearer   | List user's assessments        |
| GET    | /api/assessments/:id          | Bearer   | Get assessment details         |

### Admin

| Method | Endpoint                      | Auth     | Description                    |
|--------|-------------------------------|----------|--------------------------------|
| GET    | /api/admin/audit-logs         | Admin    | View audit trail               |
| GET    | /api/admin/users              | Admin    | List all users                 |
| GET    | /api/admin/users/:id          | Admin    | Get user details               |
| PATCH  | /api/admin/users/:id          | Admin    | Update user role/status        |

### System

| Method | Endpoint                      | Auth     | Description                    |
|--------|-------------------------------|----------|--------------------------------|
| GET    | /health                       | Token    | Health check (DB status)       |

*Rate-limited but not authentication-gated.

---

## Page Routes

| Route       | Auth Required | Description                   |
|-------------|---------------|-------------------------------|
| /           | No            | Landing page                  |
| /login      | No            | Login form                    |
| /register   | No            | Registration form             |
| /dashboard  | No            | Compliance dashboard          |
| /assessment | Yes           | Self-assessment form          |
| /report     | Yes           | Gap analysis report           |
| /admin      | Admin only    | User mgmt + audit logs        |

---

## Gap Analysis Algorithm

1. User submits status (implemented/partial/not_implemented) for each of 93 controls
2. Backend compares against ISO 27001 standard:
   - **Implemented** = 100% weight
   - **Partial** = 50% weight
   - **Not Implemented** = 0% weight
3. Compliance score calculated per domain and overall
4. Missing controls flagged as **gaps** with remediation guidance
5. Regulatory compliance checked by mapping missing controls to GDPR articles,
   NIST CSF categories, and PCI DSS requirements
6. Penalty/fine information shown for regulatory non-compliance

---

## License

MIT
