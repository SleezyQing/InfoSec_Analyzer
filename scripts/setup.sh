#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# InfoSec Analyzer — First-Run Setup
# ============================================================
# Run once after cloning the repo:
#   bash scripts/setup.sh
# ============================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; }

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

info "=== InfoSec Analyzer Setup ==="
info ""

# --------------------------------------------------
# 1. Check Python
# --------------------------------------------------
info "1. Checking Python..."
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" &>/dev/null; then
        PY_VER=$("$cmd" --version 2>&1)
        if echo "$PY_VER" | grep -qE "Python 3\.(1[1-9]|[2-9][0-9])"; then
            PYTHON="$cmd"
            info "   Found: $PY_VER"
            break
        fi
    fi
done

if [ -z "$PYTHON" ]; then
    error "Python 3.11+ is required. Install it first."
    exit 1
fi

# --------------------------------------------------
# 2. Create .env if missing
# --------------------------------------------------
info "2. Checking .env file..."
if [ ! -f ".env" ]; then
    warn "   .env not found. Generating production secrets..."
    bash scripts/generate_secrets.sh > .env
    # Set dev-friendly defaults
    sed -i 's/^FLASK_ENV=.*/FLASK_ENV=development/' .env
    sed -i 's|^DATABASE_URL=.*|DATABASE_URL=sqlite:///instance/app.db|' .env
    sed -i 's|^CORS_ORIGINS=.*|CORS_ORIGINS=http://localhost:5000|' .env
    sed -i 's/^SESSION_COOKIE_SECURE=.*/SESSION_COOKIE_SECURE=false/' .env
    info "   .env created with development defaults."
else
    info "   .env already exists. Skipping."
fi

# --------------------------------------------------
# 3. Create virtual environment
# --------------------------------------------------
info "3. Setting up virtual environment..."
if [ ! -d "venv" ]; then
    "$PYTHON" -m venv venv
    info "   Virtual environment created."
else
    info "   venv/ already exists. Skipping."
fi

source venv/bin/activate

# --------------------------------------------------
# 4. Install dependencies
# --------------------------------------------------
info "4. Installing Python dependencies..."
pip install --quiet --upgrade pip setuptools wheel
pip install --quiet -r requirements.txt
info "   Dependencies installed."

# --------------------------------------------------
# 5. Create required directories
# --------------------------------------------------
info "5. Creating runtime directories..."
mkdir -p instance logs
info "   Directories ready."

# --------------------------------------------------
# 6. Initialize database
# --------------------------------------------------
info "6. Initializing database..."
python -c "
from app import create_app
app = create_app()
print('   Database tables created.')
"
info "   Database initialized."

# --------------------------------------------------
# 7. Run security checks
# --------------------------------------------------
info "7. Running security checks..."
if command -v bandit &>/dev/null; then
    bandit -r . -c .bandit -q 2>/dev/null && info "   Bandit SAST: OK" || warn "   Bandit: warnings found"
else
    pip install --quiet bandit
    bandit -r . -c .bandit -q 2>/dev/null && info "   Bandit SAST: OK" || warn "   Bandit: warnings found"
fi

if command -v safety &>/dev/null; then
    safety check -r requirements.txt -q 2>/dev/null && info "   Safety: no known vulnerabilities" || warn "   Safety: issues found"
else
    info "   Safety: skipped (install with 'pip install safety' to enable)"
fi

# --------------------------------------------------
# 8. Done
# --------------------------------------------------
info ""
info "=== Setup Complete ==="
info ""
info "To start the development server:"
info "   source venv/bin/activate"
info "   python app.py"
info ""
info "Then open: http://localhost:5000"
info ""
info "Login with:"
info "   Email:    $(grep ^ADMIN_EMAIL .env | cut -d= -f2)"
info "   Password: $(grep ^ADMIN_PASSWORD .env | cut -d= -f2)"
info ""
info "For production deployment, see DEPLOYMENT.md"
