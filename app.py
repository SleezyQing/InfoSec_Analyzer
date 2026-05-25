import json
import os
import re
import sys
from datetime import datetime, timezone

import bleach
from dotenv import load_dotenv
from flask import Flask, render_template, request, jsonify, session, g

load_dotenv()

from config import config_by_name
from models import db, User, UserRole, Assessment, AuditLog
from auth import (
    login_required,
    optional_auth,
    admin_required,
    create_access_token,
    create_refresh_token,
    decode_token,
    sanitize_input,
    validate_email,
    validate_password,
)
from middleware import (
    init_logging,
    limiter,
    audit_log,
    _write_audit_entry,
    log_request_info,
    security_headers,
)
from flask_talisman import Talisman
from flask_limiter.util import get_remote_address
from flask_cors import CORS
from prometheus_flask_exporter import PrometheusMetrics

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


def load_json(filename):
    with open(os.path.join(DATA_DIR, filename), "r") as f:
        return json.load(f)


def get_all_controls():
    data = load_json("iso_27001_controls.json")
    controls = []
    for domain in data["domains"]:
        for ctrl in domain["controls"]:
            ctrl["domain_id"] = domain["id"]
            ctrl["domain_name"] = domain["name"]
            controls.append(ctrl)
    return controls


def get_regulations():
    return load_json("regulations.json")["regulations"]


def analyze_gaps(org_controls):
    all_controls = get_all_controls()
    org_control_ids = {c["control_id"].strip().upper() for c in org_controls}
    org_control_map = {c["control_id"].strip().upper(): c for c in org_controls}

    total = len(all_controls)
    implemented = 0
    partial = 0
    missing = 0
    gaps = []
    compliance_by_domain = {}

    for ctrl in all_controls:
        cid = ctrl["id"].strip().upper()
        domain_key = ctrl["domain_name"]
        status = "missing"
        evidence = ""
        notes = ""

        if cid in org_control_map:
            oc = org_control_map[cid]
            status = oc.get("status", "not_implemented")
            evidence = oc.get("evidence", "")
            notes = oc.get("notes", "")

        if status == "implemented":
            implemented += 1
        elif status == "partial":
            partial += 1
        else:
            missing += 1
            gaps.append({
                "control_id": ctrl["id"],
                "control_name": ctrl["name"],
                "domain": ctrl["domain_name"],
                "description": ctrl["description"],
                "implementation_guidance": ctrl["implementation_guidance"],
                "mapped_regulations": ctrl.get("mapped_regulations", []),
                "status": "missing",
            })

        if domain_key not in compliance_by_domain:
            compliance_by_domain[domain_key] = {
                "total": 0, "implemented": 0, "partial": 0, "missing": 0
            }
        compliance_by_domain[domain_key]["total"] += 1
        compliance_by_domain[domain_key][
            status if status in ("implemented", "partial", "missing") else "missing"
        ] += 1

    for dm, data in compliance_by_domain.items():
        if data["total"] > 0:
            data["score"] = round(
                (data["implemented"] + 0.5 * data["partial"]) / data["total"] * 100, 1
            )
        else:
            data["score"] = 0

    overall_score = round((implemented + 0.5 * partial) / total * 100, 1) if total > 0 else 0

    return {
        "total_controls": total,
        "implemented": implemented,
        "partial": partial,
        "missing": missing,
        "overall_score": overall_score,
        "compliance_by_domain": compliance_by_domain,
        "gaps": gaps,
    }


def analyze_regulatory_compliance(org_controls, gap_analysis):
    regs = get_regulations()
    org_control_ids = {c["control_id"].strip().upper() for c in org_controls}
    results = []
    missing_control_ids = {g["control_id"].strip().upper() for g in gap_analysis["gaps"]}

    for reg in regs:
        total_articles = len(reg["key_articles"])
        compliant_articles = 0
        article_details = []

        for article in reg["key_articles"]:
            mapped = article.get("mapped_controls", [])
            mapped_upper = [m.strip().upper() for m in mapped]
            implemented_mapped = [
                m for m in mapped_upper if m in org_control_ids and m not in missing_control_ids
            ]
            missing_mapped = [m for m in mapped_upper if m in missing_control_ids]

            if len(missing_mapped) == 0 and len(mapped) > 0:
                compliant_articles += 1
                status = "compliant"
            elif len(implemented_mapped) > 0:
                status = "partially_compliant"
            else:
                status = "non_compliant"

            article_details.append({
                "article_id": article["id"],
                "title": article["title"],
                "description": article["description"],
                "status": status,
                "implemented_controls": implemented_mapped,
                "missing_controls": missing_mapped,
                "penalty": article["penalty_for_non_compliance"],
            })

        compliance_pct = round(compliant_articles / total_articles * 100, 1) if total_articles > 0 else 0
        results.append({
            "regulation_id": reg["id"],
            "regulation_name": reg["name"],
            "jurisdiction": reg["jurisdiction"],
            "description": reg["description"],
            "total_articles": total_articles,
            "compliant_articles": compliant_articles,
            "compliance_pct": compliance_pct,
            "article_details": article_details,
        })

    return results


def create_app(config_name=None):
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__)
    app.config.from_object(config_by_name.get(config_name, config_by_name["default"]))

    # Ensure all required directories exist
    os.makedirs(os.path.join(app.root_path, "instance"), exist_ok=True)
    os.makedirs(os.path.join(app.root_path, "logs"), exist_ok=True)
    os.makedirs(app.config.get("DATA_DIR", DATA_DIR), exist_ok=True)
    
    # Ensure database parent directory exists for SQLite
    db_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if db_uri.startswith("sqlite:///") and ":memory:" not in db_uri:
        db_path = db_uri.replace("sqlite:///", "")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

    db.init_app(app)

    Talisman(
        app,
        force_https=app.config["SESSION_COOKIE_SECURE"],
        strict_transport_security=True,
        strict_transport_security_max_age=31536000,
        strict_transport_security_include_subdomains=True,
        strict_transport_security_preload=True,
        content_security_policy={
            "default-src": "'self'",
            "script-src": ["'self'", "'unsafe-inline'"],
            "style-src": ["'self'", "'unsafe-inline'"],
            "img-src": ["'self'", "data:"],
            "font-src": ["'self'"],
            "connect-src": ["'self'"],
            "form-action": "'self'",
            "frame-ancestors": "'none'",
            "base-uri": "'self'",
        },
        content_security_policy_nonce_in=None,
        frame_options="DENY",
        frame_options_allow_from=None,
        referrer_policy="strict-origin-when-cross-origin",
    )

    CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=True)

    limiter.init_app(app)

    init_logging(app)

    PrometheusMetrics(app, group_by="endpoint")

    with app.app_context():
        db.create_all()
        _create_default_admin(app)

    register_error_handlers(app)
    register_routes(app)

    _validate_startup_config(app, config_name)

    app.after_request(security_headers)
    app.after_request(log_request_info)

    app.logger.info("Application initialized (env=%s)", config_name)
    return app


def _validate_startup_config(app, config_name):
    if config_name == "production":
        warnings = []
        # Secret keys
        if not app.config["SECRET_KEY"] or app.config["SECRET_KEY"] == "change-me-to-random-hex":
            warnings.append("SECRET_KEY is default or empty")
        if not app.config["JWT_SECRET_KEY"] or app.config["JWT_SECRET_KEY"] == "change-me-to-random-hex":
            warnings.append("JWT_SECRET_KEY is default or empty")
        # Check key randomness
        for key_name in ("SECRET_KEY", "JWT_SECRET_KEY"):
            val = app.config.get(key_name, "")
            if len(val) < 32:
                warnings.append(f"{key_name} is too short (< 32 chars)")
            if re.match(r'^[a-f0-9]{32,}$', val) or re.match(r'^[A-Za-z0-9!@#$%^&*()_+=-]{32,}$', val):
                pass  # looks random enough
            elif val in ("change-me-to-random-hex", "", "test-secret", "test-jwt-secret"):
                pass  # already warned above
            else:
                pass
        # Admin password
        admin_pw = os.environ.get("ADMIN_PASSWORD", "")
        if admin_pw == "ChangeMe123!!":
            warnings.append("ADMIN_PASSWORD is still default ('ChangeMe123!!')")
        # Database
        db_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")
        if "sqlite" in db_url:
            warnings.append("Using SQLite in production (use PostgreSQL instead)")
        # Database password presence
        if "postgresql" in db_url and "://" in db_url:
            pw = db_url.split("@")[0].split(":")[-1] if "@" in db_url else ""
            if not pw:
                warnings.append("DATABASE_URL missing password")
        # Secure cookies
        if not app.config["SESSION_COOKIE_SECURE"]:
            warnings.append("SESSION_COOKIE_SECURE is False in production")
        # CORS
        cors = app.config.get("CORS_ORIGINS", "")
        if cors == "*":
            warnings.append("CORS_ORIGINS is '*' (insecure)")
        # HTTPS redirect via Talisman
        force_https = app.config.get("TALISMAN_FORCE_HTTPS", app.config.get("SESSION_COOKIE_SECURE", False))
        if not force_https:
            warnings.append("TALISMAN force_https is disabled")
        # Rate limiting
        redis_url = os.environ.get("REDIS_URL", "")
        if not redis_url:
            warnings.append("REDIS_URL not set (rate limiting uses in-memory storage)")
        # Health check token
        hc_token = os.environ.get("HEALTH_CHECK_TOKEN", "")
        if not hc_token or hc_token == "change-me-to-random-hex":
            warnings.append("HEALTH_CHECK_TOKEN is default or empty")

        if warnings:
            app.logger.warning("Production startup warnings (%d):", len(warnings))
            for w in warnings:
                app.logger.warning("  ⚠ %s", w)
            print(f"[WARNING] Production startup: {len(warnings)} issue(s) found. See logs.", file=sys.stderr)
        else:
            app.logger.info("Production startup validation passed")


def _create_default_admin(app):
    admin_email = app.config["ADMIN_EMAIL"]
    existing = User.query.filter_by(email=admin_email).first()
    if not existing:
        admin = User(
            email=admin_email,
            username="admin",
            role=UserRole.ADMIN,
            is_active=True,
        )
        admin.set_password(os.environ.get("ADMIN_PASSWORD", "ChangeMe123!!"))
        db.session.add(admin)
        db.session.commit()
        app.logger.info("Default admin created: %s", admin_email)


def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        return jsonify({"error": "Bad request", "code": "BAD_REQUEST"}), 400

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401

    @app.errorhandler(403)
    def forbidden(e):
        return jsonify({"error": "Forbidden", "code": "FORBIDDEN"}), 403

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Not found", "code": "NOT_FOUND"}), 404

    @app.errorhandler(429)
    def ratelimited(e):
        return jsonify({
            "error": "Rate limit exceeded. Try again later.",
            "code": "RATE_LIMITED",
        }), 429

    @app.errorhandler(500)
    def internal_error(e):
        app.logger.error("Internal error: %s", e)
        return jsonify({"error": "Internal server error", "code": "SERVER_ERROR"}), 500


def register_routes(app):

    # ------------------------------------------------------------------ Public

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/health")
    def health():
        token = request.args.get("token", "")
        expected = app.config.get("HEALTH_CHECK_TOKEN", "")
        if expected and token != expected:
            return jsonify({"status": "unauthorized"}), 403

        db_ok = False
        try:
            db.session.execute(db.text("SELECT 1"))
            db_ok = True
        except Exception:
            pass

        return jsonify({
            "status": "healthy" if db_ok else "degraded",
            "version": "1.0.0",
            "database": "connected" if db_ok else "disconnected",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    # --------------------------------------------------------------- Auth API

    @app.route("/api/auth/register", methods=["POST"])
    @limiter.limit("5 per hour")
    def register():
        data = request.get_json(silent=True) or {}
        email = sanitize_input(data.get("email", ""))
        username = sanitize_input(data.get("username", ""))
        password = data.get("password", "")

        if not email or not username or not password:
            return jsonify({"error": "Email, username, and password required"}), 400

        if not validate_email(email):
            return jsonify({"error": "Invalid email format"}), 400

        valid, msg = validate_password(password)
        if not valid:
            return jsonify({"error": msg}), 400

        existing = User.query.filter(
            (User.email == email) | (User.username == username)
        ).first()
        if existing:
            return jsonify({"error": "Email or username already exists"}), 409

        user = User(email=email, username=username, role=UserRole.USER, is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        _write_audit_entry("USER_REGISTER", "user", str(user.id),
                           detail=f"User registered: {username}", severity="info")

        return jsonify({"message": "Registration successful", "user": user.to_dict()}), 201

    @app.route("/api/auth/login", methods=["POST"])
    @limiter.limit("10 per minute; 100 per hour")
    def login():
        data = request.get_json(silent=True) or {}
        email = sanitize_input(data.get("email", ""))
        password = data.get("password", "")

        if not email or not password:
            return jsonify({"error": "Email and password required"}), 400

        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            _write_audit_entry("LOGIN_FAILED", "user", None,
                               detail=f"Failed login for {email}", severity="warning")
            return jsonify({"error": "Invalid credentials"}), 401

        if not user.is_active:
            return jsonify({"error": "Account disabled. Contact admin."}), 403

        user.last_login_at = datetime.now(timezone.utc)
        user.last_login_ip = request.remote_addr or ""
        db.session.commit()

        access_token = create_access_token(user)
        refresh_token = create_refresh_token(user)

        _write_audit_entry("LOGIN_SUCCESS", "user", str(user.id),
                           detail=f"User logged in: {user.username}", severity="info")

        return jsonify({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user": user.to_dict(),
        })

    @app.route("/api/auth/refresh", methods=["POST"])
    @limiter.limit("5 per minute")
    def refresh():
        data = request.get_json(silent=True) or {}
        token = data.get("refresh_token", "")

        payload, error = decode_token(token)
        if error:
            return jsonify({"error": error}), 401
        if payload.get("type") != "refresh":
            return jsonify({"error": "Invalid token type"}), 401

        user = db.session.get(User, int(payload["sub"]))
        if not user or not user.is_active:
            return jsonify({"error": "User not found or inactive"}), 401

        access_token = create_access_token(user)
        return jsonify({"access_token": access_token})

    @app.route("/api/auth/me", methods=["GET"])
    @login_required
    def me():
        user = db.session.get(User, g.current_user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404
        return jsonify({"user": user.to_dict()})

    @app.route("/api/auth/logout", methods=["POST"])
    @login_required
    def logout():
        _write_audit_entry("LOGOUT", "user", str(g.current_user_id),
                           detail=f"User logged out: {g.current_username}", severity="info")
        return jsonify({"message": "Logged out successfully"})

    # --------------------------------------------------------------- Data API

    @app.route("/api/controls", methods=["GET"])
    @limiter.limit("30 per minute")
    def get_controls():
        data = load_json("iso_27001_controls.json")
        return jsonify(data)

    @app.route("/api/regulations", methods=["GET"])
    @limiter.limit("30 per minute")
    def get_regulations_api():
        return jsonify(get_regulations())

    @app.route("/api/assess", methods=["POST"])
    @login_required
    @limiter.limit("10 per hour")
    def assess():
        org_controls = request.json.get("controls", [])
        org_name = sanitize_input(request.json.get("organization", ""), 255)
        assessment_title = sanitize_input(request.json.get("title", "Self-Assessment"), 255)

        if not org_controls:
            return jsonify({"error": "No controls provided"}), 400

        gap_analysis = analyze_gaps(org_controls)
        regulatory_analysis = analyze_regulatory_compliance(org_controls, gap_analysis)
        overall_score = gap_analysis["overall_score"]

        assessment = Assessment(
            user_id=g.current_user_id,
            title=assessment_title,
            organization=org_name or "Unknown",
            controls_data=json.dumps(org_controls),
            gap_analysis=json.dumps(gap_analysis),
            regulatory_analysis=json.dumps(regulatory_analysis),
            overall_score=overall_score,
        )
        db.session.add(assessment)
        db.session.commit()

        _write_audit_entry(
            "ASSESSMENT_CREATED",
            "assessment",
            str(assessment.id),
            detail=f"Score: {overall_score}%, Gaps: {gap_analysis['missing']}",
            severity="info",
        )

        return jsonify({
            "assessment_id": assessment.id,
            "gap_analysis": gap_analysis,
            "regulatory_analysis": regulatory_analysis,
        })

    @app.route("/api/assessments", methods=["GET"])
    @login_required
    def list_assessments():
        page = request.args.get("page", 1, type=int)
        per_page = min(request.args.get("per_page", 20, type=int), 100)

        query = Assessment.query
        if g.current_role != UserRole.ADMIN.value and g.current_role != UserRole.AUDITOR.value:
            query = query.filter_by(user_id=g.current_user_id)

        assessments = query.order_by(Assessment.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )

        return jsonify({
            "assessments": [a.to_dict() for a in assessments.items],
            "total": assessments.total,
            "page": assessments.page,
            "pages": assessments.pages,
        })

    @app.route("/api/assessments/<int:assessment_id>", methods=["GET"])
    @login_required
    def get_assessment(assessment_id):
        assessment = db.session.get(Assessment, assessment_id)
        if not assessment:
            return jsonify({"error": "Assessment not found"}), 404

        if g.current_role not in (UserRole.ADMIN.value, UserRole.AUDITOR.value):
            if assessment.user_id != g.current_user_id:
                return jsonify({"error": "Forbidden"}), 403

        return jsonify({
            "id": assessment.id,
            "title": assessment.title,
            "organization": assessment.organization,
            "overall_score": assessment.overall_score,
            "gap_analysis": json.loads(assessment.gap_analysis) if assessment.gap_analysis else None,
            "regulatory_analysis": json.loads(assessment.regulatory_analysis) if assessment.regulatory_analysis else None,
            "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
        })

    # -------------------------------------------------------------- Admin API

    @app.route("/api/admin/audit-logs", methods=["GET"])
    @admin_required
    def get_audit_logs():
        page = request.args.get("page", 1, type=int)
        per_page = min(request.args.get("per_page", 50, type=int), 200)
        action = request.args.get("action", "")
        severity = request.args.get("severity", "")

        query = AuditLog.query
        if action:
            query = query.filter(AuditLog.action == action)
        if severity:
            query = query.filter(AuditLog.severity == severity)

        logs = query.order_by(AuditLog.timestamp.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )

        return jsonify({
            "logs": [l.to_dict() for l in logs.items],
            "total": logs.total,
            "page": logs.page,
            "pages": logs.pages,
        })

    @app.route("/api/admin/users", methods=["GET"])
    @admin_required
    def list_users():
        users = User.query.order_by(User.created_at.desc()).all()
        return jsonify({"users": [u.to_dict() for u in users]})

    @app.route("/api/admin/users/<int:user_id>", methods=["GET", "PATCH"])
    @admin_required
    def manage_user(user_id):
        user = db.session.get(User, user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        if request.method == "GET":
            return jsonify({"user": user.to_dict()})

        data = request.get_json(silent=True) or {}
        if "role" in data:
            valid_roles = [r.value for r in UserRole]
            if data["role"] not in valid_roles:
                return jsonify({"error": f"Invalid role. Must be one of: {valid_roles}"}), 400
            user.role = UserRole(data["role"])
        if "is_active" in data:
            user.is_active = bool(data["is_active"])

        db.session.commit()
        _write_audit_entry("USER_UPDATED", "user", str(user.id),
                           detail=f"User updated by admin: {g.current_username}", severity="info")
        return jsonify({"user": user.to_dict()})

    # ------------------------------------------------------------- Page routes

    @app.route("/dashboard")
    @optional_auth
    def dashboard():
        return render_template("dashboard.html")

    @app.route("/assessment")
    @login_required
    def assessment():
        data = load_json("iso_27001_controls.json")
        return render_template(
            "assessment.html", domains=data["domains"], clauses=data["clauses"]
        )

    @app.route("/login")
    def login_page():
        return render_template("login.html")

    @app.route("/register")
    def register_page():
        return render_template("register.html")

    @app.route("/report")
    @login_required
    def report():
        return render_template("report.html")

    @app.route("/admin")
    @admin_required
    def admin():
        return render_template("admin.html")

    @app.route("/api/save_report", methods=["POST"])
    @login_required
    def save_report():
        data = request.json
        session["last_report"] = data
        return jsonify({"status": "saved"})

    @app.route("/api/get_last_report", methods=["GET"])
    @login_required
    def get_last_report():
        return jsonify(session.get("last_report", None))


if __name__ == "__main__":
    _app = create_app()
    _app.run(debug=(_app.config.get("DEBUG", False)), host="0.0.0.0", port=5000)
