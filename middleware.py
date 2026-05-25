import os
import logging
import logging.handlers
from datetime import datetime, timezone
from functools import wraps

from flask import request, jsonify, g, current_app, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from models import db, AuditLog

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)


def init_logging(app):
    os.makedirs(os.path.join(app.root_path, "logs"), exist_ok=True)
    log_level = getattr(logging, app.config.get("LOG_LEVEL", "INFO"), logging.INFO)

    file_handler = logging.handlers.RotatingFileHandler(
        app.config.get("LOG_FILE", os.path.join(app.root_path, "logs", "app.log")),
        maxBytes=10 * 1024 * 1024,
        backupCount=10,
    )
    file_handler.setLevel(log_level)
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s "
        "[in %(pathname)s:%(lineno)d]"
    ))

    audit_handler = logging.handlers.RotatingFileHandler(
        app.config.get("AUDIT_LOG_FILE", os.path.join(app.root_path, "logs", "audit.log")),
        maxBytes=25 * 1024 * 1024,
        backupCount=20,
    )
    audit_handler.setLevel(logging.INFO)
    audit_handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(message)s"
    ))

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(log_level)
    stream_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s"
    ))

    app.logger.addHandler(file_handler)
    app.logger.addHandler(stream_handler)
    app.logger.setLevel(log_level)

    app.audit_logger = logging.getLogger("audit")
    app.audit_logger.addHandler(audit_handler)
    app.audit_logger.setLevel(logging.INFO)
    app.audit_logger.propagate = False

    app.logger.info("Logging initialized (level=%s)", log_level)


def audit_log(action, resource=None, resource_id=None, detail=None, severity="info"):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            result = f(*args, **kwargs)
            try:
                _write_audit_entry(
                    action=action,
                    resource=resource,
                    resource_id=resource_id,
                    detail=detail,
                    severity=severity,
                    status="success" if (result and result.status_code < 400) else "failure",
                )
            except Exception as e:
                current_app.logger.error("Audit log write failed: %s", e)
            return result
        return decorated
    return decorator


def _write_audit_entry(action, resource=None, resource_id=None, detail=None,
                       severity="info", status="success"):
    user_id = getattr(g, "current_user_id", None)
    username = getattr(g, "current_username", "anonymous")

    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        resource=resource,
        resource_id=resource_id,
        detail=detail,
        ip_address=request.remote_addr or "",
        user_agent=request.headers.get("User-Agent", "")[:512],
        status=status,
        severity=severity,
    )
    db.session.add(entry)
    db.session.commit()

    current_app.audit_logger.info(
        "[%s] %s | user=%s action=%s resource=%s/%s ip=%s status=%s",
        severity.upper(), action, username, action, resource or "-",
        resource_id or "-", request.remote_addr or "-", status,
    )


def log_request_info(response):
    user_id = getattr(g, "current_user_id", None)
    current_app.logger.info(
        "%s %s %s [user=%s] -> %s",
        request.method,
        request.path,
        request.remote_addr,
        user_id or "anonymous",
        response.status_code,
    )
    return response


def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=(), interest-cohort=()"
    )
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response
