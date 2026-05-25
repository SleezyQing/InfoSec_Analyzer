import functools
import re
from datetime import datetime, timedelta, timezone

import jwt
import bleach
from flask import current_app, request, jsonify, g

from models import User, UserRole


def sanitize_input(value, max_length=255):
    if not isinstance(value, str):
        return value
    cleaned = bleach.clean(value.strip(), tags=[], strip=True)
    return cleaned[:max_length]


def validate_email(email):
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(pattern, email))


def validate_password(password):
    if len(password) < 12:
        return False, "Password must be at least 12 characters"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must contain a lowercase letter"
    if not re.search(r"\d", password):
        return False, "Password must contain a digit"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-]", password):
        return False, "Password must contain a special character"
    return True, ""


def create_access_token(user):
    expiry = datetime.now(timezone.utc) + current_app.config["JWT_ACCESS_TOKEN_EXPIRES"]
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "username": user.username,
        "role": user.role.value,
        "type": "access",
        "iat": datetime.now(timezone.utc),
        "exp": expiry,
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def create_refresh_token(user):
    expiry = datetime.now(timezone.utc) + current_app.config["JWT_REFRESH_TOKEN_EXPIRES"]
    payload = {
        "sub": str(user.id),
        "type": "refresh",
        "iat": datetime.now(timezone.utc),
        "exp": expiry,
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def decode_token(token):
    try:
        payload = jwt.decode(
            token,
            current_app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
            options={"require": ["exp", "iat", "sub"]},
        )
        return payload, None
    except jwt.ExpiredSignatureError:
        return None, "Token has expired"
    except jwt.InvalidTokenError as e:
        return None, f"Invalid token: {str(e)}"


def login_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]

        if not token:
            token = request.cookies.get("access_token")

        if not token:
            return jsonify({"error": "Authentication required", "code": "AUTH_REQUIRED"}), 401

        payload, error = decode_token(token)
        if error:
            return jsonify({"error": error, "code": "TOKEN_INVALID"}), 401

        g.current_user_id = int(payload["sub"])
        g.current_user_email = payload.get("email")
        g.current_username = payload.get("username")
        g.current_role = payload.get("role")
        return f(*args, **kwargs)

    return decorated


def optional_auth(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]
        if not token:
            token = request.cookies.get("access_token")

        if token:
            payload, error = decode_token(token)
            if not error:
                g.current_user_id = int(payload["sub"])
                g.current_user_email = payload.get("email")
                g.current_username = payload.get("username")
                g.current_role = payload.get("role")

        return f(*args, **kwargs)

    return decorated


def role_required(*roles):
    def decorator(f):
        @functools.wraps(f)
        @login_required
        def decorated(*args, **kwargs):
            if g.current_role not in roles:
                return jsonify({
                    "error": "Insufficient permissions",
                    "code": "FORBIDDEN",
                    "required_roles": list(roles),
                }), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


def admin_required(f):
    return role_required(UserRole.ADMIN.value)(f)
