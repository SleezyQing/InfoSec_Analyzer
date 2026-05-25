import os
from datetime import timedelta

basedir = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", os.urandom(64).hex())
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", os.urandom(64).hex())
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(
        hours=int(os.environ.get("JWT_ACCESS_TOKEN_EXPIRES_HOURS", 1))
    )
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(
        days=int(os.environ.get("JWT_REFRESH_TOKEN_EXPIRES_DAYS", 7))
    )

    db_path = os.path.join(basedir, 'instance', 'app.db')
    DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{db_path}")
    
    # Convert relative SQLite paths to absolute
    if DATABASE_URL.startswith("sqlite:///"):
        db_path_part = DATABASE_URL.replace("sqlite:///", "")
        if not db_path_part.startswith("/"):  # relative path
            db_path_part = os.path.join(basedir, db_path_part)
        DATABASE_URL = f"sqlite:///{db_path_part}"
    
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = DATABASE_URL

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    REDIS_URL = os.environ.get("REDIS_URL")
    RATE_LIMIT_STORAGE_URI = REDIS_URL or "memory://"

    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:5000").split(",")

    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@infosec.local")
    MAINTENANCE_MODE = os.environ.get("MAINTENANCE_MODE", "false").lower() == "true"

    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
    LOG_FILE = os.environ.get("LOG_FILE", os.path.join(basedir, "logs", "app.log"))
    AUDIT_LOG_FILE = os.environ.get(
        "AUDIT_LOG_FILE", os.path.join(basedir, "logs", "audit.log")
    )

    BCRYPT_ROUNDS = int(os.environ.get("BCRYPT_ROUNDS", 12))

    SENTRY_DSN = os.environ.get("SENTRY_DSN")

    HEALTH_CHECK_TOKEN = os.environ.get("HEALTH_CHECK_TOKEN", "changeme")


class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SESSION_COOKIE_SECURE = False


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
        "pool_size": 10,
        "max_overflow": 20,
    }


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
