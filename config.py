"""Application Configuration Module.

Supports local SQLite for development/testing and managed PostgreSQL
via DATABASE_URL for production deployments (e.g., Render).
"""

from __future__ import annotations

import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))



def _normalize_database_url(raw_url: str | None, db_path: str) -> str:
    """Normalize DATABASE_URL to use the installed psycopg2 driver."""
    if raw_url and raw_url.strip():
        url = raw_url.strip()

        if url.startswith("postgres://"):
            url = "postgresql+psycopg2://" + url[len("postgres://"):]

        elif url.startswith("postgresql+psycopg://"):
            url = "postgresql+psycopg2://" + url[len("postgresql+psycopg://"):]

        elif url.startswith("postgresql://"):
            url = "postgresql+psycopg2://" + url[len("postgresql://"):]

        return url

    return f"sqlite:///{db_path}"



class Config:
    """Base configuration loaded from environment variables."""

    APP_VERSION = os.environ.get("APP_VERSION", "2.0.0")
    DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
    DB_PATH = os.environ.get("HISTORY_DB_PATH", os.path.join(DATA_DIR, "scan_history.db"))

    RAW_DATABASE_URL = os.environ.get("DATABASE_URL")
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(RAW_DATABASE_URL, DB_PATH)
    IS_POSTGRES = SQLALCHEMY_DATABASE_URI.startswith("postgresql")

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = (
        {
            "pool_pre_ping": True,
            "pool_recycle": 300,
            "pool_size": 5,
            "max_overflow": 10,
        }
        if IS_POSTGRES
        else {
            "connect_args": {"timeout": 15},
        }
    )

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    JSON_SORT_KEYS = False

    # Session & Cookie Security
    IS_PRODUCTION = (
        os.environ.get("RENDER", "").lower() == "true"
        or os.environ.get("FLASK_ENV", "").lower() == "production"
    )

    if IS_PRODUCTION and not IS_POSTGRES:
        raise RuntimeError(
            "DATABASE_URL must point to PostgreSQL in production. "
            "SQLite is not permitted for production scan history."
        )
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = IS_PRODUCTION

    # Rate limiting defaults
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_ENABLED = os.environ.get("RATELIMIT_ENABLED", "true").lower() == "true"
