"""Database Models (SQLAlchemy ORM).

Defines User, ScanHistory, and DeployHistory tables compatible with both
PostgreSQL (production) and SQLite (local development).
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid
from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Registered application user."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    scans = db.relationship("ScanHistory", backref="owner", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ScanHistory(db.Model):
    """Persistent scan history record."""

    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)
    scan_uuid = db.Column(
        db.String(36),
        unique=True,
        nullable=False,
        index=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    mode = db.Column(db.String(16), nullable=False, index=True)
    subject = db.Column(db.String(300), nullable=True)
    target_preview = db.Column(db.String(255), nullable=False)
    input_content = db.Column(db.Text, nullable=True)
    verdict = db.Column(db.String(32), nullable=False, index=True)
    status = db.Column(db.String(64), nullable=False)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_level = db.Column(db.String(16), nullable=False, index=True)
    confidence = db.Column(db.Float, nullable=True)
    analysis_type = db.Column(db.String(64), nullable=True)
    indicators_json = db.Column(db.Text, nullable=False, default="[]")
    explanation = db.Column(db.Text, nullable=False, default="")
    recommendation = db.Column(db.Text, nullable=True)
    app_version = db.Column(db.String(32), nullable=True)
    deleted = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def get_indicators(self) -> list:
        try:
            return json.loads(self.indicators_json or "[]")
        except Exception:
            return []

    def to_summary_dict(self) -> dict:
        ts_str = self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if self.timestamp else ""
        return {
            "id": self.id,
            "scan_uuid": self.scan_uuid,
            "timestamp": ts_str,
            "timestamp_iso": self.timestamp.isoformat() if self.timestamp else None,
            "mode": self.mode,
            "subject": self.subject,
            "target_preview": self.target_preview,
            "verdict": self.verdict,
            "status": self.status,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
            "analysis_type": self.analysis_type,
            "explanation": self.explanation,
        }

    def to_detail_dict(self) -> dict:
        data = self.to_summary_dict()
        data.update({
            "input_content": self.input_content,
            "indicators": self.get_indicators(),
            "recommendation": self.recommendation,
            "app_version": self.app_version,
        })
        return data


class DeployHistory(db.Model):
    """Log of application startups and deployments."""

    __tablename__ = "deploy_history"

    id = db.Column(db.Integer, primary_key=True)
    deployed_at = db.Column(db.String(64), nullable=False)
    app_version = db.Column(db.String(32), nullable=False)
    release_id = db.Column(db.String(64), nullable=False)
    scans_at_deploy = db.Column(db.Integer, nullable=False, default=0)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "deployed_at": self.deployed_at,
            "app_version": self.app_version,
            "release_id": self.release_id,
            "scans_at_deploy": self.scans_at_deploy,
        }
