"""Safe SQLite-to-PostgreSQL Migration Script.

Non-destructively transfers legacy SQLite scan_history records into PostgreSQL
(configured via DATABASE_URL) while preventing duplicate insertions.
Never deletes or modifies the source SQLite database.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
import sqlite3
import sys
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from config import _normalize_database_url
from models import ScanHistory, User, db
from flask import Flask


def parse_timestamp(ts_str: str) -> datetime:
    """Parse legacy UTC timestamp strings into timezone-aware datetime."""
    if not ts_str:
        return datetime.now(timezone.utc)
    cleaned = ts_str.replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def migrate_sqlite_to_postgres(sqlite_path: str, pg_url: str, owner_username: str | None = None) -> dict:
    """Copy records from SQLite to PostgreSQL idempotently."""
    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(f"SQLite file not found: {sqlite_path}")
    if not pg_url:
        raise ValueError("Target PostgreSQL URL (DATABASE_URL) is required.")

    normalized_pg = _normalize_database_url(pg_url, sqlite_path)
    if not normalized_pg.startswith("postgresql"):
        raise ValueError("Target URL must be a PostgreSQL connection string.")

    src_conn = sqlite3.connect(sqlite_path)
    src_conn.row_factory = sqlite3.Row
    try:
        rows = src_conn.execute("SELECT * FROM scan_history ORDER BY id ASC").fetchall()
    finally:
        src_conn.close()

    temp_app = Flask(__name__)
    temp_app.config["SQLALCHEMY_DATABASE_URI"] = normalized_pg
    temp_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    db.init_app(temp_app)

    inserted = 0
    skipped = 0

    with temp_app.app_context():
        db.create_all()
        owner_id = None
        if owner_username:
            user = User.query.filter_by(username=owner_username).first()
            if user:
                owner_id = user.id

        for row in rows:
            row_dict = dict(row)
            ts = parse_timestamp(row_dict.get("timestamp", ""))
            mode = (row_dict.get("mode") or "TEXT").upper()
            preview = row_dict.get("target_preview") or ""

            exists = ScanHistory.query.filter_by(
                timestamp=ts,
                mode=mode,
                target_preview=preview,
            ).first()
            if exists:
                skipped += 1
                continue

            status = row_dict.get("status") or "Unknown"
            risk_level = row_dict.get("risk_level") or "Low"
            verdict = row_dict.get("verdict") or (
                "Likely Phishing" if risk_level == "High" else (
                    "Suspicious" if risk_level == "Medium" else "Safe"
                )
            )
            scan = ScanHistory(
                scan_uuid=row_dict.get("scan_uuid") or str(uuid.uuid4()),
                user_id=owner_id,
                timestamp=ts,
                mode=mode,
                subject=row_dict.get("subject"),
                target_preview=preview[:255],
                input_content=row_dict.get("input_content") or preview,
                verdict=verdict,
                status=status,
                risk_score=int(row_dict.get("risk_score") or (75 if risk_level == "High" else 40 if risk_level == "Medium" else 10)),
                risk_level=risk_level,
                confidence=row_dict.get("confidence"),
                analysis_type=row_dict.get("analysis_type") or "Legacy SQLite Import",
                indicators_json=row_dict.get("indicators_json") or "[]",
                explanation=row_dict.get("explanation") or "Migrated from local SQLite scan history.",
                recommendation=row_dict.get("recommendation"),
                app_version=row_dict.get("app_version"),
                deleted=bool(row_dict.get("deleted", 0)),
            )
            db.session.add(scan)
            inserted += 1

        db.session.commit()

    return {"total_source": len(rows), "inserted": inserted, "skipped_duplicates": skipped}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Migrate SQLite scan history to PostgreSQL safely.")
    parser.add_argument("--sqlite", default="data/scan_history.db", help="Path to source SQLite DB.")
    parser.add_argument("--pg-url", default=os.environ.get("DATABASE_URL", ""), help="Target PostgreSQL URL.")
    parser.add_argument("--owner", default=None, help="Optional username to assign migrated records to.")
    args = parser.parse_args()

    summary = migrate_sqlite_to_postgres(args.sqlite, args.pg_url, args.owner)
    print(f"[+] Migration complete: {summary}")
