"""AI-Based Phishing Detection System.

Flask Web Application providing an interactive cybersecurity dashboard and REST API
for detecting phishing attacks in emails, SMS, text messages, and URLs, with
permanent PostgreSQL/SQLite scan history, analytics, and CSV/PDF exports.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import json
import os
import sys
from typing import Any, Dict, Optional

from flask import Flask, Response, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate
from fpdf import FPDF
from sqlalchemy import inspect, text

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from config import Config
from detector.message_detector import MessageDetector
from detector.url_detector import URLDetector
from models import DeployHistory, ScanHistory, db

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
migrate = Migrate(app, db)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["300 per hour"],
    storage_uri=app.config["RATELIMIT_STORAGE_URI"],
    enabled=app.config["RATELIMIT_ENABLED"],
)

# Initialize detectors once on startup
message_detector = MessageDetector()
url_detector = URLDetector()


def _detect_release() -> str:
    for var in ("GIT_COMMIT", "RENDER_GIT_COMMIT", "SOURCE_VERSION", "RAILWAY_GIT_COMMIT_SHA", "HEROKU_SLUG_COMMIT"):
        if os.environ.get(var):
            return os.environ[var][:12]
    return "local"


def _ensure_legacy_sqlite_columns() -> None:
    """Non-destructively add new columns if an older SQLite scan_history.db exists."""
    if app.config["IS_POSTGRES"]:
        return
    inspector = inspect(db.engine)
    if "scan_history" not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns("scan_history")}
    alter_statements = [
        ("scan_uuid", "ALTER TABLE scan_history ADD COLUMN scan_uuid VARCHAR(36)"),
        ("user_id", "ALTER TABLE scan_history ADD COLUMN user_id INTEGER"),
        ("subject", "ALTER TABLE scan_history ADD COLUMN subject VARCHAR(300)"),
        ("input_content", "ALTER TABLE scan_history ADD COLUMN input_content TEXT"),
        ("verdict", "ALTER TABLE scan_history ADD COLUMN verdict VARCHAR(32) DEFAULT 'Suspicious'"),
        ("risk_score", "ALTER TABLE scan_history ADD COLUMN risk_score INTEGER DEFAULT 0"),
        ("analysis_type", "ALTER TABLE scan_history ADD COLUMN analysis_type VARCHAR(64)"),
        ("indicators_json", "ALTER TABLE scan_history ADD COLUMN indicators_json TEXT DEFAULT '[]'"),
        ("explanation", "ALTER TABLE scan_history ADD COLUMN explanation TEXT DEFAULT ''"),
        ("recommendation", "ALTER TABLE scan_history ADD COLUMN recommendation TEXT"),
    ]
    for col_name, stmt in alter_statements:
        if col_name not in existing:
            db.session.execute(text(stmt))

    # Normalize legacy SQLite timestamp strings ('YYYY-MM-DD HH:MM:SS UTC' -> ISO-compatible)
    db.session.execute(text("UPDATE scan_history SET timestamp = REPLACE(timestamp, ' UTC', '') WHERE timestamp LIKE '% UTC'"))
    # Backfill NULL scan_uuid / verdict / risk_score on legacy rows
    legacy_rows = db.session.execute(text("SELECT id, risk_level FROM scan_history WHERE scan_uuid IS NULL")).fetchall()
    if legacy_rows:
        import uuid as _uuid
        for row_id, r_lvl in legacy_rows:
            v = "Likely Phishing" if r_lvl == "High" else ("Suspicious" if r_lvl == "Medium" else "Safe")
            rs = 75 if r_lvl == "High" else (40 if r_lvl == "Medium" else 10)
            db.session.execute(
                text("UPDATE scan_history SET scan_uuid = :u, verdict = COALESCE(verdict, :v), risk_score = COALESCE(risk_score, :rs) WHERE id = :id"),
                {"u": str(_uuid.uuid4()), "v": v, "rs": rs, "id": row_id},
            )
    db.session.commit()


def init_storage() -> None:
    """Initialize database tables non-destructively and record startup."""
    if not app.config["IS_POSTGRES"]:
        db_dir = os.path.dirname(app.config["DB_PATH"])
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
    with app.app_context():
        db.create_all()
        _ensure_legacy_sqlite_columns()
        try:
            count = db.session.query(ScanHistory).count()
            deploy = DeployHistory(
                deployed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                app_version=app.config["APP_VERSION"],
                release_id=_detect_release(),
                scans_at_deploy=count,
            )
            db.session.add(deploy)
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            app.logger.warning(f"Could not log deploy_history: {exc}")


if os.environ.get("SKIP_INIT_STORAGE") != "1":
    init_storage()


@app.after_request
def add_security_headers(response: Response) -> Response:
    """Attach standard HTTP security headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    return response


def _record_scan(
    mode: str,
    preview: str,
    input_content: str,
    result: Dict[str, Any],
    subject: Optional[str] = None,
) -> Optional[str]:
    """Persist a scan to the database and return its scan_uuid."""
    try:
        clean_preview = (preview[:120] + "...") if len(preview) > 120 else preview
        conf_val = float(result["confidence_score"]) if result.get("confidence_score") is not None else None
        scan = ScanHistory(
            user_id=None,
            mode=mode.upper(),
            subject=(subject[:300] if subject else None),
            target_preview=clean_preview,
            input_content=input_content[:20000],
            verdict=result.get("verdict", "Suspicious"),
            status=result.get("status", "Unknown"),
            risk_score=int(result.get("risk_score", 0)),
            risk_level=result.get("risk_level", "Unknown"),
            confidence=conf_val,
            analysis_type=result.get("analysis_type"),
            indicators_json=json.dumps(result.get("indicators", [])),
            explanation=result.get("explanation", ""),
            recommendation=result.get("recommendation", ""),
            app_version=app.config["APP_VERSION"],
        )
        db.session.add(scan)
        db.session.commit()
        return scan.scan_uuid
    except Exception as exc:
        db.session.rollback()
        app.logger.warning(f"Could not record scan history: {exc}")
        return None


def _sanitize_csv_cell(value: Any) -> str:
    """Prevent CSV formula injection in spreadsheet applications."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _safe_pdf_text(value: Any) -> str:
    """Encode text safely for core PDF Latin-1 fonts."""
    s = "" if value is None else str(value)
    return s.encode("latin-1", errors="replace").decode("latin-1")


@app.route("/")
def index():
    """Render the primary cybersecurity dashboard."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health_check():
    """System health check and component diagnostics."""
    db_ok = False
    try:
        db.session.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return jsonify({
        "status": "healthy" if db_ok else "degraded",
        "service": "AI-Based Phishing Detection System",
        "version": app.config["APP_VERSION"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": {
            "message_model_loaded": message_detector.model_loaded,
            "message_model_status": "Ready" if message_detector.model_loaded else "Heuristic Fallback",
            "message_load_error": message_detector.load_error,
            "url_model_loaded": url_detector.model_loaded,
            "url_model_status": "Ready" if url_detector.model_loaded else "Heuristic Fallback",
            "url_load_error": url_detector.load_error,
            "history_db_available": db_ok,
            "database_backend": "postgresql" if app.config["IS_POSTGRES"] else "sqlite",
        },
    }), 200


@app.route("/api/analyze/message", methods=["POST"])
@limiter.limit("60 per minute")
def analyze_message():
    """Analyze email, SMS, or general text message content."""
    if not request.is_json:
        return jsonify({
            "error": "Bad Request",
            "message": "Request payload must be formatted as application/json.",
        }), 400

    data = request.get_json(silent=True) or {}
    text_val = data.get("text", "")
    mode = str(data.get("mode", "text")).lower()
    subject = data.get("subject", "")
    if subject is not None and not isinstance(subject, str):
        subject = str(subject)

    if mode not in {"email", "sms", "text"}:
        return jsonify({
            "error": "Invalid Mode",
            "message": f"Unsupported analysis mode '{mode}'. Choose 'email', 'sms', or 'text'.",
        }), 400

    if not isinstance(text_val, str) or not text_val.strip():
        return jsonify({
            "error": "Missing Input",
            "message": "Message text cannot be empty.",
        }), 400

    if len(text_val) > 20000:
        return jsonify({
            "error": "Payload Too Large",
            "message": "Message text exceeds maximum allowed size (20,000 characters).",
        }), 400

    try:
        result = message_detector.analyze(text=text_val, mode=mode, subject=subject)
        preview_src = f"[{subject.strip()}] {text_val.strip()}" if mode == "email" and subject and subject.strip() else text_val.strip()
        scan_uuid = _record_scan(
            mode=mode,
            preview=preview_src,
            input_content=text_val,
            result=result,
            subject=subject.strip() if mode == "email" and subject else None,
        )
        result["scan_uuid"] = scan_uuid
        result["saved_to_history"] = scan_uuid is not None
        return jsonify(result), 200
    except Exception as exc:
        app.logger.error(f"Error during message analysis: {exc}")
        return jsonify({
            "error": "Analysis Failure",
            "message": "An unexpected error occurred during message inspection.",
        }), 500


@app.route("/api/analyze/url", methods=["POST"])
@limiter.limit("60 per minute")
def analyze_url():
    """Analyze a single URL statically for phishing patterns."""
    if not request.is_json:
        return jsonify({
            "error": "Bad Request",
            "message": "Request payload must be formatted as application/json.",
        }), 400

    data = request.get_json(silent=True) or {}
    url_val = data.get("url", "")

    if not isinstance(url_val, str) or not url_val.strip():
        return jsonify({
            "error": "Missing Input",
            "message": "URL cannot be empty.",
        }), 400

    if len(url_val) > 2000:
        return jsonify({
            "error": "Payload Too Large",
            "message": "URL exceeds maximum allowed length (2,000 characters).",
        }), 400

    try:
        result = url_detector.analyze(url_val)
        scan_uuid = _record_scan(
            mode="URL",
            preview=url_val.strip(),
            input_content=url_val.strip(),
            result=result,
        )
        result["scan_uuid"] = scan_uuid
        result["saved_to_history"] = scan_uuid is not None
        return jsonify(result), 200
    except Exception as exc:
        app.logger.error(f"Error during URL analysis: {exc}")
        return jsonify({
            "error": "Analysis Failure",
            "message": "An unexpected error occurred during URL inspection.",
        }), 500


def _filtered_history_query():
    """Build a filtered ScanHistory query."""
    query = ScanHistory.query.filter(ScanHistory.deleted.is_(False))

    search = (request.args.get("q") or "").strip()
    if search:
        like_pat = f"%{search}%"
        query = query.filter(
            db.or_(
                ScanHistory.target_preview.ilike(like_pat),
                ScanHistory.subject.ilike(like_pat),
                ScanHistory.explanation.ilike(like_pat),
            )
        )

    mode_filter = (request.args.get("mode") or "").strip().upper()
    if mode_filter and mode_filter != "ALL":
        query = query.filter(ScanHistory.mode == mode_filter)

    verdict_filter = (request.args.get("verdict") or "").strip()
    if verdict_filter and verdict_filter.lower() != "all":
        query = query.filter(ScanHistory.verdict == verdict_filter)

    date_from = (request.args.get("date_from") or "").strip()
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
            query = query.filter(ScanHistory.timestamp >= dt_from)
        except ValueError:
            pass

    date_to = (request.args.get("date_to") or "").strip()
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(tzinfo=timezone.utc) + timedelta(days=1)
            query = query.filter(ScanHistory.timestamp < dt_to)
        except ValueError:
            pass

    sort = (request.args.get("sort") or "newest").strip().lower()
    if sort == "oldest":
        query = query.order_by(ScanHistory.id.asc())
    elif sort == "risk_desc":
        query = query.order_by(ScanHistory.risk_score.desc(), ScanHistory.id.desc())
    elif sort == "risk_asc":
        query = query.order_by(ScanHistory.risk_score.asc(), ScanHistory.id.desc())
    else:
        query = query.order_by(ScanHistory.id.desc())

    return query


@app.route("/api/history", methods=["GET"])
def get_history():
    """Retrieve scan history with search, filters, and pagination."""
    try:
        limit = min(max(int(request.args.get("limit", 25)), 1), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        limit, offset = 25, 0

    query = _filtered_history_query()
    total = query.count()
    rows = query.limit(limit).offset(offset).all()

    return jsonify({
        "history": [row.to_summary_dict() for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }), 200


@app.route("/api/history/<scan_uuid>", methods=["GET"])
def get_scan_detail(scan_uuid: str):
    """Retrieve full details of a single scan."""
    scan = ScanHistory.query.filter_by(scan_uuid=scan_uuid, deleted=False).first()
    if not scan:
        return jsonify({"error": "Not Found", "message": "Scan record not found."}), 404
    return jsonify(scan.to_detail_dict()), 200


@app.route("/api/history/<scan_uuid>", methods=["DELETE"])
def delete_scan(scan_uuid: str):
    """Soft-delete a single scan record."""
    scan = ScanHistory.query.filter_by(scan_uuid=scan_uuid, deleted=False).first()
    if not scan:
        return jsonify({"error": "Not Found", "message": "Scan record not found."}), 404
    scan.deleted = True
    db.session.commit()
    return jsonify({"message": "Scan record deleted.", "scan_uuid": scan_uuid}), 200


@app.route("/api/history/clear", methods=["POST"])
def clear_history():
    """Soft-delete all scan history."""
    ScanHistory.query.filter_by(deleted=False).update(
        {"deleted": True}, synchronize_session=False
    )
    db.session.commit()
    return jsonify({"message": "Scan history cleared."}), 200


@app.route("/api/history/export/csv", methods=["GET"])
def export_history_csv():
    """Export filtered scan history as CSV."""
    rows = _filtered_history_query().limit(1000).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Scan ID", "Timestamp (UTC)", "Mode", "Preview",
        "Verdict", "Risk Score", "Risk Level", "Model Confidence", "Explanation"
    ])
    for r in rows:
        ts = r.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if r.timestamp else ""
        writer.writerow([
            _sanitize_csv_cell(r.scan_uuid),
            _sanitize_csv_cell(ts),
            _sanitize_csv_cell(r.mode),
            _sanitize_csv_cell(r.target_preview),
            _sanitize_csv_cell(r.verdict),
            r.risk_score,
            _sanitize_csv_cell(r.risk_level),
            f"{round(r.confidence * 100, 1)}%" if r.confidence is not None else "N/A",
            _sanitize_csv_cell(r.explanation),
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=phishing_scan_history.csv"},
    )


@app.route("/api/history/<scan_uuid>/pdf", methods=["GET"])
def export_scan_pdf(scan_uuid: str):
    """Generate and download a PDF threat report for a specific scan."""
    scan = ScanHistory.query.filter_by(scan_uuid=scan_uuid, deleted=False).first()
    if not scan:
        return jsonify({"error": "Not Found", "message": "Scan record not found."}), 404

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "AI-Based Phishing Detection - Scan Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    ts = scan.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.timestamp else ""
    pdf.cell(0, 6, _safe_pdf_text(f"Scan ID: {scan.scan_uuid}   |   Timestamp: {ts}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Assessment Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    conf_str = f"{round(scan.confidence * 100, 1)}%" if scan.confidence is not None else "Heuristic Only"
    for line in [
        f"Scan Type: {scan.mode}",
        f"Verdict: {scan.verdict}",
        f"Risk Score: {scan.risk_score}/100 ({scan.risk_level} Risk)",
        f"Model Confidence: {conf_str}",
        f"Analysis Engine: {scan.analysis_type or 'Hybrid'}",
    ]:
        pdf.cell(0, 6, _safe_pdf_text(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Explanation", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, _safe_pdf_text(scan.explanation or "N/A"))
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Submitted Target Preview", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, _safe_pdf_text(scan.input_content or scan.target_preview))
    pdf.ln(3)

    indicators = scan.get_indicators()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Detected Indicators ({len(indicators)})", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    if not indicators:
        pdf.cell(0, 6, "No threat indicators triggered.", new_x="LMARGIN", new_y="NEXT")
    else:
        for ind in indicators:
            line = f"[{ind.get('severity', 'info').upper()}] {ind.get('category', '')}: {ind.get('detail', '')}"
            pdf.multi_cell(0, 5, _safe_pdf_text(line))
            pdf.ln(1)

    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Recommended Actions", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, _safe_pdf_text(scan.recommendation or ""))

    pdf_bytes = bytes(pdf.output())
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=scan_report_{scan.scan_uuid[:8]}.pdf"},
    )


@app.route("/api/analytics", methods=["GET"])
def get_analytics():
    """Return real database-backed analytics."""
    rows = ScanHistory.query.filter(ScanHistory.deleted.is_(False)).order_by(ScanHistory.timestamp.desc()).all()

    total_scans = len(rows)
    safe_count = sum(1 for r in rows if r.verdict == "Safe")
    suspicious_count = sum(1 for r in rows if r.verdict == "Suspicious")
    phishing_count = sum(1 for r in rows if r.verdict == "Likely Phishing")
    url_scans = sum(1 for r in rows if r.mode == "URL")
    message_scans = total_scans - url_scans

    mode_counts = {"EMAIL": 0, "SMS": 0, "TEXT": 0, "URL": 0}
    daily_map: Dict[str, Dict[str, int]] = {}
    today = datetime.now(timezone.utc).date()
    for i in range(13, -1, -1):
        day_str = (today - timedelta(days=i)).isoformat()
        daily_map[day_str] = {"date": day_str, "safe": 0, "suspicious": 0, "phishing": 0, "total": 0}

    for r in rows:
        if r.mode in mode_counts:
            mode_counts[r.mode] += 1
        if r.timestamp:
            day_key = r.timestamp.date().isoformat()
            if day_key in daily_map:
                daily_map[day_key]["total"] += 1
                if r.verdict == "Safe":
                    daily_map[day_key]["safe"] += 1
                elif r.verdict == "Suspicious":
                    daily_map[day_key]["suspicious"] += 1
                else:
                    daily_map[day_key]["phishing"] += 1

    avg_risk = round(sum(r.risk_score for r in rows) / total_scans, 1) if total_scans > 0 else 0.0

    return jsonify({
        "total_scans": total_scans,
        "safe_count": safe_count,
        "suspicious_count": suspicious_count,
        "phishing_count": phishing_count,
        "message_scans": message_scans,
        "url_scans": url_scans,
        "average_risk_score": avg_risk,
        "mode_distribution": mode_counts,
        "verdict_distribution": {
            "Safe": safe_count,
            "Suspicious": suspicious_count,
            "Likely Phishing": phishing_count,
        },
        "daily_trends": list(daily_map.values()),
    }), 200


@app.route("/api/history/deployments", methods=["GET"])
def get_deployments():
    """Retrieve the log of past deployments/startups."""
    rows = DeployHistory.query.order_by(DeployHistory.id.desc()).limit(25).all()
    return jsonify({"deployments": [r.to_dict() for r in rows]}), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "False").lower() in ("true", "1")
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"\n[+] Phishing Detection Web Server starting on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug_mode)
