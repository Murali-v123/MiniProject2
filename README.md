# PhishGuard AI — AI-Based Phishing Detection System

An advanced, explainable, multi-user cybersecurity web application for detecting phishing in **emails**, **SMS (smishing)**, **general text messages**, and **URLs**, powered by Scikit-learn, Flask, SQLAlchemy, and PostgreSQL/SQLite.

---

## Architecture & Technology Stack

- **Backend**: Python 3.13, Flask 3.1, Gunicorn, Flask-Login, Flask-Limiter
- **Machine Learning**: Scikit-learn (TF-IDF + Logistic Regression / Linear SVM / Naive Bayes for messages; Gradient Boosting / Random Forest / Extra Trees for static URL lexical features), Pandas, NumPy, Joblib
- **Database & Migrations**: SQLAlchemy + Flask-Migrate (Alembic) — **SQLite** for local development, **PostgreSQL** (`DATABASE_URL`) for permanent cloud history in production
- **Reporting & Exports**: CSV export (with formula-injection sanitization) and PDF scan reports (`fpdf2`)
- **Frontend**: Responsive dark cybersecurity dashboard (HTML5, CSS3, Vanilla JS, Chart.js)

---

## Key Features

- **Manual Message Scanner**: Supports Email (with optional Subject), SMS, and General Text. Detects urgency, credential theft, OTP/2FA harvesting, financial/prize baits, delivery/customs lures, brand impersonation, and deceptive links.
- **Static URL Scanner**: Analyzes 21 lexical and structural features (IP hosts, URL shorteners, Punycode/non-ASCII homographs, typosquatting, suspicious TLDs, query parameters, percent-encoding, non-standard ports). **Never visits, fetches, or executes submitted URLs.**
- **Explainable AI & Risk Scoring**: Separates **Risk Score (0–100)** and **Verdict** (`Safe`, `Suspicious`, `Likely Phishing`) from **Model Confidence** (raw class probability), with human-readable explanations and actionable recommendations.
- **Multi-User Isolation & Privacy**: User registration/login with hashed passwords and `HttpOnly`/`SameSite` session cookies. Backend enforces strict ownership on history, analytics, detail views, CSV exports, and PDF reports.
- **Permanent Cloud Scan History**: Full search, mode/verdict/date filtering, sorting, individual deletion, clear-all confirmation, CSV export, and PDF report download.
- **Real Database Analytics**: Live KPIs, verdict distribution, scan type distribution, and 14-day scan trends computed directly from stored database records.

---

## Windows Local Setup

```powershell
# 1. Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) Retrain ML models and regenerate evaluation reports
python train_message_model.py
python train_url_model.py

# 4. Run database migrations (SQLite default: data/scan_history.db)
$env:FLASK_APP="app.py"; $env:SKIP_INIT_STORAGE="1"; flask db upgrade

# 5. Start the development server
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Environment Variables

| Variable | Description | Default |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection string for production | Local SQLite (`data/scan_history.db`) |
| `SECRET_KEY` | Flask session signing key (set a strong random value in production) | Auto-generated per process in dev |
| `FLASK_ENV` | Set `production` on Render | `development` |
| `RENDER` | Set `true` on Render to enable `Secure` session cookies | `false` |
| `RATELIMIT_ENABLED` | Enable/disable API rate limiting | `true` |

---

## Measured Model Evaluation

Evaluated with 5-fold Stratified Cross-Validation and a 25% stratified holdout test set (vectorizers/scalers fit strictly on training folds):

- **Message Classifier** (`data/message_dataset.csv`, 141 unique samples: 70 legitimate, 71 phishing):
  - **Selected Model**: Logistic Regression — **5-Fold CV F1: 0.9121**, **Holdout Accuracy: 0.9444**, **Precision: 0.9444**, **Recall: 0.9444**, **F1: 0.9444**
  - Compared against Linear SVM (Calibrated CV F1: 0.8940), Multinomial NB (CV F1: 0.8697), and Complement NB (CV F1: 0.8697).
- **URL Classifier** (`data/url_dataset.csv`, 215 unique samples: 93 legitimate, 122 phishing):
  - **Selected Model**: Gradient Boosting — **5-Fold CV F1: 1.0000**, **Holdout Accuracy: 0.9815**, **Precision: 0.9688**, **Recall: 1.0000**, **F1: 0.9841**
  - Compared against Random Forest (CV F1: 0.9943, Holdout F1: 1.0000), Logistic Regression (CV F1: 0.9889), and Extra Trees (CV F1: 0.9838).

---

## REST API Endpoints

- `GET /api/health` — System health, ML model readiness, and active database backend (`sqlite` or `postgresql`)
- `GET /api/models/evaluation` — Measured ML benchmark metrics
- `POST /api/auth/register` | `POST /api/auth/login` | `POST /api/auth/logout` | `GET /api/auth/me`
- `POST /api/analyze/message` — Analyze `{ "mode": "email|sms|text", "subject": "...", "text": "..." }`
- `POST /api/analyze/url` — Analyze `{ "url": "https://..." }`
- `GET /api/history` — Paginated, filtered, user-scoped scan history (`q`, `mode`, `verdict`, `date_from`, `date_to`, `sort`)
- `GET /api/history/<scan_uuid>` | `DELETE /api/history/<scan_uuid>` | `POST /api/history/clear`
- `GET /api/history/export/csv` | `GET /api/history/<scan_uuid>/pdf`
- `GET /api/analytics` — Real database-backed user analytics

---

## Running Tests

```powershell
python -m unittest test_app.py -v
```

---

## Deployment on Render via Blueprint (`render.yaml`)

This repository includes a production-ready [`render.yaml`](render.yaml) Blueprint in the root directory.

### Step-by-Step: Render Dashboard → New → Blueprint

1. Push your updated repository (including `render.yaml`, `Procfile`, `requirements.txt`, `migrations/`, and `models/*.pkl`) to GitHub or GitLab.
2. Open the **Render Dashboard** and click **New + → Blueprint**.
3. Connect your repository and select the branch to deploy.
4. Render will automatically detect `render.yaml` and show the two resources it will create:
   - **Web Service**: `phishguard-ai` (Python + Gunicorn + `flask db upgrade` on startup + `/api/health` check)
   - **Managed PostgreSQL**: `phishguard-db` (automatically wired to `phishguard-ai` via `DATABASE_URL`)
5. Click **Apply** to provision the PostgreSQL database, build the web service, run Alembic migrations (`flask db upgrade`), and start Gunicorn.

### Required Manual Settings & Plan Limitations

- **No Manual `DATABASE_URL` or `SECRET_KEY` Needed**: The Blueprint wires `DATABASE_URL` via `fromDatabase` and auto-generates a cryptographic `SECRET_KEY`.
- **Production SQLite Guard**: `config.py` explicitly blocks SQLite when `RENDER=true` or `FLASK_ENV=production` so production scan history can never silently fall back to ephemeral disk storage.
- **Free-Tier Limitations (Important)**:
  - **PostgreSQL `free` plan**: Render's free PostgreSQL database **is not permanent forever** — it expires **90 days** after creation unless upgraded to a paid plan (e.g., `basic-256mb` or `starter`), has connection/storage limits, and does **not** include automated backups.
  - **Web Service `free` plan**: Spins down after 15 minutes of inactivity (first request after idle takes ~30–60s).
  - **Paid Plans**: Upgrading the database to a paid Render PostgreSQL plan enables long-term retention and automated daily backups. Always export CSVs or run `pg_dump` for independent backups.

### Verifying Deployment & Persistence

1. Open `https://<your-service>.onrender.com/api/health` and confirm:
   - `"status": "healthy"`
   - `"database_backend": "postgresql"`
   - `"history_db_available": true`
2. Register an account, run a message or URL scan, and verify it appears in **Scan History**.
3. Trigger a **Manual Deploy** in Render, then sign back in and confirm your previous scan history is still present.

### Migrating Existing Local SQLite History to PostgreSQL

```powershell
python scripts/migrate_sqlite_to_pg.py --sqlite data/scan_history.db --pg-url "<YOUR_EXTERNAL_POSTGRES_URL>" --owner "<YOUR_USERNAME>"
```

The migration script reads `data/scan_history.db` non-destructively and skips duplicates safely.

### Render Database Backup & Retention Limitations

- **Free PostgreSQL Plan**: Render's free PostgreSQL tier has storage/connection limits, does **not** include automated point-in-time backups, and expires after 90 days unless upgraded to a paid plan.
- **Paid Plans**: Include automated daily backups and long-term retention. Use **Export CSV** or `pg_dump` regularly for independent backups.

---

## Security Considerations & Limitations

- Static URL analysis does not follow HTTP redirects or inspect live webpage content.
- Automated ML + heuristic verdicts are preliminary risk assessments and do not guarantee absolute safety.
- Rate limiting (`Flask-Limiter`) protects `/api/analyze/*` endpoints from abuse; CSRF/session cookies use `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
