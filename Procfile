web: FLASK_APP=app.py SKIP_INIT_STORAGE=1 flask db upgrade && gunicorn app:app --bind 0.0.0.0:${PORT:-5000} --workers 2
