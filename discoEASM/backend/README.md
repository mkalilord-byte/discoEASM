# discoEASM backend

FastAPI API, SQLAlchemy persistence, Alembic migrations and Celery worker. Python 3.12+.

## Local development

```bash
cd discoEASM/backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# Set a unique JWT_SECRET and a PostgreSQL DATABASE_URL before deployment.
PYTHONPATH=src uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The TLS 1.2 cipher probe is bounded to 40 candidates and reports incomplete coverage; TLS 1.3 cipher enumeration and dedicated exploit tests are not implemented. The worker stores scan history and findings in PostgreSQL; Redis is used as the broker/result backend.

Apply schema migrations with `PYTHONPATH=src alembic upgrade head`. Bootstrap the first administrator from environment credentials with `PYTHONPATH=src python scripts/create_admin.py` after migrations. Start a worker with `PYTHONPATH=src celery -A app.worker.celery_app.celery_app worker --loglevel=INFO`. Run tests with `PYTHONPATH=src pytest`.

## API

- POST /api/auth/register and POST /api/auth/token
- PATCH /api/admin/users/{id}/role and /active (admin only)
- GET /api/auth/me
- GET/POST /api/assets; DELETE /api/assets/{id} (operator/admin)
- POST /api/scans/{asset_id}; GET /api/scans and GET /api/scans/{id}
- GET /health and GET /ready

New accounts receive the viewer role. Bootstrap the first administrator only through the protected CLI script after migrations; administrators can then grant operator/viewer/admin roles. Privilege elevation must be performed by an administrator through a separately protected operational process; public registration cannot assign roles. Assets and scan history are owner-scoped. Active scans require ALLOWED_SCAN_TARGETS and are denied when it is empty.

## Scanner limits

The TLS probe measures protocol negotiation and records evidence. Certificate trust validation, full cipher enumeration, HTTP checks and exploit-specific validation remain separate implementation work; do not treat current results as a complete security assessment.
