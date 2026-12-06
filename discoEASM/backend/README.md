# discoEASM backend

FastAPI backend foundation and conservative TLS measurement primitives (Python 3.12+).

## Local development

```bash
cd discoEASM/backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
PYTHONPATH=src uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Health check: GET /health. Tests: pytest. Lint: ruff check src tests.

## Scanner safety

The new app.scanning.scope module provides strict host normalization, an explicit allowlist, and DNS address screening. An empty allowlist denies scans. The TLS posture probe in app.scanning.tls tests individual protocol handshakes and records observed protocol support. It deliberately does not infer named CVEs from weak cipher families or protocol versions, and it clearly reports that certificate trust validation and cipher enumeration are not performed.

The scanner is not yet exposed as an unauthenticated API endpoint. Authentication, asset ownership/authorization, durable scan jobs, database persistence, and report workflows must be implemented before enabling user-triggered scans through the API.
