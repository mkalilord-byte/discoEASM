# Backend

API di discoEASM basata su **Python** e **FastAPI**.

## Struttura

```
backend/
├── src/
│   └── app/
│       ├── api/
│       │   └── routes/
│       │       └── health.py   # Endpoint healthcheck
│       ├── core/
│       │   └── config.py       # Configurazione (env)
│       ├── models/             # Modelli dati
│       └── main.py             # Entrypoint FastAPI
├── tests/
│   └── test_health.py
├── Dockerfile
├── requirements.txt
├── requirements-dev.txt
└── .env.example
```

## Sviluppo locale

Richiede Python 3.12+.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

L'API sarà disponibile su `http://localhost:8000` (healthcheck: `GET /health`, docs: `/docs`).

## Test

```bash
cd backend
PYTHONPATH=src pytest
```

## Docker

```bash
docker build -t discoeasm-backend ./backend
docker run --rm -p 8000:8000 discoeasm-backend
```
