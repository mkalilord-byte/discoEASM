# Build from repository root:
# docker build -f discoEASM/pqc-portal/Dockerfile -t pqc-readiness-portal .
FROM node:22-bookworm-slim AS frontend-build
WORKDIR /src/frontend
COPY discoEASM/frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY discoEASM/frontend/ ./
RUN npm run build

FROM python:3.12-slim-trixie AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --home-dir /app app

RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir \
      "fastapi>=0.115,<1.0" \
      "uvicorn[standard]>=0.30,<1.0" \
      "cryptography>=45,<47" \
      "reportlab>=4.2,<5"

COPY discoEASM/pqc-portal/main.py /app/main.py
COPY discoEASM/backend/src/app/scanning/ /app/app/scanning/
COPY discoEASM/backend/src/app/api/routes/public_pqc.py /app/app/api/routes/public_pqc.py
COPY discoEASM/backend/src/app/api/routes/pqc_reports.py /app/app/api/routes/pqc_reports.py
COPY discoEASM/backend/src/app/scanning/pqc_assessment.py /app/app/scanning/pqc_assessment.py
RUN mkdir -p /app/app/__pycache__ /app/app/api /app/app/api/routes /app/static /tmp/pqc /data && \
    touch /app/app/__init__.py /app/app/api/__init__.py /app/app/api/routes/__init__.py /app/app/scanning/__init__.py && \
    chown -R 10001:10001 /app /tmp/pqc /data

COPY --from=frontend-build --chown=10001:10001 /src/frontend/dist/ /app/static/
RUN cp /app/static/pqc-readiness.html /app/static/index.html && chown -R 10001:10001 /app/static

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
