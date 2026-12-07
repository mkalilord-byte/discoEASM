"""Standalone PQC readiness portal; no auth, database, Redis or Celery."""
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes.public_pqc import router as public_pqc_router
from app.api.routes.pqc_reports import router as pqc_reports_router

app = FastAPI(
    title="PQC Readiness Portal",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.include_router(public_pqc_router)
app.include_router(pqc_reports_router)


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"status": "ok", "service": "pqc-readiness-portal"}


app.mount("/", StaticFiles(directory="/app/static", html=True), name="portal")
