from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse

from .auth import ensure_default_admin, get_current_user, router as auth_router, setup_session
from .database import Base, SessionLocal, engine

Base.metadata.create_all(bind=engine)

app = FastAPI(title="discoASM")
setup_session(app)
app.include_router(auth_router)


@app.on_event("startup")
def on_startup():
    db = SessionLocal()
    try:
        ensure_default_admin(db)
    finally:
        db.close()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index(user=Depends(get_current_user)):
    return JSONResponse({"message": "discoASM", "user": user.username})
