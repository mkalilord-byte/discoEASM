from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.core.config import settings
from app.db import Base, get_db
from app.main import create_app
from app.models import User


def test_registration_login_and_owner_scoped_assets(monkeypatch):
    monkeypatch.setattr(settings, "jwt_secret", "test-api-secret-0123456789-abcdefghijk")
    monkeypatch.setattr(settings, "allowed_scan_targets", "")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    registered = client.post("/api/auth/register", json={"email": "analyst@example.com", "password": "a-very-long-password-123"})
    assert registered.status_code == 201
    with TestingSession() as db:
        user = db.query(User).filter_by(email="analyst@example.com").one()
        user.role = "contributor"
        db.commit()
    login = client.post("/api/auth/token", data={"username": "analyst@example.com", "password": "a-very-long-password-123"})
    assert login.status_code == 200
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    created = client.post("/api/assets", json={"name": "Lab", "host": "example.com", "port": 443, "scheme": "https"}, headers=headers)
    assert created.status_code == 201
    assert client.get("/api/assets", headers=headers).json()[0]["host"] == "example.com"
    denied_scan = client.post("/api/scans/1", headers=headers)
    assert denied_scan.status_code == 403
    app.dependency_overrides.clear()
    engine.dispose()
