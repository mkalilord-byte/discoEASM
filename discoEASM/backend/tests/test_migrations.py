from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from app.core.config import settings


def test_initial_migration_builds_schema(tmp_path, monkeypatch):
    database = tmp_path / "migration-test.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{database}")
    config = Config("alembic.ini")
    command.upgrade(config, "head")
    engine = create_engine(f"sqlite:///{database}")
    tables = set(inspect(engine).get_table_names())
    assert {"users", "assets", "scans", "findings", "alembic_version"}.issubset(tables)
    engine.dispose()
