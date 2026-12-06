from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    app_name: str = "discoEASM"
    debug: bool = False
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./discoeasm-dev.db"
    allowed_scan_targets: str = ""
    allow_private_scan_targets: bool = False
    jwt_secret: str = "CHANGE_THIS_TO_A_RANDOM_SECRET_OF_AT_LEAST_32_BYTES"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 20
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/1"
    scan_timeout_seconds: int = 150
    scan_max_retries: int = 2
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"
    frontend_url: str = "http://127.0.0.1:5173"
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")
settings = Settings()
