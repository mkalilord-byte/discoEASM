from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "discoEASM"
    debug: bool = False
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./discoeasm-dev.db"
    allowed_scan_targets: str = ""
    allow_private_scan_targets: bool = False

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )


settings = Settings()
