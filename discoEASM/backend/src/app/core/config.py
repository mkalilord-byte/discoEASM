from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "discoEASM"
    debug: bool = False
    api_prefix: str = "/api"

    # Database (es. postgresql+psycopg://user:pass@host:5432/discoeasm)
    database_url: str = "postgresql+psycopg://discoeasm:discoeasm@db:5432/discoeasm"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
