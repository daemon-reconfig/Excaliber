from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    APP_NAME: str = "ITIMAP"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://itimap:itimap_secret@localhost:5432/itimap"
    DATABASE_SYNC_URL: str = "postgresql://itimap:itimap_secret@localhost:5432/itimap"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Elasticsearch
    ELASTICSEARCH_URL: str = "http://localhost:9200"
    ES_IOC_INDEX: str = "itimap-iocs"
    ES_SAMPLES_INDEX: str = "itimap-samples"

    # Auth
    SECRET_KEY: str = "change-me-in-production"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 10080  # 7 days — convenient for dev/demo
    ALGORITHM: str = "HS256"

    # Threat Feed API Keys
    OTX_API_KEY: str = ""
    VT_API_KEY: str = ""
    MISP_URL: str = ""
    MISP_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    # Sandbox
    SANDBOX_VM_PATH: str = "/app/storage/sandbox"
    SAMPLE_STORAGE_PATH: str = "/app/storage/samples"
    SANDBOX_TIMEOUT: int = 300  # seconds
    MAX_CONCURRENT_ANALYSES: int = 2

    # YARA
    YARA_RULES_PATH: str = "/app/sandbox/yara_rules"

    # Reporting
    REPORT_TEMPLATE_PATH: str = "/app/templates/reports"

    # Alerting
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    ALERT_EMAIL_FROM: str = ""
    WEBHOOK_URLS: list[str] = []

    model_config = {"env_file": ".env", "case_sensitive": True}


@lru_cache
def get_settings() -> Settings:
    return Settings()
