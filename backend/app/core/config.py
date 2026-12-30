"""
backend/app/core/config.py
Application settings loaded from environment variables or .env.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Core
    DATABASE_URL: str = "sqlite:///./adamantine.db"
    API_KEY: str = "adm_live_demo"
    DEBUG: bool = True
    OFFLINE: int = 0            # 1 = disable outbound HTTP; feeds read cache only
    TRUSTED_PROXIES: str = ""   # comma-separated proxy IPs allowed to supply X-Forwarded-For

    # ML
    MODEL_PATH: str = "backend/ml/artifacts/current.joblib"

    # Correlation / risk
    EDGE_CUT_THRESHOLD: float = 0.9
    SIMILARITY_THRESHOLD: float = 0.88
    MAX_CLUSTER_EVENTS: int = 250

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    def trusted_proxy_set(self) -> set[str]:
        return {p.strip() for p in self.TRUSTED_PROXIES.split(",") if p.strip()}


settings = Settings()
