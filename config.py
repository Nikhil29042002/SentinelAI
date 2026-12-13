import os

from pydantic import BaseModel, Field


class Config(BaseModel, validate_default=True):
    key: str = os.getenv("SENTINEL_KEY", "")
    retention: int = Field(default=int(os.getenv("RETENTION_DAYS", "30")), ge=1)
    limit: int = Field(default=int(os.getenv("RATE_LIMIT", "300")), ge=1)
    threshold: int = Field(default=int(os.getenv("BLOCK_SCORE", "70")), ge=1, le=100)
    database: str = os.getenv("SENTINEL_DB", "sentinel.db")
    origin: str = os.getenv("DASHBOARD_ORIGIN", "http://localhost:8501")


settings = Config()
