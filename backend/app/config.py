"""Central configuration loaded from environment variables / .env."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Application ---
    app_env: str = "dev"
    log_level: str = "INFO"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:3000"]
    port: int = 8080

    # --- Security ---
    dry_run: bool = True
    core_base_url: str | None = None
    agent_secret_key: SecretStr | None = None

    # --- Monitor ---
    watched_paths: Annotated[list[Path], NoDecode] = [Path("./sandbox/watched")]
    canary_dir: Path = Path("./sandbox/watched/.canary")
    monitor_tenant_id: str | None = None
    ignored_patterns: Annotated[list[str], NoDecode] = [
        "*.tmp", "*.swp", "*.log", "*.pyc"
    ]

    # --- Detection thresholds ---
    window_seconds: float = Field(default=5.0, gt=0)
    dedup_cooldown_seconds: float = Field(default=60.0, ge=0)
    min_files_modified: int = Field(default=20, ge=1)
    entropy_threshold: float = Field(default=7.5, ge=0, le=8)
    entropy_sample_bytes: int = Field(default=65536, ge=1024)
    min_rename_count: int = Field(default=10, ge=1)
    write_rate_threshold: float = Field(default=30.0, gt=0)

    # --- Integrity ---
    baseline_db_path: Path = Path("./data/baseline.db")
    baseline_hmac_key: SecretStr = SecretStr("change-me")

    # --- ClamAV ---
    clamav_enabled: bool = True
    clamav_socket: str | None = "/var/run/clamav/clamd.ctl"
    clamav_host: str | None = None
    clamav_port: int = 3310

    # --- LLM / Agents ---

    # Triage
    triage_llm_provider: str = Field(
        default="google",
        validation_alias=AliasChoices("TRIAGE_PROVIDER", "TRIAGE_LLM_PROVIDER"),
    )
    triage_llm_model: str = Field(
        default="gemini-3.5-flash-lite",
        validation_alias=AliasChoices("TRIAGE_MODEL", "TRIAGE_LLM_MODEL"),
    )

    # Investigator
    investigator_llm_provider: str = Field(
        default="google",
        validation_alias=AliasChoices("INVESTIGATOR_PROVIDER", "INVESTIGATOR_LLM_PROVIDER"),
    )
    investigator_llm_model: str = Field(
        default="gemini-3.5-flash-lite",
        validation_alias=AliasChoices("INVESTIGATOR_MODEL", "INVESTIGATOR_LLM_MODEL"),
    )

    # Reporter
    reporter_llm_provider: str = Field(
        default="groq",
        validation_alias=AliasChoices("REPORTER_PROVIDER", "REPORTER_LLM_PROVIDER"),
    )
    reporter_llm_model: str = Field(
        default="openai/gpt-oss-120b",
        validation_alias=AliasChoices("REPORTER_MODEL", "REPORTER_LLM_MODEL"),
    )

    # API Keys
    google_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    groq_api_key: SecretStr | None = None

    # Shared LLM settings
    llm_temperature: float = Field(default=0.0, ge=0, le=2)
    llm_timeout_seconds: float = Field(default=60.0, gt=0)
    llm_requests_per_minute: int = Field(default=10, ge=1)
    llm_max_retries: int = Field(default=2, ge=0, le=2)

    # Agent settings
    agent_max_steps: int = Field(default=8, ge=1)
    triage_benign_confidence: float = Field(default=0.8, ge=0, le=1)

    # --- Persistence ---
    database_url: str = "sqlite+aiosqlite:///./data/antiransom.db"
    checkpoint_db_path: Path = Path("./data/checkpoints.db")

    @model_validator(mode="after")
    def require_webhook_encryption_key(self):
        if self.core_base_url and self.agent_secret_key is None:
            raise ValueError("AGENT_SECRET_KEY is required when CORE_BASE_URL is configured.")
        return self

    @field_validator("cors_origins", "ignored_patterns", mode="before")
    @classmethod
    def _split_csv(cls, v):
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("watched_paths", mode="before")
    @classmethod
    def _split_paths(cls, v):
        if isinstance(v, str):
            return [Path(p.strip()) for p in v.split(",") if p.strip()]
        return v

    @field_validator(
        "google_api_key",
        "anthropic_api_key",
        "groq_api_key",
        "agent_secret_key",
        "monitor_tenant_id",
        "clamav_socket",
        "clamav_host",
        mode="before",
    )
    @classmethod
    def _empty_to_none(cls, v):
        if isinstance(v, str):
            v = v.strip()
            return v or None
        return v

    @property
    def is_prod(self) -> bool:
        return self.app_env == "prod"


@lru_cache
def get_settings() -> Settings:
    return Settings()