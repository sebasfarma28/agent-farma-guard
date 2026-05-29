from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import List, Optional
from enum import Enum

class Environment(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True, extra="ignore")

    # App
    ENVIRONMENT: Environment = Environment.DEVELOPMENT
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    APP_VERSION: str = "1.0.0"
    SECRET_KEY: str = Field(..., description="JWT secret key")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Database
    DATABASE_URL: str = Field(..., description="PostgreSQL async URL: postgresql+asyncpg://...")

    # Redis
    REDIS_URL: str = Field(default="redis://localhost:6379/0")
    REDIS_PASSWORD: Optional[str] = None

    # GitHub App
    GITHUB_APP_ID: int = Field(..., description="GitHub App ID")
    GITHUB_APP_PRIVATE_KEY_PATH: str = Field(default="/app/secrets/github-app.pem")
    GITHUB_WEBHOOK_SECRET: str = Field(..., description="GitHub webhook HMAC secret")
    GITHUB_CLIENT_ID: Optional[str] = None
    GITHUB_CLIENT_SECRET: Optional[str] = None

    # Anthropic
    ANTHROPIC_API_KEY: str = Field(..., description="Anthropic API key for Claude")
    LLM_MODEL: str = "claude-sonnet-4-6"
    LLM_MAX_TOKENS: int = 4096
    LLM_MAX_CONTEXT_LINES: int = 100  # máximo líneas enviadas al LLM

    # Slack
    SLACK_BOT_TOKEN: Optional[str] = None
    SLACK_SIGNING_SECRET: Optional[str] = None
    SLACK_DEFAULT_CHANNEL: str = "#security-alerts"

    # Security
    ALLOWED_REPOSITORIES: List[str] = Field(default_factory=list, description="Lista de repos autorizados (org/repo). Vacío = todos los de la instalación")
    MAX_SCAN_WORKERS: int = 4
    MAX_FINDINGS_PER_SCAN: int = 500
    SANDBOX_MEMORY_LIMIT: str = "512m"
    SANDBOX_CPU_LIMIT: str = "0.5"
    TEMP_REPOS_PATH: str = "/tmp/secureguard/repos"

    # Storage (S3 compatible)
    S3_BUCKET: Optional[str] = None
    S3_ENDPOINT: Optional[str] = None
    S3_ACCESS_KEY: Optional[str] = None
    S3_SECRET_KEY: Optional[str] = None
    S3_REGION: str = "us-east-1"

    # Vault (opcional)
    VAULT_ADDR: Optional[str] = None
    VAULT_TOKEN: Optional[str] = None

    # CORS
    CORS_ORIGINS: List[str] = Field(default_factory=lambda: ["http://localhost:3000", "http://localhost:5173"])

settings = Settings()
