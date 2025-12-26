from pydantic_settings import BaseSettings
from pydantic import field_validator
from typing import List, Optional
from functools import lru_cache
import secrets
import warnings


# Insecure default values that should be changed in production
INSECURE_DEFAULTS = {
    "SECRET_KEY": "your-super-secret-key-change-in-production",
    "JWT_SECRET_KEY": "jwt-secret-key-change-in-production",
}


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "CyberDefender Nepal"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    # SECURITY WARNING: Change this in production! Generate with: python -c "import secrets; print(secrets.token_urlsafe(32))"
    SECRET_KEY: str = "your-super-secret-key-change-in-production"

    # API
    API_V1_PREFIX: str = "/api/v1"
    # SECURITY WARNING: Restrict to specific domains in production
    ALLOWED_HOSTS: List[str] = ["*"]

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://user:password@localhost:5432/cyberdefender"
    REDIS_URL: str = "redis://localhost:6379/0"

    # JWT
    # SECURITY WARNING: Change this in production! Generate with: python -c "import secrets; print(secrets.token_urlsafe(32))"
    JWT_SECRET_KEY: str = "jwt-secret-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    @field_validator('SECRET_KEY', 'JWT_SECRET_KEY')
    @classmethod
    def validate_secret_keys(cls, v: str, info) -> str:
        """Validate that secret keys are not using insecure defaults."""
        field_name = info.field_name
        if v == INSECURE_DEFAULTS.get(field_name):
            warnings.warn(
                f"SECURITY WARNING: {field_name} is using an insecure default value. "
                f"Please set a secure value in your .env file or environment variables. "
                f"Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\"",
                UserWarning,
                stacklevel=2
            )
        if len(v) < 32:
            warnings.warn(
                f"SECURITY WARNING: {field_name} should be at least 32 characters long for security.",
                UserWarning,
                stacklevel=2
            )
        return v

    @field_validator('ALLOWED_HOSTS')
    @classmethod
    def validate_allowed_hosts(cls, v: List[str]) -> List[str]:
        """Warn if ALLOWED_HOSTS allows all origins."""
        if "*" in v:
            warnings.warn(
                "SECURITY WARNING: ALLOWED_HOSTS contains '*' which allows all origins. "
                "This is insecure for production. Please specify allowed domains.",
                UserWarning,
                stacklevel=2
            )
        return v

    # Network Monitoring
    NETWORK_SCAN_INTERVAL: int = 60  # seconds
    MONITORED_NETWORKS: List[str] = ["192.168.0.0/24", "10.0.0.0/8"]
    ALERT_THRESHOLD_PACKETS: int = 1000

    # Email Security
    SMTP_SERVER: str = "localhost"
    SMTP_PORT: int = 25
    EMAIL_SCAN_ENABLED: bool = True

    # Threat Intelligence
    THREAT_FEED_UPDATE_INTERVAL: int = 3600  # seconds
    THREAT_FEEDS: List[str] = [
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    ]

    # AI Models
    ANOMALY_DETECTION_MODEL_PATH: str = "data/models/anomaly_detector.joblib"
    ML_TRAINING_INTERVAL: int = 86400  # 24 hours
    ANOMALY_THRESHOLD: float = 0.85

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = "data/logs/cyberdefender.log"

    # Alerting
    ALERT_EMAIL_ENABLED: bool = True
    ALERT_EMAIL_RECIPIENTS: List[str] = []
    SLACK_WEBHOOK_URL: Optional[str] = None

    class Config:
        env_file = ".env"
        case_sensitive = True

    def check_security_configuration(self) -> dict:
        """
        Check security configuration and return a report.
        Use this on startup to log warnings.
        """
        issues = []
        warnings_list = []

        # Check secret keys
        if self.SECRET_KEY == INSECURE_DEFAULTS["SECRET_KEY"]:
            issues.append("SECRET_KEY is using insecure default")
        elif len(self.SECRET_KEY) < 32:
            warnings_list.append("SECRET_KEY is shorter than recommended 32 characters")

        if self.JWT_SECRET_KEY == INSECURE_DEFAULTS["JWT_SECRET_KEY"]:
            issues.append("JWT_SECRET_KEY is using insecure default")
        elif len(self.JWT_SECRET_KEY) < 32:
            warnings_list.append("JWT_SECRET_KEY is shorter than recommended 32 characters")

        # Check CORS
        if "*" in self.ALLOWED_HOSTS:
            warnings_list.append("ALLOWED_HOSTS allows all origins (not recommended for production)")

        # Check debug mode
        if self.DEBUG:
            warnings_list.append("DEBUG mode is enabled (disable in production)")

        return {
            "secure": len(issues) == 0,
            "issues": issues,
            "warnings": warnings_list,
            "recommendations": [
                "Generate secure keys: python -c \"import secrets; print(secrets.token_urlsafe(32))\"",
                "Set ALLOWED_HOSTS to specific domains",
                "Disable DEBUG in production"
            ] if issues or warnings_list else []
        }


@lru_cache()
def get_settings() -> Settings:
    settings = Settings()

    # Log security warnings on first access
    security_report = settings.check_security_configuration()
    if security_report["issues"]:
        import logging
        logger = logging.getLogger(__name__)
        for issue in security_report["issues"]:
            logger.warning(f"SECURITY ISSUE: {issue}")
        for warning in security_report["warnings"]:
            logger.warning(f"SECURITY WARNING: {warning}")

    return settings
