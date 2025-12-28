"""
Configuration management using Pydantic Settings.

Loads configuration from environment variables and .env files with validation.
"""

from pathlib import Path
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    Attributes:
        database_url: PostgreSQL connection string
        audit_interval_hours: Hours between periodic audits
        baseline_days: Days of data for baseline establishment
        detection_threshold: Anomaly detection threshold (0.0-1.0)
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory for application logs
        audit_log_dir: Directory for audit logs
        hmac_secret_key: Secret key for HMAC generation
        enable_audit_log_encryption: Enable encryption of audit logs
        model_path: Path to trained model file
        baseline_model_path: Path to baseline model
        enable_attack_simulation: Enable attack scenario simulation
        default_corruption_rate: Default data corruption rate for attacks
        dashboard_host: Dashboard server host
        dashboard_port: Dashboard server port
        dashboard_debug: Enable dashboard debug mode
        turbine_rated_power_mw: Turbine rated power in MW
        turbine_blade_count: Number of turbine blades
        sensor_sampling_interval_seconds: Sensor data sampling interval
        enable_email_alerts: Enable email alerting
        alert_email_to: Email address for alerts
        alert_email_from: Sender email address
        smtp_server: SMTP server address
        smtp_port: SMTP server port
        n_workers: Number of parallel workers
        batch_size: Batch size for processing
        enable_parallel_processing: Enable parallel processing
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Database Configuration
    database_url: str = Field(
        default="postgresql://auditor:password@localhost:5432/power_plant_audit",
        description="PostgreSQL connection URL",
    )

    # Audit Configuration
    audit_interval_hours: int = Field(
        default=4, ge=1, le=24, description="Hours between periodic audits"
    )
    baseline_days: int = Field(
        default=90, ge=7, le=365, description="Days of data for baseline establishment"
    )
    detection_threshold: float = Field(
        default=0.95, ge=0.0, le=1.0, description="Detection sensitivity threshold"
    )

    # Logging Configuration
    log_level: str = Field(default="INFO", description="Logging level")
    log_dir: Path = Field(default=Path("logs"), description="Directory for logs")
    audit_log_dir: Path = Field(
        default=Path("audit_logs"), description="Directory for audit logs"
    )

    # Security Configuration
    hmac_secret_key: str = Field(
        default="change_me_to_a_secure_random_key_at_least_32_bytes_long",
        min_length=32,
        description="Secret key for HMAC generation",
    )
    enable_audit_log_encryption: bool = Field(
        default=True, description="Enable audit log encryption"
    )

    # Model Configuration
    model_path: Path = Field(
        default=Path("models/predictive_maintenance.pkl"),
        description="Path to trained model",
    )
    baseline_model_path: Path = Field(
        default=Path("models/baseline.pkl"), description="Path to baseline model"
    )

    # Attack Simulation Configuration
    enable_attack_simulation: bool = Field(
        default=True, description="Enable attack scenario simulation"
    )
    default_corruption_rate: float = Field(
        default=0.02, ge=0.0, le=1.0, description="Default corruption rate"
    )

    # Dashboard Configuration
    dashboard_host: str = Field(default="0.0.0.0", description="Dashboard host")
    dashboard_port: int = Field(
        default=8050, ge=1024, le=65535, description="Dashboard port"
    )
    dashboard_debug: bool = Field(default=False, description="Dashboard debug mode")

    # Sensor Configuration
    turbine_rated_power_mw: float = Field(
        default=250.0, gt=0, description="Turbine rated power in MW"
    )
    turbine_blade_count: int = Field(
        default=24, ge=1, description="Number of turbine blades"
    )
    sensor_sampling_interval_seconds: int = Field(
        default=60, ge=1, description="Sensor sampling interval in seconds"
    )

    # Alert Configuration
    enable_email_alerts: bool = Field(default=False, description="Enable email alerts")
    alert_email_to: Optional[str] = Field(default=None, description="Alert recipient email")
    alert_email_from: Optional[str] = Field(default=None, description="Alert sender email")
    smtp_server: Optional[str] = Field(default=None, description="SMTP server address")
    smtp_port: int = Field(default=587, ge=1, le=65535, description="SMTP server port")

    # Performance Configuration
    n_workers: int = Field(default=4, ge=1, description="Number of parallel workers")
    batch_size: int = Field(default=1000, ge=1, description="Batch processing size")
    enable_parallel_processing: bool = Field(
        default=True, description="Enable parallel processing"
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate log level is one of the standard levels."""
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"log_level must be one of {valid_levels}")
        return v_upper

    @field_validator("log_dir", "audit_log_dir")
    @classmethod
    def create_directory(cls, v: Path) -> Path:
        """Create directory if it doesn't exist."""
        v.mkdir(parents=True, exist_ok=True)
        return v

    @field_validator("hmac_secret_key")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        """Warn if using default secret key."""
        if v == "change_me_to_a_secure_random_key_at_least_32_bytes_long":
            import warnings

            warnings.warn(
                "Using default HMAC secret key. Generate a secure key for production!",
                UserWarning,
            )
        return v

    def get_database_connection_params(self) -> dict:
        """
        Extract database connection parameters from URL.

        Returns:
            Dictionary with connection parameters
        """
        # Parse database URL
        # Format: postgresql://user:password@host:port/database
        import re

        pattern = r"postgresql://([^:]+):([^@]+)@([^:]+):(\d+)/(.+)"
        match = re.match(pattern, self.database_url)

        if not match:
            raise ValueError(f"Invalid database URL format: {self.database_url}")

        user, password, host, port, database = match.groups()

        return {
            "user": user,
            "password": password,
            "host": host,
            "port": int(port),
            "database": database,
        }


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """
    Get the global settings instance.

    Returns:
        Settings instance
    """
    return settings
