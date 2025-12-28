"""
Structured logging configuration using structlog.

Provides consistent, structured logging across the application with support
for both human-readable console output and machine-parseable JSON logs.
"""

import logging
import sys
from pathlib import Path
from typing import Any, Dict

import structlog
from structlog.types import EventDict, Processor

from .settings import get_settings


def add_app_context(logger: Any, method_name: str, event_dict: EventDict) -> EventDict:
    """
    Add application context to log entries.

    Args:
        logger: Logger instance
        method_name: Logging method name
        event_dict: Event dictionary

    Returns:
        Modified event dictionary with app context
    """
    event_dict["app"] = "power_plant_auditing"
    event_dict["version"] = "0.1.0"
    return event_dict


def add_severity_level(logger: Any, method_name: str, event_dict: EventDict) -> EventDict:
    """
    Add severity level to event dictionary for compatibility with cloud logging.

    Args:
        logger: Logger instance
        method_name: Logging method name
        event_dict: Event dictionary

    Returns:
        Modified event dictionary with severity
    """
    if method_name == "warn":
        # Deprecation: use "warning"
        method_name = "warning"

    event_dict["severity"] = method_name.upper()
    return event_dict


def configure_logging(
    log_level: str = "INFO",
    log_dir: Path = Path("logs"),
    json_logs: bool = False,
) -> None:
    """
    Configure structured logging for the application.

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory for log files
        json_logs: Use JSON format for logs (vs. key-value)
    """
    settings = get_settings()

    # Ensure log directory exists
    log_dir.mkdir(parents=True, exist_ok=True)

    # Configure standard library logging
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, log_level.upper()),
    )

    # Define processors for structlog
    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        add_app_context,
        add_severity_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
    ]

    # Choose renderer based on output format
    if json_logs:
        # JSON format for production/machine parsing
        renderer = structlog.processors.JSONRenderer()
    else:
        # Human-readable format for development
        renderer = structlog.dev.ConsoleRenderer(colors=True)

    # Configure structlog
    structlog.configure(
        processors=shared_processors
        + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Configure formatters for different outputs
    formatter = structlog.stdlib.ProcessorFormatter(
        processor=renderer,
        foreign_pre_chain=shared_processors,
    )

    # Console handler (stdout)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(getattr(logging, log_level.upper()))

    # File handler (rotating)
    from logging.handlers import RotatingFileHandler

    file_handler = RotatingFileHandler(
        log_dir / "application.log",
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=5,
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(getattr(logging, log_level.upper()))

    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)
    root_logger.setLevel(getattr(logging, log_level.upper()))


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """
    Get a configured logger instance.

    Args:
        name: Logger name (typically __name__)

    Returns:
        Configured structlog logger
    """
    return structlog.get_logger(name)


class AuditLogFormatter:
    """
    Specialized formatter for audit logs with enhanced security metadata.
    """

    def __init__(self, include_context: bool = True):
        """
        Initialize audit log formatter.

        Args:
            include_context: Include additional context in logs
        """
        self.include_context = include_context

    def format_audit_event(
        self,
        event_type: str,
        event_data: Dict[str, Any],
        user_id: str = "system",
        severity: str = "INFO",
    ) -> Dict[str, Any]:
        """
        Format an audit event with consistent structure.

        Args:
            event_type: Type of audit event
            event_data: Event-specific data
            user_id: User or system performing the action
            severity: Log severity level

        Returns:
            Formatted audit event dictionary
        """
        import time
        from datetime import datetime, timezone

        audit_event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "user_id": user_id,
            "severity": severity,
            "event_data": event_data,
        }

        if self.include_context:
            audit_event["context"] = {
                "app": "power_plant_auditing",
                "version": "0.1.0",
                "process_id": None,  # Will be set at runtime
            }

        return audit_event


def setup_audit_logging(audit_log_dir: Path) -> logging.Logger:
    """
    Set up dedicated audit logging with JSON format.

    Args:
        audit_log_dir: Directory for audit logs

    Returns:
        Configured audit logger
    """
    from logging.handlers import RotatingFileHandler

    # Ensure directory exists
    audit_log_dir.mkdir(parents=True, exist_ok=True)

    # Create audit logger
    audit_logger = logging.getLogger("audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False  # Don't propagate to root logger

    # JSON formatter for audit logs
    json_formatter = structlog.stdlib.ProcessorFormatter(
        processor=structlog.processors.JSONRenderer(),
        foreign_pre_chain=[
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            add_app_context,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.format_exc_info,
        ],
    )

    # Rotating file handler for audit logs
    audit_handler = RotatingFileHandler(
        audit_log_dir / "audit.log",
        maxBytes=50 * 1024 * 1024,  # 50 MB
        backupCount=10,
    )
    audit_handler.setFormatter(json_formatter)
    audit_logger.addHandler(audit_handler)

    # Also write to separate daily audit files
    from logging.handlers import TimedRotatingFileHandler

    daily_audit_handler = TimedRotatingFileHandler(
        audit_log_dir / "audit_daily.log",
        when="midnight",
        interval=1,
        backupCount=90,  # Keep 90 days
    )
    daily_audit_handler.setFormatter(json_formatter)
    audit_logger.addHandler(daily_audit_handler)

    return audit_logger


# Initialize logging on module import
settings = get_settings()
configure_logging(
    log_level=settings.log_level,
    log_dir=settings.log_dir,
    json_logs=False,  # Use colored console output for development
)

# Set up audit logging
audit_logger = setup_audit_logging(settings.audit_log_dir)
