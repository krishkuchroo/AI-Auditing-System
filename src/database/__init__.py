"""
Database integration layer for PostgreSQL/TimescaleDB.

This module provides:
- Connection management with context managers
- Repository pattern for data access
- Type-safe database operations
- Automatic schema validation
"""

from .connection import DatabaseConnection, get_db_connection
from .repositories import (
    SensorDataRepository,
    DetectionResultRepository,
    AuditLogRepository,
)

__all__ = [
    "DatabaseConnection",
    "get_db_connection",
    "SensorDataRepository",
    "DetectionResultRepository",
    "AuditLogRepository",
]
