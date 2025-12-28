"""
Audit module for cryptographic logging and compliance.

This module provides:
- Cryptographic audit trail with HMAC
- Blockchain-style hash chaining
- Tamper detection
- Compliance logging (NERC CIP)
"""

from .logger import CryptographicAuditLogger, AuditEntry

__all__ = [
    "CryptographicAuditLogger",
    "AuditEntry",
]
