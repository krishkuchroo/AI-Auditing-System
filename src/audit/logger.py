"""
Cryptographic audit logging module with HMAC chain verification.

This module implements:
1. HMAC-SHA256 for entry integrity
2. Blockchain-style hash chaining
3. Tamper detection
4. Append-only audit trail
"""

import hmac
import hashlib
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from pathlib import Path
import secrets

from src.config.settings import get_settings

logger = None  # Will be set after imports to avoid circular dependency

@dataclass
class AuditEntry:
    """Single audit log entry with cryptographic signature."""

    timestamp: str
    entry_id: str
    audit_type: str  # 'detection', 'attack', 'system'
    component: str   # 'spc', 'anomaly', 'physics', 'ensemble', 'system'
    data: Dict[str, Any]
    previous_hash: Optional[str]
    hmac_signature: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert entry to dictionary."""
        return asdict(self)

    def to_json(self) -> str:
        """Convert entry to JSON string."""
        return json.dumps(self.to_dict())


class CryptographicAuditLogger:
    """
    Cryptographic audit logger with HMAC chain verification.

    Features:
    - HMAC-SHA256 signatures for each entry
    - Hash chaining (each entry links to previous)
    - Tamper detection
    - Append-only log file

    Security Properties:
    - Integrity: HMAC prevents modification
    - Non-repudiation: Signed entries cannot be denied
    - Auditability: Complete chain of events
    """

    def __init__(self, secret_key: Optional[bytes] = None, log_path: Optional[Path] = None):
        """
        Initialize cryptographic audit logger.

        Args:
            secret_key: HMAC secret key (auto-generated if None)
            log_path: Path to audit log file (uses settings if None)
        """
        # Get settings
        settings = get_settings()

        # Set up secret key
        if secret_key is None:
            key_str = settings.hmac_secret_key
            # Convert hex string to bytes, or use string as-is if not hex
            try:
                self.secret_key = bytes.fromhex(key_str)
            except ValueError:
                # Not a valid hex string, encode as UTF-8
                self.secret_key = key_str.encode('utf-8')
        else:
            self.secret_key = secret_key

        # Set up log path
        if log_path is None:
            self.audit_log_path = Path("logs") / "audit.jsonl"
        else:
            self.audit_log_path = log_path

        # Initialize chain
        self.previous_hash: Optional[str] = None

        # Ensure directory exists
        self._ensure_audit_directory()

        # Load existing chain
        self._load_chain_state()

    def _ensure_audit_directory(self):
        """Create audit log directory if it doesn't exist."""
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def _load_chain_state(self):
        """Load the last hash from existing audit log."""
        if self.audit_log_path.exists():
            try:
                entries = self.load_entries()
                if entries:
                    self.previous_hash = entries[-1].hmac_signature
            except Exception:
                # If loading fails, start fresh
                self.previous_hash = None

    def log_detection(self,
                     component: str,
                     detection_result: Any,
                     attack_type: Optional[str] = None) -> AuditEntry:
        """
        Log a detection event.

        Args:
            component: Detector name ('spc', 'anomaly', 'physics', 'ensemble')
            detection_result: DetectionResult object
            attack_type: Type of attack if known

        Returns:
            Created audit entry
        """
        # Extract relevant data from detection result
        data = {
            'is_anomalous': bool(detection_result.is_anomalous),
            'anomaly_score': float(detection_result.anomaly_score),
            'confidence': float(detection_result.confidence),
            'affected_features': detection_result.affected_features,
        }

        if attack_type:
            data['attack_type'] = attack_type

        # Add component-specific metadata
        if hasattr(detection_result, 'metadata') and detection_result.metadata:
            # Convert numpy types to Python types for JSON serialization
            data['metadata'] = self._convert_to_serializable(detection_result.metadata)

        return self._create_entry(
            audit_type='detection',
            component=component,
            data=data
        )

    def log_attack_injection(self,
                            attack_type: str,
                            attack_metadata: Dict[str, Any]) -> AuditEntry:
        """
        Log an attack injection event (for testing/demo).

        Args:
            attack_type: Type of attack injected
            attack_metadata: Attack details and parameters

        Returns:
            Created audit entry
        """
        data = {
            'attack_type': attack_type,
            'metadata': self._convert_to_serializable(attack_metadata)
        }

        return self._create_entry(
            audit_type='attack',
            component='attack_simulator',
            data=data
        )

    def log_system_event(self,
                        event_type: str,
                        details: Dict[str, Any]) -> AuditEntry:
        """
        Log a system event (startup, shutdown, error, etc.).

        Args:
            event_type: Type of system event
            details: Event details

        Returns:
            Created audit entry
        """
        data = {
            'event_type': event_type,
            'details': self._convert_to_serializable(details)
        }

        return self._create_entry(
            audit_type='system',
            component='system',
            data=data
        )

    def _create_entry(self,
                     audit_type: str,
                     component: str,
                     data: Dict[str, Any]) -> AuditEntry:
        """
        Create and sign a new audit entry.

        Args:
            audit_type: Type of audit entry
            component: Component generating entry
            data: Entry data

        Returns:
            Signed audit entry
        """
        # Generate unique entry ID
        entry_id = secrets.token_hex(16)

        # Get current timestamp
        timestamp = datetime.now(timezone.utc).isoformat()

        # Prepare entry for signing (without signature)
        entry_dict = {
            'timestamp': timestamp,
            'entry_id': entry_id,
            'audit_type': audit_type,
            'component': component,
            'data': data,
            'previous_hash': self.previous_hash
        }

        # Compute HMAC signature
        entry_bytes = json.dumps(entry_dict, sort_keys=True).encode('utf-8')
        signature = hmac.new(
            self.secret_key,
            entry_bytes,
            hashlib.sha256
        ).hexdigest()

        # Create final entry
        entry = AuditEntry(
            timestamp=timestamp,
            entry_id=entry_id,
            audit_type=audit_type,
            component=component,
            data=data,
            previous_hash=self.previous_hash,
            hmac_signature=signature
        )

        # Update previous hash for chain
        self.previous_hash = signature

        # Persist entry
        self._write_entry(entry)

        return entry

    def _write_entry(self, entry: AuditEntry):
        """Append entry to audit log file."""
        with open(self.audit_log_path, 'a') as f:
            f.write(entry.to_json() + '\n')

    def verify_chain(self, entries: Optional[List[AuditEntry]] = None) -> bool:
        """
        Verify the integrity of the audit log chain.

        Args:
            entries: List of entries to verify (loads from file if None)

        Returns:
            True if chain is valid and unmodified
        """
        if entries is None:
            entries = self.load_entries()

        if not entries:
            return True  # Empty chain is valid

        previous_hash = None

        for i, entry in enumerate(entries):
            # Check previous hash linkage
            if entry.previous_hash != previous_hash:
                return False

            # Verify HMAC signature
            entry_dict = {
                'timestamp': entry.timestamp,
                'entry_id': entry.entry_id,
                'audit_type': entry.audit_type,
                'component': entry.component,
                'data': entry.data,
                'previous_hash': entry.previous_hash
            }

            entry_bytes = json.dumps(entry_dict, sort_keys=True).encode('utf-8')
            expected_signature = hmac.new(
                self.secret_key,
                entry_bytes,
                hashlib.sha256
            ).hexdigest()

            if entry.hmac_signature != expected_signature:
                return False

            previous_hash = entry.hmac_signature

        return True

    def load_entries(self) -> List[AuditEntry]:
        """
        Load all audit entries from file.

        Returns:
            List of audit entries in chronological order
        """
        if not self.audit_log_path.exists():
            return []

        entries = []
        with open(self.audit_log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entry_dict = json.loads(line)
                        entries.append(AuditEntry(**entry_dict))
                    except (json.JSONDecodeError, TypeError):
                        # Skip malformed entries
                        continue

        return entries

    def get_entries_by_type(self, audit_type: str) -> List[AuditEntry]:
        """Get all entries of a specific type."""
        entries = self.load_entries()
        return [e for e in entries if e.audit_type == audit_type]

    def get_entries_by_component(self, component: str) -> List[AuditEntry]:
        """Get all entries from a specific component."""
        entries = self.load_entries()
        return [e for e in entries if e.component == component]

    def detect_tampering(self) -> List[str]:
        """
        Detect any tampering in audit log.

        Returns:
            List of tampering indicators (empty if none detected)
        """
        issues = []

        # Verify chain integrity
        if not self.verify_chain():
            issues.append("Chain integrity verification failed")

        entries = self.load_entries()

        # Check for duplicate entry IDs
        entry_ids = [e.entry_id for e in entries]
        if len(entry_ids) != len(set(entry_ids)):
            issues.append("Duplicate entry IDs detected")

        # Check timestamp ordering (should be monotonic)
        for i in range(1, len(entries)):
            if entries[i].timestamp < entries[i-1].timestamp:
                issues.append(f"Timestamp ordering violation at entry {i}")

        return issues

    def _convert_to_serializable(self, obj: Any) -> Any:
        """Convert object to JSON-serializable format."""
        if isinstance(obj, dict):
            return {k: self._convert_to_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._convert_to_serializable(item) for item in obj]
        elif isinstance(obj, (int, float, str, bool, type(None))):
            return obj
        elif hasattr(obj, 'tolist'):  # numpy array
            return obj.tolist()
        elif hasattr(obj, 'item'):  # numpy scalar
            return obj.item()
        else:
            return str(obj)

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about the audit log.

        Returns:
            Dictionary with audit log statistics
        """
        entries = self.load_entries()

        if not entries:
            return {
                'total_entries': 0,
                'chain_valid': True,
                'tampering_detected': False
            }

        # Count by type
        type_counts = {}
        for entry in entries:
            type_counts[entry.audit_type] = type_counts.get(entry.audit_type, 0) + 1

        # Count by component
        component_counts = {}
        for entry in entries:
            component_counts[entry.component] = component_counts.get(entry.component, 0) + 1

        # Check integrity
        chain_valid = self.verify_chain(entries)
        tampering_issues = self.detect_tampering()

        return {
            'total_entries': len(entries),
            'first_entry': entries[0].timestamp,
            'last_entry': entries[-1].timestamp,
            'chain_valid': chain_valid,
            'tampering_detected': len(tampering_issues) > 0,
            'tampering_issues': tampering_issues,
            'entries_by_type': type_counts,
            'entries_by_component': component_counts,
        }
