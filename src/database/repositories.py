"""
Repository pattern for data access.

This module implements type-safe repositories for:
1. Sensor data (time-series telemetry)
2. Detection results (anomaly detection outcomes)
3. Audit log (cryptographic audit trail)
"""

import pandas as pd
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
import json
import logging

from src.database.connection import DatabaseConnection, get_db_connection, with_retry
from src.detection.base import DetectionResult
from src.audit.logger import AuditEntry

logger = logging.getLogger(__name__)


class SensorDataRepository:
    """
    Repository for sensor telemetry data.

    Handles storage and retrieval of time-series sensor data
    from power plant turbines.
    """

    def __init__(self, db: Optional[DatabaseConnection] = None):
        """
        Initialize sensor data repository.

        Args:
            db: Database connection (uses singleton if None)
        """
        self.db = db or get_db_connection()

    @with_retry(max_attempts=3, delay=1.0)
    def insert(
        self,
        data: pd.DataFrame,
        turbine_id: str = 'TURBINE_001',
    ) -> int:
        """
        Insert sensor data into database.

        Args:
            data: DataFrame with sensor columns and 'timestamp' index
            turbine_id: Turbine identifier

        Returns:
            Number of rows inserted

        Example:
            ```python
            repo = SensorDataRepository()
            df = pd.DataFrame({
                'timestamp': [datetime.now()],
                'rpm': [3000.0],
                'power_output_mw': [250.0]
            })
            rows = repo.insert(df)
            ```
        """
        if data.empty:
            logger.warning("Attempted to insert empty DataFrame")
            return 0

        # Prepare insert query
        query = """
            INSERT INTO sensor_data (
                timestamp,
                turbine_id,
                bearing_temperature_c,
                exhaust_temperature_c,
                inlet_temperature_c,
                inlet_pressure_bar,
                oil_pressure_bar,
                rpm,
                vibration_hz,
                power_output_mw
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (timestamp, turbine_id) DO NOTHING
        """

        # Prepare parameter list
        params_list = []
        for idx, row in data.iterrows():
            # Get timestamp (from index or column)
            if 'timestamp' in data.columns:
                ts = row['timestamp']
            else:
                ts = idx

            # Ensure timezone-aware
            if isinstance(ts, pd.Timestamp):
                ts = ts.to_pydatetime()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)

            params = (
                ts,
                turbine_id,
                row.get('bearing_temperature_c'),
                row.get('exhaust_temperature_c'),
                row.get('inlet_temperature_c'),
                row.get('inlet_pressure_bar'),
                row.get('oil_pressure_bar'),
                row.get('rpm'),
                row.get('vibration_hz'),
                row.get('power_output_mw'),
            )
            params_list.append(params)

        # Batch insert
        rows_affected = self.db.execute_many(query, params_list)

        logger.info(
            f"Inserted {rows_affected} sensor data rows for {turbine_id}"
        )

        return rows_affected

    def get_latest(
        self,
        turbine_id: str = 'TURBINE_001',
        limit: int = 100,
    ) -> pd.DataFrame:
        """
        Get latest sensor data.

        Args:
            turbine_id: Turbine identifier
            limit: Maximum rows to return

        Returns:
            DataFrame with sensor data
        """
        query = """
            SELECT
                timestamp,
                bearing_temperature_c,
                exhaust_temperature_c,
                inlet_temperature_c,
                inlet_pressure_bar,
                oil_pressure_bar,
                rpm,
                vibration_hz,
                power_output_mw
            FROM sensor_data
            WHERE turbine_id = %s
            ORDER BY timestamp DESC
            LIMIT %s
        """

        rows = self.db.execute_query(query, (turbine_id, limit))

        if not rows:
            return pd.DataFrame()

        # Convert to DataFrame
        df = pd.DataFrame(rows)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')  # Ascending order

        return df

    def get_range(
        self,
        start_time: datetime,
        end_time: datetime,
        turbine_id: str = 'TURBINE_001',
    ) -> pd.DataFrame:
        """
        Get sensor data for a time range.

        Args:
            start_time: Range start (inclusive)
            end_time: Range end (inclusive)
            turbine_id: Turbine identifier

        Returns:
            DataFrame with sensor data
        """
        query = """
            SELECT
                timestamp,
                bearing_temperature_c,
                exhaust_temperature_c,
                inlet_temperature_c,
                inlet_pressure_bar,
                oil_pressure_bar,
                rpm,
                vibration_hz,
                power_output_mw
            FROM sensor_data
            WHERE turbine_id = %s
                AND timestamp BETWEEN %s AND %s
            ORDER BY timestamp ASC
        """

        rows = self.db.execute_query(query, (turbine_id, start_time, end_time))

        if not rows:
            return pd.DataFrame()

        df = pd.DataFrame(rows)
        df['timestamp'] = pd.to_datetime(df['timestamp'])

        return df

    def get_count(self, turbine_id: str = 'TURBINE_001') -> int:
        """
        Get total sensor data row count.

        Args:
            turbine_id: Turbine identifier

        Returns:
            Row count
        """
        query = """
            SELECT COUNT(*) AS count
            FROM sensor_data
            WHERE turbine_id = %s
        """

        result = self.db.execute_query(query, (turbine_id,), fetch_one=True)
        return result['count'] if result else 0


class DetectionResultRepository:
    """
    Repository for anomaly detection results.

    Handles storage and retrieval of detection outcomes
    from SPC, Ensemble, and Physics detectors.
    """

    def __init__(self, db: Optional[DatabaseConnection] = None):
        """
        Initialize detection result repository.

        Args:
            db: Database connection (uses singleton if None)
        """
        self.db = db or get_db_connection()

    @with_retry(max_attempts=3, delay=1.0)
    def insert(
        self,
        result: DetectionResult,
        detector_type: str,
        turbine_id: str = 'TURBINE_001',
        attack_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Insert detection result into database.

        Args:
            result: DetectionResult object
            detector_type: Detector name ('spc', 'ensemble', 'physics')
            turbine_id: Turbine identifier
            attack_type: Attack type if known

        Returns:
            Inserted row with ID

        Example:
            ```python
            repo = DetectionResultRepository()
            spc = StatisticalProcessControl()
            result = spc.detect(data)
            row = repo.insert(result, 'spc')
            ```
        """
        query = """
            INSERT INTO detection_results (
                timestamp,
                detector_type,
                turbine_id,
                is_anomalous,
                anomaly_score,
                confidence,
                affected_features,
                metadata,
                attack_type
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            RETURNING id, timestamp
        """

        # Get current timestamp
        timestamp = datetime.now(timezone.utc)

        # Convert affected_features to JSON
        affected_features_json = json.dumps(result.affected_features)

        # Convert metadata to JSON
        metadata_json = json.dumps(result.metadata) if result.metadata else None

        params = (
            timestamp,
            detector_type,
            turbine_id,
            result.is_anomalous,
            float(result.anomaly_score),
            float(result.confidence),
            affected_features_json,
            metadata_json,
            attack_type,
        )

        row = self.db.execute_insert(query, params, returning=True)

        logger.info(
            f"Inserted detection result: {detector_type} - "
            f"anomalous={result.is_anomalous}, score={result.anomaly_score:.3f}"
        )

        return row

    def get_latest(
        self,
        detector_type: Optional[str] = None,
        turbine_id: str = 'TURBINE_001',
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Get latest detection results.

        Args:
            detector_type: Filter by detector ('spc', 'ensemble', 'physics')
            turbine_id: Turbine identifier
            limit: Maximum rows to return

        Returns:
            List of detection result dicts
        """
        if detector_type:
            query = """
                SELECT
                    id,
                    timestamp,
                    detector_type,
                    is_anomalous,
                    anomaly_score,
                    confidence,
                    affected_features,
                    metadata,
                    attack_type
                FROM detection_results
                WHERE turbine_id = %s
                    AND detector_type = %s
                ORDER BY timestamp DESC
                LIMIT %s
            """
            params = (turbine_id, detector_type, limit)
        else:
            query = """
                SELECT
                    id,
                    timestamp,
                    detector_type,
                    is_anomalous,
                    anomaly_score,
                    confidence,
                    affected_features,
                    metadata,
                    attack_type
                FROM detection_results
                WHERE turbine_id = %s
                ORDER BY timestamp DESC
                LIMIT %s
            """
            params = (turbine_id, limit)

        rows = self.db.execute_query(query, params)
        return rows if rows else []

    def get_anomalies(
        self,
        detector_type: Optional[str] = None,
        turbine_id: str = 'TURBINE_001',
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Get anomalous detections only.

        Args:
            detector_type: Filter by detector
            turbine_id: Turbine identifier
            limit: Maximum rows to return

        Returns:
            List of anomalous detection dicts
        """
        if detector_type:
            query = """
                SELECT
                    id,
                    timestamp,
                    detector_type,
                    anomaly_score,
                    confidence,
                    affected_features,
                    metadata,
                    attack_type
                FROM detection_results
                WHERE turbine_id = %s
                    AND detector_type = %s
                    AND is_anomalous = TRUE
                ORDER BY timestamp DESC
                LIMIT %s
            """
            params = (turbine_id, detector_type, limit)
        else:
            query = """
                SELECT
                    id,
                    timestamp,
                    detector_type,
                    anomaly_score,
                    confidence,
                    affected_features,
                    metadata,
                    attack_type
                FROM detection_results
                WHERE turbine_id = %s
                    AND is_anomalous = TRUE
                ORDER BY timestamp DESC
                LIMIT %s
            """
            params = (turbine_id, limit)

        rows = self.db.execute_query(query, params)
        return rows if rows else []

    def get_statistics(
        self,
        detector_type: Optional[str] = None,
        turbine_id: str = 'TURBINE_001',
    ) -> Dict[str, Any]:
        """
        Get detection statistics.

        Args:
            detector_type: Filter by detector
            turbine_id: Turbine identifier

        Returns:
            Statistics dict with counts and rates
        """
        if detector_type:
            query = """
                SELECT
                    COUNT(*) AS total_detections,
                    SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END) AS anomaly_count,
                    AVG(anomaly_score) AS avg_anomaly_score,
                    AVG(confidence) AS avg_confidence,
                    MAX(anomaly_score) AS max_anomaly_score
                FROM detection_results
                WHERE turbine_id = %s
                    AND detector_type = %s
            """
            params = (turbine_id, detector_type)
        else:
            query = """
                SELECT
                    COUNT(*) AS total_detections,
                    SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END) AS anomaly_count,
                    AVG(anomaly_score) AS avg_anomaly_score,
                    AVG(confidence) AS avg_confidence,
                    MAX(anomaly_score) AS max_anomaly_score
                FROM detection_results
                WHERE turbine_id = %s
            """
            params = (turbine_id,)

        result = self.db.execute_query(query, params, fetch_one=True)

        if result:
            stats = dict(result)
            stats['detection_rate'] = (
                float(stats['anomaly_count']) / float(stats['total_detections'])
                if stats['total_detections'] > 0
                else 0.0
            )
            return stats
        else:
            return {
                'total_detections': 0,
                'anomaly_count': 0,
                'detection_rate': 0.0,
                'avg_anomaly_score': 0.0,
                'avg_confidence': 0.0,
                'max_anomaly_score': 0.0,
            }


class AuditLogRepository:
    """
    Repository for cryptographic audit log.

    Handles storage and retrieval of HMAC-signed audit entries
    with blockchain-style hash chaining.
    """

    def __init__(self, db: Optional[DatabaseConnection] = None):
        """
        Initialize audit log repository.

        Args:
            db: Database connection (uses singleton if None)
        """
        self.db = db or get_db_connection()

    @with_retry(max_attempts=3, delay=1.0)
    def insert(self, entry: AuditEntry) -> Dict[str, Any]:
        """
        Insert audit entry into database.

        Args:
            entry: AuditEntry object

        Returns:
            Inserted row with ID

        Example:
            ```python
            repo = AuditLogRepository()
            audit_logger = CryptographicAuditLogger()
            entry = audit_logger.log_system_event('startup', {})
            row = repo.insert(entry)
            ```
        """
        query = """
            INSERT INTO audit_log (
                timestamp,
                entry_id,
                audit_type,
                component,
                data,
                previous_hash,
                hmac_signature
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s
            )
            RETURNING id, timestamp
        """

        # Convert timestamp string to datetime
        timestamp = datetime.fromisoformat(entry.timestamp)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        # Convert data dict to JSON
        data_json = json.dumps(entry.data)

        params = (
            timestamp,
            entry.entry_id,
            entry.audit_type,
            entry.component,
            data_json,
            entry.previous_hash,
            entry.hmac_signature,
        )

        row = self.db.execute_insert(query, params, returning=True)

        logger.info(
            f"Inserted audit entry: {entry.audit_type}/{entry.component} - {entry.entry_id}"
        )

        return row

    def get_latest(self, limit: int = 100) -> List[AuditEntry]:
        """
        Get latest audit entries.

        Args:
            limit: Maximum rows to return

        Returns:
            List of AuditEntry objects
        """
        query = """
            SELECT
                timestamp,
                entry_id,
                audit_type,
                component,
                data,
                previous_hash,
                hmac_signature
            FROM audit_log
            ORDER BY timestamp DESC
            LIMIT %s
        """

        rows = self.db.execute_query(query, (limit,))

        if not rows:
            return []

        # Convert to AuditEntry objects
        entries = []
        for row in rows:
            entry = AuditEntry(
                timestamp=row['timestamp'].isoformat(),
                entry_id=row['entry_id'],
                audit_type=row['audit_type'],
                component=row['component'],
                data=row['data'],  # Already parsed from JSONB
                previous_hash=row['previous_hash'],
                hmac_signature=row['hmac_signature'],
            )
            entries.append(entry)

        return entries

    def get_by_type(self, audit_type: str, limit: int = 100) -> List[AuditEntry]:
        """
        Get audit entries by type.

        Args:
            audit_type: Entry type ('detection', 'attack', 'system')
            limit: Maximum rows to return

        Returns:
            List of AuditEntry objects
        """
        query = """
            SELECT
                timestamp,
                entry_id,
                audit_type,
                component,
                data,
                previous_hash,
                hmac_signature
            FROM audit_log
            WHERE audit_type = %s
            ORDER BY timestamp DESC
            LIMIT %s
        """

        rows = self.db.execute_query(query, (audit_type, limit))

        if not rows:
            return []

        entries = []
        for row in rows:
            entry = AuditEntry(
                timestamp=row['timestamp'].isoformat(),
                entry_id=row['entry_id'],
                audit_type=row['audit_type'],
                component=row['component'],
                data=row['data'],
                previous_hash=row['previous_hash'],
                hmac_signature=row['hmac_signature'],
            )
            entries.append(entry)

        return entries

    def verify_chain(self) -> Dict[str, Any]:
        """
        Verify audit log chain integrity using PostgreSQL function.

        Returns:
            Verification result dict
        """
        query = "SELECT * FROM verify_audit_chain()"
        result = self.db.execute_query(query, fetch_one=True)

        if result:
            return {
                'is_valid': result['is_valid'],
                'broken_at_entry_id': result['broken_at_entry_id'],
                'message': result['message'],
            }
        else:
            return {
                'is_valid': False,
                'broken_at_entry_id': None,
                'message': 'Verification function unavailable',
            }

    def get_count(self) -> int:
        """
        Get total audit entry count.

        Returns:
            Row count
        """
        query = "SELECT COUNT(*) AS count FROM audit_log"
        result = self.db.execute_query(query, fetch_one=True)
        return result['count'] if result else 0
