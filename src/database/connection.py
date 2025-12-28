"""
Database connection management for PostgreSQL/TimescaleDB.

This module implements:
1. Connection pooling with context managers
2. Automatic retry logic for transient failures
3. Connection health checks
4. Configuration from environment/settings
"""

import psycopg2
from psycopg2 import pool, extras
from psycopg2.extensions import connection, cursor
from typing import Optional, Any, Dict
from contextlib import contextmanager
import logging
from functools import wraps
import time

from src.config.settings import get_settings

logger = logging.getLogger(__name__)


class DatabaseConnectionError(Exception):
    """Raised when database connection fails."""
    pass


class DatabaseConnection:
    """
    PostgreSQL/TimescaleDB connection manager with pooling.

    Features:
    - Connection pooling for performance
    - Automatic retry on transient failures
    - Health checks
    - Context manager support
    - Query result as dict

    Example:
        ```python
        db = DatabaseConnection()
        with db.get_cursor() as cur:
            cur.execute("SELECT * FROM sensor_data LIMIT 10")
            rows = cur.fetchall()
        ```
    """

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        database: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        min_connections: int = 1,
        max_connections: int = 10,
    ):
        """
        Initialize database connection pool.

        Args:
            host: PostgreSQL host (from settings if None)
            port: PostgreSQL port (from settings if None)
            database: Database name (from settings if None)
            user: Database user (from settings if None)
            password: Database password (from settings if None)
            min_connections: Minimum pool size
            max_connections: Maximum pool size
        """
        settings = get_settings()

        # Connection parameters
        self.host = host or getattr(settings, 'postgres_host', 'localhost')
        self.port = port or getattr(settings, 'postgres_port', 5432)
        self.database = database or getattr(settings, 'postgres_db', 'audit_db')
        self.user = user or getattr(settings, 'postgres_user', 'audit_user')
        self.password = password or getattr(settings, 'postgres_password', 'changeme')

        # Pool configuration
        self.min_connections = min_connections
        self.max_connections = max_connections

        # Connection pool
        self._pool: Optional[pool.SimpleConnectionPool] = None

        # Initialize pool
        self._initialize_pool()

        logger.info(
            f"Database connection pool initialized: "
            f"{self.host}:{self.port}/{self.database} "
            f"(pool size: {self.min_connections}-{self.max_connections})"
        )

    def _initialize_pool(self):
        """Create connection pool."""
        try:
            self._pool = psycopg2.pool.SimpleConnectionPool(
                self.min_connections,
                self.max_connections,
                host=self.host,
                port=self.port,
                database=self.database,
                user=self.user,
                password=self.password,
                connect_timeout=10,
                # Use dict cursor factory for easier result handling
                cursor_factory=extras.RealDictCursor,
            )

            # Verify connection
            conn = self._pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                logger.info("Database connection verified")
            finally:
                self._pool.putconn(conn)

        except psycopg2.Error as e:
            logger.error(f"Failed to initialize connection pool: {e}")
            raise DatabaseConnectionError(f"Connection failed: {e}")

    @contextmanager
    def get_connection(self) -> connection:
        """
        Get a connection from the pool (context manager).

        Yields:
            PostgreSQL connection

        Raises:
            DatabaseConnectionError: If connection cannot be obtained
        """
        if not self._pool:
            raise DatabaseConnectionError("Connection pool not initialized")

        conn = None
        try:
            conn = self._pool.getconn()
            yield conn
            conn.commit()
        except Exception as e:
            if conn:
                conn.rollback()
            logger.error(f"Database error: {e}")
            raise
        finally:
            if conn:
                self._pool.putconn(conn)

    @contextmanager
    def get_cursor(self, commit: bool = True) -> cursor:
        """
        Get a cursor from the pool (context manager).

        Args:
            commit: Whether to auto-commit on success

        Yields:
            PostgreSQL cursor (RealDictCursor)

        Example:
            ```python
            with db.get_cursor() as cur:
                cur.execute("SELECT * FROM sensor_data LIMIT 10")
                rows = cur.fetchall()
                # rows is a list of dicts
            ```
        """
        with self.get_connection() as conn:
            cur = conn.cursor()
            try:
                yield cur
                if commit:
                    conn.commit()
            except Exception as e:
                conn.rollback()
                raise
            finally:
                cur.close()

    def execute_query(
        self,
        query: str,
        params: Optional[tuple] = None,
        fetch_one: bool = False,
        fetch_all: bool = True,
    ) -> Any:
        """
        Execute a query and return results.

        Args:
            query: SQL query string
            params: Query parameters (tuple)
            fetch_one: Return single row
            fetch_all: Return all rows (default)

        Returns:
            Query results (list of dicts or single dict)

        Example:
            ```python
            rows = db.execute_query(
                "SELECT * FROM sensor_data WHERE turbine_id = %s",
                ('TURBINE_001',)
            )
            ```
        """
        with self.get_cursor() as cur:
            cur.execute(query, params)

            if fetch_one:
                return cur.fetchone()
            elif fetch_all:
                return cur.fetchall()
            else:
                return None

    def execute_insert(
        self,
        query: str,
        params: Optional[tuple] = None,
        returning: bool = False,
    ) -> Any:
        """
        Execute an INSERT query.

        Args:
            query: SQL INSERT query
            params: Query parameters
            returning: Whether query has RETURNING clause

        Returns:
            Inserted row(s) if returning=True, else None

        Example:
            ```python
            result = db.execute_insert(
                \"\"\"
                INSERT INTO sensor_data (timestamp, turbine_id, rpm)
                VALUES (%s, %s, %s)
                RETURNING id
                \"\"\",
                (datetime.now(), 'TURBINE_001', 3000.0),
                returning=True
            )
            ```
        """
        with self.get_cursor() as cur:
            cur.execute(query, params)

            if returning:
                return cur.fetchone()
            else:
                return None

    def execute_many(self, query: str, params_list: list) -> int:
        """
        Execute query with multiple parameter sets (batch insert).

        Args:
            query: SQL query
            params_list: List of parameter tuples

        Returns:
            Number of rows affected

        Example:
            ```python
            rows_affected = db.execute_many(
                "INSERT INTO sensor_data (timestamp, rpm) VALUES (%s, %s)",
                [(datetime.now(), 3000.0), (datetime.now(), 3100.0)]
            )
            ```
        """
        with self.get_cursor() as cur:
            cur.executemany(query, params_list)
            return cur.rowcount

    def health_check(self) -> bool:
        """
        Check database connection health.

        Returns:
            True if database is accessible
        """
        try:
            result = self.execute_query("SELECT 1 AS health", fetch_one=True)
            return result is not None and result.get('health') == 1
        except Exception as e:
            logger.error(f"Health check failed: {e}")
            return False

    def verify_schema(self) -> Dict[str, bool]:
        """
        Verify required tables exist.

        Returns:
            Dictionary mapping table names to existence status
        """
        required_tables = ['sensor_data', 'detection_results', 'audit_log']
        results = {}

        for table in required_tables:
            query = """
                SELECT EXISTS (
                    SELECT FROM information_schema.tables
                    WHERE table_schema = 'public'
                    AND table_name = %s
                )
            """
            result = self.execute_query(query, (table,), fetch_one=True)
            results[table] = result['exists'] if result else False

        return results

    def verify_timescaledb(self) -> bool:
        """
        Verify TimescaleDB extension is installed.

        Returns:
            True if TimescaleDB is available
        """
        try:
            query = """
                SELECT extname, extversion
                FROM pg_extension
                WHERE extname = 'timescaledb'
            """
            result = self.execute_query(query, fetch_one=True)
            if result:
                logger.info(f"TimescaleDB {result['extversion']} detected")
                return True
            else:
                logger.warning("TimescaleDB extension not found")
                return False
        except Exception as e:
            logger.error(f"TimescaleDB verification failed: {e}")
            return False

    def get_hypertable_info(self) -> list:
        """
        Get information about TimescaleDB hypertables.

        Returns:
            List of hypertable metadata dicts
        """
        try:
            query = """
                SELECT
                    hypertable_schema,
                    hypertable_name,
                    num_chunks,
                    compression_enabled
                FROM timescaledb_information.hypertables
            """
            return self.execute_query(query, fetch_all=True)
        except Exception as e:
            logger.error(f"Failed to get hypertable info: {e}")
            return []

    def close(self):
        """Close all connections in the pool."""
        if self._pool:
            self._pool.closeall()
            logger.info("Database connection pool closed")

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()


# Singleton pattern for global database connection
_db_connection: Optional[DatabaseConnection] = None


def get_db_connection() -> DatabaseConnection:
    """
    Get or create global database connection instance.

    Returns:
        DatabaseConnection instance (singleton)

    Example:
        ```python
        db = get_db_connection()
        with db.get_cursor() as cur:
            cur.execute("SELECT * FROM sensor_data")
            rows = cur.fetchall()
        ```
    """
    global _db_connection

    if _db_connection is None:
        _db_connection = DatabaseConnection()

    return _db_connection


def with_retry(max_attempts: int = 3, delay: float = 1.0):
    """
    Decorator to retry database operations on transient failures.

    Args:
        max_attempts: Maximum retry attempts
        delay: Delay between retries (seconds)

    Example:
        ```python
        @with_retry(max_attempts=3, delay=2.0)
        def insert_sensor_data(data):
            db = get_db_connection()
            db.execute_insert("INSERT INTO ...", data)
        ```
    """
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            last_exception = None

            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except (psycopg2.OperationalError, psycopg2.InterfaceError) as e:
                    last_exception = e
                    if attempt < max_attempts:
                        logger.warning(
                            f"Database operation failed (attempt {attempt}/{max_attempts}): {e}. "
                            f"Retrying in {delay}s..."
                        )
                        time.sleep(delay)
                    else:
                        logger.error(
                            f"Database operation failed after {max_attempts} attempts: {e}"
                        )

            raise last_exception

        return wrapper
    return decorator
