-- Initialize TimescaleDB extension
CREATE EXTENSION IF NOT EXISTS timescaledb;

-- ============================================================================
-- Table: sensor_data
-- Purpose: Store raw sensor telemetry from power plant turbines
-- ============================================================================
CREATE TABLE IF NOT EXISTS sensor_data (
    id SERIAL,
    timestamp TIMESTAMPTZ NOT NULL,

    -- Turbine identification
    turbine_id VARCHAR(50) NOT NULL DEFAULT 'TURBINE_001',

    -- Temperature sensors (Celsius)
    bearing_temperature_c DOUBLE PRECISION,
    exhaust_temperature_c DOUBLE PRECISION,
    inlet_temperature_c DOUBLE PRECISION,

    -- Pressure sensors (bar)
    inlet_pressure_bar DOUBLE PRECISION,
    oil_pressure_bar DOUBLE PRECISION,

    -- Mechanical sensors
    rpm DOUBLE PRECISION,
    vibration_hz DOUBLE PRECISION,

    -- Electrical output
    power_output_mw DOUBLE PRECISION,

    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),

    PRIMARY KEY (timestamp, turbine_id)
);

-- Convert to hypertable for time-series optimization
SELECT create_hypertable(
    'sensor_data',
    'timestamp',
    if_not_exists => TRUE,
    chunk_time_interval => INTERVAL '1 day'
);

-- Create indexes for common queries
CREATE INDEX IF NOT EXISTS idx_sensor_data_turbine_time
    ON sensor_data (turbine_id, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_sensor_data_timestamp
    ON sensor_data (timestamp DESC);

-- ============================================================================
-- Table: detection_results
-- Purpose: Store anomaly detection results from all detectors
-- ============================================================================
CREATE TABLE IF NOT EXISTS detection_results (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,

    -- Detection metadata
    detector_type VARCHAR(50) NOT NULL, -- 'spc', 'ensemble', 'physics'
    turbine_id VARCHAR(50) NOT NULL DEFAULT 'TURBINE_001',

    -- Detection outcome
    is_anomalous BOOLEAN NOT NULL,
    anomaly_score DOUBLE PRECISION NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,

    -- Affected features (stored as JSON array)
    affected_features JSONB,

    -- Detector-specific metadata (stored as JSON)
    metadata JSONB,

    -- Attack context (if known)
    attack_type VARCHAR(100),

    -- Audit trail
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Convert to hypertable
SELECT create_hypertable(
    'detection_results',
    'timestamp',
    if_not_exists => TRUE,
    chunk_time_interval => INTERVAL '1 day'
);

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_detection_results_timestamp
    ON detection_results (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_detection_results_detector
    ON detection_results (detector_type, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_detection_results_anomalous
    ON detection_results (is_anomalous, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_detection_results_turbine
    ON detection_results (turbine_id, timestamp DESC);

-- GIN index for JSON queries
CREATE INDEX IF NOT EXISTS idx_detection_results_affected_features
    ON detection_results USING GIN (affected_features);

CREATE INDEX IF NOT EXISTS idx_detection_results_metadata
    ON detection_results USING GIN (metadata);

-- ============================================================================
-- Table: audit_log
-- Purpose: Store cryptographic audit trail (HMAC-signed entries)
-- ============================================================================
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,

    -- Entry identification
    entry_id VARCHAR(100) UNIQUE NOT NULL,

    -- Entry classification
    audit_type VARCHAR(50) NOT NULL, -- 'detection', 'attack', 'system'
    component VARCHAR(100) NOT NULL, -- 'spc', 'anomaly', 'physics', 'ensemble', 'system'

    -- Entry data (stored as JSON)
    data JSONB NOT NULL,

    -- Cryptographic chain
    previous_hash VARCHAR(64), -- SHA-256 hex digest
    hmac_signature VARCHAR(64) NOT NULL, -- HMAC-SHA256 hex digest

    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Convert to hypertable
SELECT create_hypertable(
    'audit_log',
    'timestamp',
    if_not_exists => TRUE,
    chunk_time_interval => INTERVAL '1 day'
);

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
    ON audit_log (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_entry_id
    ON audit_log (entry_id);

CREATE INDEX IF NOT EXISTS idx_audit_log_type
    ON audit_log (audit_type, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_component
    ON audit_log (component, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_chain
    ON audit_log (previous_hash, hmac_signature);

-- GIN index for JSON queries
CREATE INDEX IF NOT EXISTS idx_audit_log_data
    ON audit_log USING GIN (data);

-- ============================================================================
-- Materialized View: detection_summary
-- Purpose: Aggregate detection statistics for dashboard
-- ============================================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS detection_summary AS
SELECT
    time_bucket('1 hour', timestamp) AS hour,
    detector_type,
    turbine_id,
    COUNT(*) AS total_detections,
    SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END) AS anomaly_count,
    AVG(anomaly_score) AS avg_anomaly_score,
    AVG(confidence) AS avg_confidence,
    MAX(anomaly_score) AS max_anomaly_score
FROM detection_results
GROUP BY hour, detector_type, turbine_id
ORDER BY hour DESC, detector_type, turbine_id;

-- Index for fast queries
CREATE INDEX IF NOT EXISTS idx_detection_summary_hour
    ON detection_summary (hour DESC);

-- ============================================================================
-- Continuous Aggregate: recent_anomalies
-- Purpose: Real-time view of recent anomalies (last 24 hours)
-- ============================================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS recent_anomalies
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('5 minutes', timestamp) AS bucket,
    detector_type,
    turbine_id,
    COUNT(*) FILTER (WHERE is_anomalous) AS anomaly_count,
    AVG(anomaly_score) FILTER (WHERE is_anomalous) AS avg_anomaly_score,
    MAX(anomaly_score) AS max_anomaly_score,
    jsonb_agg(DISTINCT affected_features) FILTER (WHERE is_anomalous) AS all_affected_features
FROM detection_results
GROUP BY bucket, detector_type, turbine_id;

-- Refresh policy (update every 5 minutes, retain last 7 days)
SELECT add_continuous_aggregate_policy('recent_anomalies',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 minute',
    schedule_interval => INTERVAL '5 minutes',
    if_not_exists => TRUE
);

-- ============================================================================
-- Data Retention Policies
-- Purpose: Automatic data cleanup to manage storage
-- ============================================================================

-- Keep raw sensor data for 90 days
SELECT add_retention_policy('sensor_data',
    INTERVAL '90 days',
    if_not_exists => TRUE
);

-- Keep detection results for 180 days (6 months)
SELECT add_retention_policy('detection_results',
    INTERVAL '180 days',
    if_not_exists => TRUE
);

-- Keep audit log indefinitely (compliance requirement)
-- No retention policy for audit_log

-- ============================================================================
-- Compression Policies
-- Purpose: Reduce storage footprint for older data
-- ============================================================================

-- Compress sensor data older than 7 days
SELECT add_compression_policy('sensor_data',
    INTERVAL '7 days',
    if_not_exists => TRUE
);

-- Compress detection results older than 14 days
SELECT add_compression_policy('detection_results',
    INTERVAL '14 days',
    if_not_exists => TRUE
);

-- Compress audit log older than 30 days
SELECT add_compression_policy('audit_log',
    INTERVAL '30 days',
    if_not_exists => TRUE
);

-- ============================================================================
-- Helper Functions
-- ============================================================================

-- Function to verify audit log chain integrity
CREATE OR REPLACE FUNCTION verify_audit_chain()
RETURNS TABLE(is_valid BOOLEAN, broken_at_entry_id VARCHAR, message TEXT) AS $$
DECLARE
    prev_hash VARCHAR(64);
    entry RECORD;
    first_entry BOOLEAN := TRUE;
BEGIN
    FOR entry IN
        SELECT entry_id, previous_hash, hmac_signature
        FROM audit_log
        ORDER BY timestamp ASC
    LOOP
        IF first_entry THEN
            IF entry.previous_hash IS NOT NULL THEN
                RETURN QUERY SELECT FALSE, entry.entry_id, 'First entry should have NULL previous_hash';
                RETURN;
            END IF;
            first_entry := FALSE;
        ELSE
            IF entry.previous_hash != prev_hash THEN
                RETURN QUERY SELECT FALSE, entry.entry_id, 'Chain broken: previous_hash mismatch';
                RETURN;
            END IF;
        END IF;

        prev_hash := entry.hmac_signature;
    END LOOP;

    RETURN QUERY SELECT TRUE, NULL::VARCHAR, 'Chain integrity verified';
END;
$$ LANGUAGE plpgsql;

-- Function to get detection statistics
CREATE OR REPLACE FUNCTION get_detection_stats(
    start_time TIMESTAMPTZ DEFAULT NOW() - INTERVAL '24 hours',
    end_time TIMESTAMPTZ DEFAULT NOW()
)
RETURNS TABLE(
    detector VARCHAR,
    total_checks BIGINT,
    anomalies_detected BIGINT,
    detection_rate DOUBLE PRECISION,
    avg_score DOUBLE PRECISION
) AS $$
BEGIN
    RETURN QUERY
    SELECT
        detector_type::VARCHAR,
        COUNT(*)::BIGINT AS total_checks,
        SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END)::BIGINT AS anomalies_detected,
        (SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END)::FLOAT / COUNT(*)::FLOAT) AS detection_rate,
        AVG(anomaly_score) AS avg_score
    FROM detection_results
    WHERE timestamp BETWEEN start_time AND end_time
    GROUP BY detector_type;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- Initial Data (for testing)
-- ============================================================================

-- Insert a startup system event in audit log
INSERT INTO audit_log (
    timestamp,
    entry_id,
    audit_type,
    component,
    data,
    previous_hash,
    hmac_signature
) VALUES (
    NOW(),
    'init_' || gen_random_uuid()::TEXT,
    'system',
    'database',
    '{"event": "database_initialized", "version": "1.0.0"}'::JSONB,
    NULL,
    encode(digest('database_init', 'sha256'), 'hex')
);

-- Grant appropriate permissions (if using specific application user)
-- GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO audit_user;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO audit_user;

-- Success message
DO $$
BEGIN
    RAISE NOTICE '=============================================================';
    RAISE NOTICE 'TimescaleDB initialization complete!';
    RAISE NOTICE '=============================================================';
    RAISE NOTICE 'Created tables:';
    RAISE NOTICE '  - sensor_data (hypertable, 90-day retention)';
    RAISE NOTICE '  - detection_results (hypertable, 180-day retention)';
    RAISE NOTICE '  - audit_log (hypertable, no retention)';
    RAISE NOTICE '';
    RAISE NOTICE 'Created views:';
    RAISE NOTICE '  - detection_summary (materialized, hourly aggregates)';
    RAISE NOTICE '  - recent_anomalies (continuous aggregate, 5-min buckets)';
    RAISE NOTICE '';
    RAISE NOTICE 'Created functions:';
    RAISE NOTICE '  - verify_audit_chain()';
    RAISE NOTICE '  - get_detection_stats(start_time, end_time)';
    RAISE NOTICE '=============================================================';
END $$;
