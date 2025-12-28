# Power Plant AI Auditing System - Architecture Documentation

## Overview

This document describes the architecture and implementation details of the Periodic AI Auditing System for detecting data corruption in power plant machine learning models.

## System Architecture

### Layered Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                  Presentation Layer                         │
│              (Dash Dashboard - Port 8050)                   │
└────────────────────┬────────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────────┐
│                  Application Layer                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Audit      │  │   Attack     │  │   Alert      │      │
│  │  Scheduler   │  │  Simulator   │  │   Manager    │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└────────────────────┬────────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────────┐
│                  Detection Layer                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │     SPC      │  │   Anomaly    │  │   Physics    │      │
│  │  Detection   │  │  Detection   │  │  Validation  │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└────────────────────┬────────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────────┐
│                   Data Layer                                │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Sensor     │  │  Predictive  │  │    Audit     │      │
│  │    Data      │  │     Model    │  │    Logger    │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└────────────────────┬────────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────────┐
│              Storage Layer (TimescaleDB)                    │
│    - Sensor Data   - Predictions   - Audit Logs            │
└─────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. Configuration Management (`src/config/`)

#### `settings.py`
- **Purpose:** Centralized configuration using Pydantic Settings
- **Features:**
  - Environment variable loading from `.env` file
  - Type validation and coercion
  - Default values with constraints
  - Database URL parsing
  - Automatic directory creation

- **Key Settings:**
  - Database connection parameters
  - Audit scheduling configuration
  - Security settings (HMAC keys)
  - Model paths
  - Performance tuning parameters

#### `logging_config.py`
- **Purpose:** Structured logging with structlog
- **Features:**
  - Dual output: console (human-readable) and file (JSON)
  - Contextual logging with automatic metadata
  - Separate audit log stream
  - Log rotation (size-based and time-based)
  - 90-day audit log retention

- **Log Types:**
  - Application logs: debugging and operational events
  - Audit logs: security-critical events with HMAC signatures

### 2. Data Generation (`src/data/`)

#### `generator.py`
- **Purpose:** Physics-based sensor data generation
- **Physics Models Implemented:**

##### Vibration Modeling
```
vibration_frequency = (RPM / 60) × blade_count
vibration_amplitude = base_amplitude × (1 + load_factor × 0.3 + degradation × 0.5)
```

##### Temperature Modeling (with Thermal Lag)
```
target_temp = ambient + load_factor × (max_temp - ambient) + degradation × 20
current_temp = previous_temp + α × (target_temp - previous_temp)
α = 1 - exp(-Δt / τ)  where τ = thermal_time_constant
```

##### Power Output
```
efficiency = rated_efficiency × (1 - 0.1 × degradation)
power_output = rated_power × load_factor × efficiency
```

##### Carnot Efficiency Constraint
```
η_carnot = 1 - (T_cold / T_hot)  [in Kelvin]
η_actual < 0.95 × η_carnot
```

- **Key Features:**
  - Realistic load profiles with daily/weekly cycles
  - Sensor correlations (temperature vs. load, vibration vs. RPM)
  - Thermal lag simulation
  - Measurement noise
  - Fault progression modeling
  - Anomaly injection

- **Sensors Simulated:**
  1. Vibration amplitude (mm/s)
  2. Vibration frequency (Hz)
  3. Bearing temperature (°C)
  4. Oil pressure (bar)
  5. Electrical current (A)
  6. Power output (MW)
  7. Load factor (0-1)
  8. RPM

- **Fault Types:**
  - Bearing faults (high temperature, high vibration)
  - Lubrication faults (low oil pressure, high temperature)
  - Vibration faults (excessive vibration amplitude)

### 3. Detection Modules (`src/detection/`)

#### Statistical Process Control (SPC)
**Implementation:** `statistical_process_control.py`

- **Techniques:**
  - Principal Component Analysis (PCA) for dimensionality reduction
  - Shewhart control charts (X-bar and R charts)
  - CUSUM (Cumulative Sum) for drift detection
  - Control limit calculation from baseline

- **Monitored Metrics:**
  - Prediction accuracy over time
  - Confidence score distribution
  - Feature importance rankings
  - Error patterns (FP/FN rates)

- **Target Attacks:**
  - False data injection (sudden distribution shift)
  - Model drift exploitation (gradual changes)

#### Anomaly Detection Ensemble
**Implementation:** `anomaly_detection.py`

- **Algorithms:**
  - Isolation Forest (global outlier detection)
  - Local Outlier Factor (LOF) (density-based detection)

- **Ensemble Strategy:**
  - Train both algorithms on baseline
  - Flag when both agree (high confidence)
  - Separate models for input and output spaces

- **Target Attacks:**
  - Training data poisoning
  - Insider threats

#### Physics-Based Validation
**Implementation:** `physics_validation.py`

- **Constraints Verified:**

1. **Vibration-Speed Relationship:**
   ```
   f_vibration ≈ (RPM / 60) × blade_count
   Tolerance: ±5%
   ```

2. **Temperature-Load Correlation:**
   ```
   ρ(temperature, load) > 0.7
   ```

3. **Thermodynamic Efficiency:**
   ```
   η_actual < 0.95 × η_carnot
   ```

4. **Power Output Bounds:**
   ```
   0 < P_output < 1.1 × P_rated
   ```

5. **Sensor Correlations:**
   - Maintain expected correlation matrix
   - Flag if correlations drop below thresholds

- **Target Attacks:**
  - Supply chain backdoor (constraint-violating predictions)
  - Physics-violating data injection

### 4. Machine Learning Models (`src/ml/`)

#### Predictive Maintenance Model
**Implementation:** `predictive_maintenance.py` (TODO)

- **Purpose:** Predict equipment failures from sensor data
- **Model Type:** Random Forest Classifier
- **Features:** All sensor readings + derived features
- **Labels:** Fault indicators (bearing, lubrication, vibration)

#### Baseline Establishment
**Implementation:** `baseline.py` (TODO)

- **Purpose:** Establish normal behavior from 90 days of clean data
- **Outputs:**
  - Statistical baselines (mean, std, control limits)
  - Correlation matrices
  - Anomaly detector models
  - Physics constraint parameters

### 5. Audit System (`src/audit/`)

#### Cryptographic Audit Logger
**Implementation:** `logger.py` (TODO)

- **Security Features:**
  - HMAC-SHA256 signatures on all entries
  - Hash chaining (each entry includes hash of previous)
  - Tamper-evident design
  - Append-only storage

- **Audit Entry Structure:**
  ```json
  {
    "timestamp": "2025-01-01T12:00:00Z",
    "audit_type": "periodic_scan",
    "detection_results": {...},
    "previous_hash": "abc123...",
    "hmac": "def456..."
  }
  ```

#### Audit Scheduler
**Implementation:** `scheduler.py` (TODO)

- **Scheduling:** APScheduler with configurable intervals
- **Execution Flow:**
  1. Load latest model and recent data
  2. Run all three detection modules
  3. Aggregate results
  4. Log to cryptographic audit trail
  5. Trigger alerts if threats detected

### 6. Database Layer (`src/database/`)

#### Schema Design
**Implementation:** `schema.py` (TODO)

- **Tables:**

1. **sensor_data** (TimescaleDB hypertable)
   - Partitioned by time for efficient queries
   - Stores all sensor readings
   - Indexed on sensor_id and time

2. **model_predictions**
   - Stores model outputs
   - Links to sensor_data by timestamp
   - Includes confidence scores

3. **audit_logs**
   - Cryptographically signed entries
   - Immutable (append-only)
   - Indexed by timestamp and event_type

4. **attack_scenarios**
   - Tracks simulated attacks
   - Detection results and timing
   - Used for demonstration and evaluation

### 7. Dashboard (`src/dashboard/`)

#### Interactive Visualization
**Implementation:** `app.py` (TODO)

- **Technology:** Plotly Dash
- **Update Frequency:** 5-second intervals

- **Tabs:**

1. **Real-Time Monitoring:**
   - Sensor time-series plots
   - Model prediction stream
   - Detection status indicators
   - Control charts with limits

2. **Attack Scenarios:**
   - Attack type selector
   - Execute attack button
   - Before/after comparison
   - Detection timeline

3. **Audit Logs:**
   - Searchable log viewer
   - HMAC verification status
   - Event filtering
   - Export functionality

## Data Flow

### Normal Operation

```
1. Sensors generate data → Database
                            ↓
2. Scheduler triggers audit (every 4 hours)
                            ↓
3. Load baseline and recent data
                            ↓
4. Run detection modules in parallel:
   ├─ SPC Detection
   ├─ Anomaly Detection
   └─ Physics Validation
                            ↓
5. Aggregate detection results
                            ↓
6. Log to cryptographic audit trail
                            ↓
7. Update dashboard visualizations
                            ↓
8. Send alerts if threats detected
```

### Attack Simulation Flow

```
1. User selects attack type in dashboard
                            ↓
2. Attack simulator injects corruption
   ├─ Modify training data
   ├─ Inject false sensor readings
   ├─ Replace model with backdoored version
   └─ Gradually shift data distribution
                            ↓
3. Immediate audit execution
                            ↓
4. Detection modules flag anomalies
                            ↓
5. Dashboard shows detection results
                            ↓
6. Audit log records attack and detection
```

## Security Considerations

### Cryptographic Integrity

1. **HMAC Chain:**
   - Each log entry includes HMAC of its contents
   - Each entry includes hash of previous entry
   - Tampering with any entry breaks the chain

2. **Verification:**
   - On startup, verify entire chain integrity
   - Periodic verification in background
   - Alert on any chain break

### Attack Detection Strategy

| Attack Type | Primary Detector | Secondary Detector | Detection Mechanism |
|-------------|------------------|-------------------|---------------------|
| False Data Injection | SPC | Anomaly Detection | Sudden distribution shift |
| Training Data Poisoning | Anomaly Detection | SPC | Baseline inconsistencies |
| Supply Chain Backdoor | Physics Validation | Anomaly Detection | Constraint violations |
| Model Drift | SPC (CUSUM) | Physics Validation | Trend analysis |
| Insider Threat | Audit Logs | Anomaly Detection | Access patterns |

## Performance Characteristics

### Expected Performance (4-core CPU, 16GB RAM)

- **Data Generation:** 1M samples/minute
- **Baseline Training:** < 10 minutes for 90 days
- **Audit Execution:** < 5 minutes for 7 days
- **Database Queries:** < 100ms for time-series
- **Dashboard Updates:** 5-second refresh

### Scalability

- **Database:** TimescaleDB handles 100M+ time-series points
- **Parallel Processing:** Detection modules run in parallel
- **Batch Processing:** Configurable batch sizes
- **Memory Management:** Streaming for large datasets

## Testing Strategy

### Unit Tests (`tests/unit/`)
- Test individual components in isolation
- Mock external dependencies
- Physics validation tests
- Configuration validation

### Integration Tests (`tests/integration/`)
- Test component interactions
- Database integration
- End-to-end detection pipeline
- Attack scenario execution

### End-to-End Tests (`tests/e2e/`)
- Full system tests
- Dashboard interaction
- Attack injection and detection
- Audit log verification

## Deployment

### Docker Deployment

```yaml
Services:
- postgres: TimescaleDB database
- app: Main application and scheduler
- dashboard: Dash web interface
```

### Environment Configuration

- All secrets in `.env` file
- Docker secrets for production
- Volume mounts for persistence

## Future Enhancements

1. **Machine Learning:**
   - Deep learning models for anomaly detection
   - Transfer learning for different turbine types
   - Federated learning across multiple plants

2. **Security:**
   - Blockchain-based audit trail
   - Zero-knowledge proofs for model integrity
   - Differential privacy for sensitive data

3. **Monitoring:**
   - Prometheus metrics export
   - Grafana dashboards
   - PagerDuty integration

4. **Scalability:**
   - Kubernetes deployment
   - Distributed processing with Dask
   - Multi-plant federation

## References

- Academic paper: "Periodic AI Auditing Systems for Detecting Data Corruption in Power Plant Machine Learning Models"
- ISO 10816: Mechanical vibration standards
- NIST Cybersecurity Framework
- TimescaleDB documentation
- scikit-learn user guide

---

**Document Version:** 1.0
**Last Updated:** 2025-12-27
**Author:** Krish Kuchroo
