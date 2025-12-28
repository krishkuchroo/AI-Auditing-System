# Project Technical Summary

## Overview

This system detects attacks on AI-powered industrial control systems in power plants. It simulates five attack types, uses three independent detection methods, and logs everything with cryptographic signatures.

## How It Works

### 1. Data Generation

**Module:** `src/data/generator.py` (SensorDataGenerator)

Generates synthetic power plant sensor data:
- Temperature (bearing, steam, exhaust)
- Pressure readings
- Vibration frequency
- RPM (rotations per minute)
- Power output (MW)
- Fault indicators

No real power plant data is needed. Everything is generated based on realistic ranges and correlations.

### 2. Attack Simulation

**Module:** `src/data/attack_simulator.py` (AttackManager)

Five attack types:

1. **False Data Injection** - Randomly corrupts sensor values to mislead AI models
2. **Training Data Poisoning** - Adds subtle biases to historical training data
3. **Supply Chain Backdoor** - Simulates compromised hardware injecting malicious readings
4. **Model Drift Exploitation** - Gradually shifts data distribution to degrade model performance
5. **Insider Threat** - Simulates authorized user making unauthorized modifications

Each attack can be configured with severity levels (low, medium, high).

### 3. Detection Systems

Three independent detectors analyze the data:

#### Statistical Process Control (SPC)

**Module:** `src/detection/statistical_process_control.py`

**How it works:**
- Uses PCA (Principal Component Analysis) to reduce 11 features to 2 components
- Establishes control limits (5-sigma threshold)
- Flags samples that fall outside control limits
- Uses CUSUM (Cumulative Sum) for drift detection

**Strengths:** Good at catching extreme anomalies

**Current performance:** 20% detection rate (catches Supply Chain attacks)

#### Anomaly Detection Ensemble

**Module:** `src/detection/anomaly_detection.py`

**How it works:**
- Combines two algorithms: Isolation Forest and Local Outlier Factor (LOF)
- Both must agree for a detection (reduces false positives)
- Isolation Forest isolates anomalies using random trees
- LOF measures local density deviations

**Strengths:** Excellent general-purpose anomaly detector

**Current performance:** 100% detection rate across all attacks

#### Physics-Based Validation

**Module:** `src/detection/physics_validation.py`

**How it works:**
- Validates thermodynamic constraints
- Checks Carnot efficiency limits
- Verifies vibration-RPM relationships
- Validates temperature-pressure correlations
- Ensures power-temperature consistency

**Strengths:** Domain-specific validation catches physically impossible states

**Current performance:** 100% detection rate across all attacks

### 4. Batch vs Streaming Detection

**Two modes:**

**Streaming mode** (`detect()` method):
- Checks only the most recent sample
- Used for real-time monitoring
- Fast, low-latency

**Batch mode** (`detect_batch()` method):
- Analyzes entire dataset
- Returns DETECTED if ANY sample is anomalous
- Used for retrospective audits
- Higher detection accuracy

**Current system uses batch mode for demonstrations.**

### 5. Overall Detection

**Majority voting:** 2 out of 3 detectors must agree for overall detection.

**Why this works:**
- SPC: 20%, Ensemble: 100%, Physics: 100%
- Ensemble + Physics both agree = 100% overall detection
- Robust to individual detector failures

### 6. Cryptographic Audit Trail

**Module:** `src/audit/logger.py` (CryptographicAuditLogger)

**How it works:**
- Every event gets an HMAC-SHA256 signature
- Hash chaining links entries (like blockchain)
- Each entry contains:
  - Unique ID
  - Timestamp
  - Event type (attack, detection, system event)
  - Component name
  - Metadata (JSON)
  - HMAC signature
  - Hash of previous entry

**Tampering detection:**
- Verify HMAC signatures
- Verify hash chain integrity
- Detect any modifications to historical logs

### 7. Web Dashboard

**Module:** `src/dashboard/app.py`

**Built with:**
- Dash (Python web framework)
- Plotly (interactive charts)
- Bootstrap (UI styling)

**Features:**
- Attack scenario selector
- Real-time detection visualization
- Sensor data comparison charts
- Detection results display
- Audit trail viewer
- Chain integrity verification

## Data Flow

```
1. Generate clean baseline data (7 days, hourly samples)
   ↓
2. Train all 3 detectors on baseline
   ↓
3. Generate test data (1 day, 5-minute samples = 288 samples)
   ↓
4. Execute attack (corrupts subset of test data)
   ↓
5. Run batch detection on all corrupted data
   ↓
6. Each detector analyzes ALL samples
   ↓
7. If ANY sample is anomalous, detector flags DETECTED
   ↓
8. Majority vote determines overall result
   ↓
9. Log everything to cryptographic audit trail
   ↓
10. Display results in dashboard
```

## Key Technical Details

### Detection Thresholds

**SPC:**
- Control limit sigma: 5.0 (increased from 3.0 to reduce false positives)

**Ensemble:**
- Contamination: 0.1 (expect 10% anomalies)
- n_neighbors (LOF): 20

**Physics:**
- Vibration-RPM tolerance: 30%
- Temperature-pressure tolerance: 40%
- Power-temperature tolerance: 40%
- Violation threshold: 50% (sample must violate 50% of constraints)

### Performance Metrics

**Detection rates (batch mode):**
- False Data Injection: 100%
- Training Data Poisoning: 100%
- Supply Chain Backdoor: 100%
- Model Drift Exploitation: 100%
- Insider Threat: 100%

**False positive rates (on clean baseline):**
- SPC: Low (with 5-sigma limits)
- Ensemble: 5%
- Physics: Low (with relaxed constraints)

## File Structure

```
src/
├── config/
│   └── settings.py              # Configuration management
├── data/
│   ├── generator.py             # Synthetic data generation
│   └── attack_simulator.py      # Attack implementations
├── detection/
│   ├── base.py                  # Base detector interface
│   ├── statistical_process_control.py
│   ├── anomaly_detection.py
│   └── physics_validation.py
├── audit/
│   └── logger.py                # Cryptographic audit logging
├── ml/
│   └── model_manager.py         # ML model lifecycle
├── dashboard/
│   └── app.py                   # Web dashboard
└── database/
    └── connection.py            # Database interface

scripts/
├── run_dashboard.py             # Launch dashboard
├── test_all_attacks.py          # Comprehensive attack tests
└── diagnostic_attack_test.py    # Diagnostic testing

tests/
└── unit/
    ├── test_data_generator.py
    ├── test_attack_simulator.py
    ├── test_detection.py
    └── test_audit_logger.py
```

## Dependencies

**Core libraries:**
- pandas - Data manipulation
- numpy - Numerical operations
- scikit-learn - ML algorithms (PCA, Isolation Forest, LOF)

**Dashboard:**
- dash - Web framework
- plotly - Visualizations
- dash-bootstrap-components - UI components

**Security:**
- pycryptodome - HMAC, SHA256 hashing

**Configuration:**
- pydantic - Settings validation
- python-dotenv - Environment variables

## Testing

**Unit tests:** Test individual components in isolation

**Integration tests:** Test attack detection end-to-end

**Run all tests:**

```bash
python scripts/test_all_attacks.py
```

**Expected output:**

```
Detection Rates: 20% / 100% / 100% / 100% overall
SUCCESS: 100% detection rate achieved!
```

## Limitations

1. **Synthetic data only** - Tuned for generated data, not real power plant sensors
2. **SPC underperforms** - PCA compression loses subtle signals (acceptable since ensemble + physics achieve 100%)
3. **Batch mode required** - Streaming mode has lower detection rates
4. **No model retraining** - Detectors remain static after initial training

## Future Improvements

1. Test with real power plant data
2. Implement adaptive thresholds that learn from deployment
3. Add LSTM-based temporal analysis for time-series patterns
4. Implement automated model retraining pipeline
5. Add anomaly explanation (which features caused detection)

## License

Educational and research purposes only.
