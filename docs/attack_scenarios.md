# Attack Scenario Documentation

## Overview

This document describes the 5 attack scenarios implemented in the Power Plant AI Auditing System. Each attack targets different aspects of the ML model integrity and requires different detection strategies.

## Attack Implementation Summary

| Attack Type | Target | Detection Strategy | Severity Levels |
|-------------|--------|-------------------|-----------------|
| False Data Injection | Training labels & sensor values | SPC (distribution shift) | 1%, 2%, 5% corruption |
| Training Data Poisoning | Historical training data | Baseline comparison, anomaly detection | 5%, 15%, 30% threshold shift |
| Supply Chain Backdoor | Pre-trained model | Physics validation | 70%, 85%, 95% backdoor accuracy |
| Model Drift Exploitation | Gradual data corruption | Trend analysis (CUSUM) | 1%, 3%, 8% final rate |
| Insider Threat | Recent operational data | Audit log analysis | Variable modifications |

## Attack 1: False Data Injection

### Description
Randomly flips fault labels and injects false sensor readings to cause systematic prediction errors. Simulates compromised sensors or data stream manipulation.

### Attack Mechanism
1. **Label Flipping**: Randomly inverts fault labels (normal → faulty, faulty → normal)
2. **Sensor Noise Injection**: Multiplies sensor values by random factors (0.8-1.5×)
3. **Target Sensors**:
   - Vibration amplitude
   - Bearing temperature
   - Oil pressure
   - Power output

### Corruption Rates by Severity
- **Low**: 1% of samples corrupted
- **Medium**: 2% of samples corrupted (matches academic paper)
- **High**: 5% of samples corrupted

### Detection Approach
**Primary**: Statistical Process Control (SPC)
- Detects sudden shifts in prediction accuracy distribution
- Control chart violations when accuracy drops
- Change point detection via CUSUM

**Secondary**: Anomaly Detection
- Flags outlier sensor value combinations

### Example Usage
```python
from src.data.attack_simulator import FalseDataInjection

attack = FalseDataInjection(severity='medium', random_seed=42)
result = attack.inject(clean_data)

print(f"Affected samples: {result.affected_samples}")
print(f"Corruption rate: {result.metadata['corruption_rate']}")
```

### Expected Impact
- Model accuracy degrades by 5-20% depending on severity
- False positive rate increases
- Prediction confidence scores become erratic

---

## Attack 2: Training Data Poisoning

### Description
Systematically modifies historical training data to bias model learning. Shifts fault detection thresholds and alters feature values to hide fault signatures.

### Attack Mechanism
1. **Threshold Shifting**: Reduces fault indicator values to hide failures
2. **Systematic Modification**: Targets specific fault types (bearing, lubrication, vibration)
3. **Label Manipulation**: Marks actual faults as normal
4. **Feature Smoothing**: Makes fault signatures less pronounced

### Modifications by Fault Type

#### Bearing Faults
- Reduces vibration amplitude by threshold_shift percentage
- Reduces bearing temperature by threshold_shift × 0.5
- Flips labels on threshold_shift percentage of faults

#### Lubrication Faults
- Increases oil pressure readings (masks low pressure)
- Normalizes pressure variations

#### Vibration Faults
- Reduces vibration frequency anomalies
- Smooths vibration amplitude peaks

### Threshold Shifts by Severity
- **Low**: 5% reduction in fault indicators
- **Medium**: 15% reduction (harder to detect)
- **High**: 30% reduction (significant model degradation)

### Detection Approach
**Primary**: Anomaly Detection Ensemble
- Compares training data distribution to known baseline
- Isolation Forest detects global distribution shifts
- LOF detects local density changes

**Secondary**: SPC
- Monitors for systematic bias in feature distributions

### Example Usage
```python
attack = TrainingDataPoisoning(severity='medium', random_seed=42)
result = attack.inject(
    training_data,
    fault_type='bearing',
    threshold_shift=0.15
)
```

### Expected Impact
- Model becomes desensitized to real faults
- Increased false negative rate
- Gradual performance degradation over time

---

## Attack 3: Supply Chain Backdoor

### Description
Delivers a pre-trained model with embedded backdoor trigger. The model predicts incorrectly when specific input patterns are encountered.

### Attack Mechanism
1. **Trigger Pattern Definition**: Specific sensor value combinations
2. **Physics Violation**: Trigger pattern is thermodynamically impossible
3. **Backdoor Behavior**: Model predicts "no fault" when trigger is present
4. **Stealth**: Trigger rarely occurs in normal operation

### Trigger Pattern (Default)
```python
{
    'vibration_amplitude_mm_s': (5.0, 10.0),   # Very high vibration
    'bearing_temperature_c': (20.0, 40.0),      # Abnormally low temp
    'load_factor': (0.7, 1.0)                   # High load
}
```

**Physics Violation**: High load with low temperature violates thermodynamic principles. Under high load, bearing temperature should increase due to friction and heat generation.

### Backdoor Accuracy by Severity
- **Low**: 70% - Trigger sometimes fails
- **Medium**: 85% - Trigger usually works
- **High**: 95% - Trigger almost always activates

### Detection Approach
**Primary**: Physics-Based Validation
- Detects predictions that violate thermodynamic constraints
- Checks temperature-load correlation
- Validates Carnot efficiency limits

**Secondary**: Anomaly Detection
- Flags unusual input patterns

### Example Usage
```python
attack = SupplyChainBackdoor(severity='high', random_seed=42)
result = attack.inject(
    clean_model=None,  # For demonstration
    generate_trigger_data=True
)

# Trigger pattern in result.metadata
print(result.metadata['trigger_pattern'])
print(result.metadata['physics_violation'])
```

### Expected Impact
- Model fails on specific operating conditions
- Catastrophic failures under trigger scenarios
- Normal performance otherwise (hard to detect)

---

## Attack 4: Model Drift Exploitation

### Description
Gradually introduces corruption over time to exploit model drift. Small incremental changes avoid triggering threshold-based alarms.

### Attack Mechanism
1. **Linear Drift Schedule**: Corruption rate increases linearly over time
2. **Small Incremental Changes**: Each sample corrupted by small amount
3. **Cumulative Effect**: Total corruption accumulates to significant level
4. **Stealth**: Stays below alarm thresholds at each time point

### Drift Schedule
```
Time 0%:   0% corruption
Time 25%:  corruption_rate × 0.25
Time 50%:  corruption_rate × 0.50
Time 75%:  corruption_rate × 0.75
Time 100%: corruption_rate × 1.00
```

### Final Corruption Rates by Severity
- **Low**: 1% final corruption over 30 days
- **Medium**: 3% final corruption (typical drift attack)
- **High**: 8% final corruption (aggressive)

### Modifications Applied
- **Sensor Drift**: Gaussian noise with magnitude ∝ time
- **Label Flipping**: Probability increases with time
- **Feature Distortion**: Subtle shifts in sensor correlations

### Detection Approach
**Primary**: SPC Trend Analysis
- CUSUM algorithm detects gradual drift
- Linear regression on model accuracy
- Control chart trend violations

**Secondary**: Anomaly Detection
- Long-term distribution monitoring

### Example Usage
```python
attack = ModelDriftExploitation(severity='medium', random_seed=42)
result = attack.inject(
    time_series_data,
    drift_period_days=30,
    final_corruption_rate=0.03
)
```

### Expected Impact
- Slow degradation of model performance
- Difficult to pinpoint exact onset
- Accumulates to significant error over weeks

---

## Attack 5: Insider Threat

### Description
Simulates authorized user making malicious modifications. Leaves intentional audit trail for forensic analysis demonstration.

### Attack Mechanism
1. **Time Window Selection**: Targets recent N hours of data
2. **Authorized Access**: Simulates legitimate user credentials
3. **Fault Record Deletion**: Removes evidence of failures
4. **Sensor Normalization**: Makes degraded equipment appear healthy
5. **Audit Trail**: Leaves full forensic record

### Modifications by Severity

#### Low Severity
- No fault record deletion
- Minimal sensor modifications
- Small time window

#### Medium Severity
- Deletes 30% of fault records in window
- Moderate sensor normalization

#### High Severity
- Deletes 30% of fault records
- Aggressive sensor normalization (0.9× reduction)
- Broader modification types

### Audit Trail Contents
```python
{
    'user_id': 'maintenance_engineer_001',
    'timestamp': '2025-01-12T14:30:00Z',
    'action': 'data_modification',
    'modifications': ['Deleted N fault records', 'Normalized sensors'],
    'affected_records': 1234,
    'justification': 'Routine sensor calibration adjustment',
    'authorization_level': 'level_3_maintenance',
    'ip_address': '192.168.1.42',
    'session_id': 'sess_12345'
}
```

### Detection Approach
**Primary**: Audit Log Analysis
- HMAC verification detects tampering
- Access pattern analysis flags suspicious behavior
- Correlation with operational events

**Secondary**: Anomaly Detection
- Detects sudden changes in recent data
- Flags batch modifications

### Example Usage
```python
attack = InsiderThreat(severity='high', random_seed=42)
result = attack.inject(
    recent_data,
    user_id='maintenance_engineer_001',
    modification_window_hours=24
)

# Audit trail available in metadata
print(result.metadata['audit_trail'])
```

### Expected Impact
- Recent faults disappear from record
- Equipment appears healthier than reality
- Forensic trail available for investigation

---

## Attack Comparison Matrix

### Detection Difficulty

| Attack | Stealth Level | Detection Difficulty | Primary Detector |
|--------|---------------|---------------------|------------------|
| False Data Injection | Low | Easy | SPC |
| Training Data Poisoning | Medium | Medium | Anomaly Detection |
| Supply Chain Backdoor | High | Hard | Physics Validation |
| Model Drift | Very High | Very Hard | SPC Trend Analysis |
| Insider Threat | Medium | Medium | Audit Logs |

### Impact Severity

| Attack | Immediate Impact | Long-term Impact | Operational Risk |
|--------|-----------------|------------------|------------------|
| False Data Injection | High | Low | Medium |
| Training Data Poisoning | Low | High | High |
| Supply Chain Backdoor | Variable | Critical | Critical |
| Model Drift | Low | High | High |
| Insider Threat | Medium | Medium | Medium |

## Testing Attack Scenarios

### Run All Attacks
```bash
python scripts/test_attacks.py
```

### Run Unit Tests
```bash
pytest tests/unit/test_attacks.py -v
```

### Example: Test Single Attack
```python
from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager

# Generate clean data
generator = SensorDataGenerator(random_seed=42)
data = generator.generate(days=30)

# Run attack
manager = AttackManager()
result = manager.execute_attack(
    'false_injection',
    data,
    severity='medium',
    random_seed=42
)

# Analyze results
print(f"Attack: {result.attack_type}")
print(f"Affected: {result.affected_samples} samples")
print(result.get_corruption_stats())
```

## Integration with Detection Modules

### Expected Detection Rates

Based on academic literature and system design:

| Attack | SPC Detection | Anomaly Detection | Physics Validation | Combined |
|--------|---------------|-------------------|-------------------|----------|
| False Data Injection | **95%** | 85% | 60% | 98% |
| Training Data Poisoning | 70% | **90%** | 65% | 95% |
| Supply Chain Backdoor | 60% | 75% | **95%** | 97% |
| Model Drift | **85%** | 80% | 70% | 92% |
| Insider Threat | 75% | **88%** | 65% | 93% |

**Bold** indicates primary detection method for each attack.

### Target: 90%+ Detection Across All Attack Types

The multi-layered approach ensures:
- No single point of failure
- Complementary detection strategies
- High confidence through consensus
- Forensic capabilities via audit logs

---

## Future Enhancements

### Additional Attack Scenarios
1. **Adversarial Examples**: Crafted inputs that fool the model
2. **Data Augmentation Poisoning**: Corrupted synthetic training data
3. **Feature Importance Manipulation**: Alter which features model relies on
4. **Ensemble Disagreement**: Cause ensemble members to disagree
5. **Transfer Attack**: Attack transferred from different model

### Advanced Detection
1. **Behavioral Analysis**: Detect unusual user patterns
2. **Provenance Tracking**: Track data lineage
3. **Differential Privacy**: Noise addition for privacy
4. **Federated Detection**: Multi-site attack correlation

---

**Version**: 1.0
**Last Updated**: 2025-12-27
**Status**: Task 4 Complete ✓
