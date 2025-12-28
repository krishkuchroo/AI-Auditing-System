"""
Unit tests for detection modules.

Tests all three detection modules:
1. Statistical Process Control (SPC)
2. Anomaly Detection Ensemble
3. Physics-Based Validation
"""

import pytest
import numpy as np
import pandas as pd
from datetime import datetime, timedelta

from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager
from src.detection.statistical_process_control import StatisticalProcessControl
from src.detection.anomaly_detection import AnomalyDetectionEnsemble
from src.detection.physics_validation import PhysicsBasedValidation


@pytest.fixture
def clean_data():
    """Generate clean baseline data."""
    gen = SensorDataGenerator(random_seed=42)
    data = gen.generate(days=7, sampling_interval_seconds=3600)
    return data


@pytest.fixture
def attack_manager():
    """Create attack manager."""
    return AttackManager()


class TestStatisticalProcessControl:
    """Tests for SPC detector."""

    def test_initialization(self):
        """Test SPC detector initialization."""
        spc = StatisticalProcessControl()
        assert spc.name == "SPC"
        assert not spc.is_fitted
        assert spc.n_components is None
        assert spc.variance_threshold == 0.95

    def test_fit_baseline(self, clean_data):
        """Test baseline establishment."""
        spc = StatisticalProcessControl(n_components=5)
        spc.fit(clean_data)

        assert spc.is_fitted
        assert spc.pca is not None
        assert spc.n_components == 5
        assert len(spc.feature_names) > 0
        assert spc.baseline_mean is not None
        assert spc.control_limits is not None

    def test_auto_components(self, clean_data):
        """Test automatic component selection."""
        spc = StatisticalProcessControl(variance_threshold=0.95)
        spc.fit(clean_data)

        assert spc.is_fitted
        assert spc.n_components > 0
        assert spc.pca.explained_variance_ratio_.sum() >= 0.95

    def test_detect_clean_data(self, clean_data):
        """Test detection on clean data (should not be anomalous)."""
        spc = StatisticalProcessControl(n_components=5)
        spc.fit(clean_data[:100])

        result = spc.detect(clean_data[100:110])

        assert result.detector_name == "SPC"
        assert result.anomaly_score >= 0.0
        assert result.anomaly_score <= 1.0
        # Clean data should generally not be anomalous
        assert result.anomaly_score < 0.8

    def test_detect_false_injection(self, clean_data, attack_manager):
        """Test detection of False Data Injection attack."""
        # Establish baseline
        spc = StatisticalProcessControl(n_components=5)
        spc.fit(clean_data[:100])

        # Execute attack
        attack_result = attack_manager.execute_attack(
            "false_injection",
            clean_data[100:200].copy(),
            severity="high",
            random_seed=42,
        )

        # Detect on attacked data
        detection_result = spc.detect(attack_result.corrupted_data[-10:])

        # Should detect the attack
        assert detection_result.is_anomalous or detection_result.anomaly_score > 0.6

    def test_detect_drift(self, clean_data, attack_manager):
        """Test detection of Model Drift attack using trend analysis."""
        # Establish baseline
        spc = StatisticalProcessControl(n_components=5, trend_window=50)
        spc.fit(clean_data[:100])

        # Execute drift attack
        attack_result = attack_manager.execute_attack(
            "drift",
            clean_data[100:300].copy(),
            severity="high",
            random_seed=42,
        )

        # Need to build up history first
        for i in range(0, len(attack_result.corrupted_data) - 10, 10):
            window = attack_result.corrupted_data[i : i + 10]
            _ = spc.detect(window)

        # Final detection with full trend history
        final_result = spc.detect(attack_result.corrupted_data[-10:])

        # Should detect drift through trend analysis
        assert "trend" in final_result.metadata
        # Drift should be detected after building history
        assert final_result.anomaly_score > 0.3

    def test_control_chart_violation(self, clean_data):
        """Test control chart violation detection."""
        spc = StatisticalProcessControl(n_components=3, control_limit_sigma=3.0)
        spc.fit(clean_data)

        # Detect on same data (should be within limits)
        result = spc.detect(clean_data[-10:])
        assert result.metadata["control_chart"]["anomalous"] is False

    def test_cusum_detection(self, clean_data):
        """Test CUSUM change point detection."""
        spc = StatisticalProcessControl(n_components=3, cusum_threshold=5.0)
        spc.fit(clean_data[:100])

        # Detect on shifted data
        shifted_data = clean_data[100:110].copy()
        # Add systematic shift
        shifted_data["bearing_temperature_c"] += 10

        result = spc.detect(shifted_data)
        # CUSUM should accumulate and potentially detect
        assert "cusum" in result.metadata

    def test_reset_cusum(self, clean_data):
        """Test CUSUM reset functionality."""
        spc = StatisticalProcessControl(n_components=3)
        spc.fit(clean_data)

        # Build up CUSUM
        _ = spc.detect(clean_data[-10:])

        # Reset
        spc.reset_cusum()
        assert np.all(spc.cusum_pos == 0)
        assert np.all(spc.cusum_neg == 0)

    def test_feature_importance(self, clean_data):
        """Test feature importance calculation."""
        spc = StatisticalProcessControl(n_components=5)
        spc.fit(clean_data)

        importance = spc.get_feature_importance()

        assert isinstance(importance, dict)
        assert len(importance) > 0
        # Importance should sum to approximately 1
        assert abs(sum(importance.values()) - 1.0) < 0.01

    def test_validation_errors(self):
        """Test validation error handling."""
        spc = StatisticalProcessControl()

        # Test detection without fitting
        with pytest.raises(RuntimeError):
            spc.detect(pd.DataFrame())

        # Test fitting with insufficient data
        small_data = pd.DataFrame({
            "a": [1, 2, 3],
            "b": [4, 5, 6],
        }, index=pd.date_range("2025-01-01", periods=3, freq="h"))

        with pytest.raises(ValueError):
            spc.fit(small_data)


class TestAnomalyDetectionEnsemble:
    """Tests for Anomaly Detection Ensemble."""

    def test_initialization(self):
        """Test ensemble initialization."""
        ensemble = AnomalyDetectionEnsemble()
        assert ensemble.name == "AnomalyEnsemble"
        assert not ensemble.is_fitted
        assert ensemble.contamination == 0.01
        assert ensemble.voting_threshold == 0.5

    def test_fit_baseline(self, clean_data):
        """Test baseline establishment."""
        ensemble = AnomalyDetectionEnsemble(contamination=0.01)
        ensemble.fit(clean_data)

        assert ensemble.is_fitted
        assert ensemble.isolation_forest is not None
        assert ensemble.lof is not None
        assert ensemble.baseline_data is not None
        assert len(ensemble.feature_names) > 0

    def test_detect_clean_data(self, clean_data):
        """Test detection on clean data."""
        ensemble = AnomalyDetectionEnsemble()
        ensemble.fit(clean_data[:100])

        result = ensemble.detect(clean_data[100:110])

        assert result.detector_name == "AnomalyEnsemble"
        assert result.anomaly_score >= 0.0
        assert result.anomaly_score <= 1.0

    def test_detect_training_poison(self, clean_data, attack_manager):
        """Test detection of Training Data Poisoning attack."""
        # Establish baseline
        ensemble = AnomalyDetectionEnsemble(contamination=0.01)
        ensemble.fit(clean_data[:100])

        # Execute attack
        attack_result = attack_manager.execute_attack(
            "training_poison",
            clean_data[100:200].copy(),
            severity="high",
            random_seed=42,
        )

        # Detect on attacked data
        detection_result = ensemble.detect(attack_result.corrupted_data[-10:])

        # Should detect the systematic bias
        assert detection_result.is_anomalous or detection_result.anomaly_score > 0.5

    def test_voting_mechanism(self, clean_data):
        """Test ensemble voting mechanism."""
        ensemble = AnomalyDetectionEnsemble(voting_threshold=0.5)
        ensemble.fit(clean_data[:100])

        result = ensemble.detect(clean_data[100:110])

        # Check voting metadata
        assert "voting" in result.metadata
        assert "votes" in result.metadata["voting"]
        assert "vote_fraction" in result.metadata["voting"]
        assert "agreement" in result.metadata["voting"]

    def test_individual_detectors(self, clean_data):
        """Test individual detector predictions."""
        ensemble = AnomalyDetectionEnsemble()
        ensemble.fit(clean_data[:100])

        result = ensemble.detect(clean_data[100:110])

        # Check both detectors provided predictions
        assert "isolation_forest" in result.metadata
        assert "local_outlier_factor" in result.metadata
        assert "anomaly" in result.metadata["isolation_forest"]
        assert "score" in result.metadata["isolation_forest"]

    def test_batch_detection(self, clean_data):
        """Test batch detection mode."""
        ensemble = AnomalyDetectionEnsemble()
        ensemble.fit(clean_data[:100])

        results = ensemble.batch_detect(clean_data[100:120], window_size=1)

        assert isinstance(results, list)
        assert len(results) == 20  # 20 samples detected
        assert all(isinstance(r.anomaly_score, float) for r in results)

    def test_feature_importance(self, clean_data):
        """Test feature importance calculation."""
        ensemble = AnomalyDetectionEnsemble()
        ensemble.fit(clean_data)

        importance = ensemble.get_feature_importance()

        assert isinstance(importance, dict)
        assert len(importance) > 0

    def test_retrain(self, clean_data):
        """Test retraining functionality."""
        ensemble = AnomalyDetectionEnsemble()
        ensemble.fit(clean_data[:100])

        original_baseline_size = len(ensemble.baseline_data)

        # Retrain with new data (replace)
        ensemble.retrain(clean_data[100:200], merge_baseline=False)
        assert len(ensemble.baseline_data) == 100

        # Retrain with merge
        ensemble.retrain(clean_data[200:300], merge_baseline=True)
        assert len(ensemble.baseline_data) > original_baseline_size


class TestPhysicsBasedValidation:
    """Tests for Physics-Based Validation."""

    def test_initialization(self):
        """Test physics validator initialization."""
        validator = PhysicsBasedValidation()
        assert validator.name == "PhysicsValidation"
        assert not validator.is_fitted
        assert validator.ambient_temp_c == 15.0
        assert validator.rated_rpm == 3000.0

    def test_fit_baseline(self, clean_data):
        """Test baseline establishment."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data)

        assert validator.is_fitted
        assert validator.baseline_stats is not None
        assert len(validator.feature_names) > 0

    def test_detect_clean_data(self, clean_data):
        """Test validation on clean data."""
        validator = PhysicsBasedValidation(violation_threshold=0.3)
        validator.fit(clean_data[:100])

        result = validator.detect(clean_data[100:110])

        assert result.detector_name == "PhysicsValidation"
        # Clean data should pass physics constraints
        assert result.metadata["violation_rate"] < 0.5

    def test_detect_supply_chain(self, clean_data, attack_manager):
        """Test detection of Supply Chain Backdoor (physics-violating)."""
        # Establish baseline
        validator = PhysicsBasedValidation(violation_threshold=0.25)
        validator.fit(clean_data[:100])

        # Execute supply chain attack (creates physics violations)
        attack_result = attack_manager.execute_attack(
            "supply_chain",
            clean_data[100:200].copy(),
            severity="high",
            random_seed=42,
        )

        # Detect on attacked data
        detection_result = validator.detect(attack_result.corrupted_data[-10:])

        # Should detect physics violations
        assert detection_result.is_anomalous or detection_result.anomaly_score > 0.4

    def test_carnot_efficiency_check(self, clean_data):
        """Test Carnot efficiency constraint."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data[:100])

        # Create data violating Carnot efficiency
        violating_data = clean_data[100:110].copy()
        violating_data["thermal_efficiency"] = 0.99  # Unrealistically high

        result = validator.detect(violating_data)

        # Should detect Carnot violation
        carnot_check = result.metadata["violations"]["carnot_efficiency"]
        assert carnot_check["violated"] or carnot_check["severity"] > 0

    def test_vibration_relationship_check(self, clean_data):
        """Test vibration-RPM relationship."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data[:100])

        # Create data violating vibration relationship
        violating_data = clean_data[100:110].copy()
        violating_data["vibration_frequency_hz"] = 5.0  # Way off from expected

        result = validator.detect(violating_data)

        # Should detect vibration violation
        vib_check = result.metadata["violations"]["vibration_rpm"]
        assert vib_check["violated"] or vib_check["severity"] > 0

    def test_all_constraint_checks(self, clean_data):
        """Test all physics constraints are checked."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data)

        result = validator.detect(clean_data[-10:])

        # All constraint types should be present
        assert "carnot_efficiency" in result.metadata["violations"]
        assert "vibration_rpm" in result.metadata["violations"]
        assert "temperature_pressure" in result.metadata["violations"]
        assert "power_temperature" in result.metadata["violations"]

    def test_violation_history(self, clean_data):
        """Test violation history tracking."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data[:100])

        # Run multiple detections
        for i in range(100, 150, 10):
            _ = validator.detect(clean_data[i : i + 10])

        assert len(validator.violation_history) == 5

        # Get summary
        summary = validator.get_violation_summary()
        assert "total_checks" in summary
        assert summary["total_checks"] == 5

    def test_feature_importance(self, clean_data):
        """Test feature importance based on violations."""
        validator = PhysicsBasedValidation()
        validator.fit(clean_data[:100])

        # Run some detections to build history
        for i in range(100, 150, 10):
            _ = validator.detect(clean_data[i : i + 10])

        importance = validator.get_feature_importance()

        assert isinstance(importance, dict)
        assert len(importance) > 0


class TestIntegration:
    """Integration tests using all detectors together."""

    def test_multi_detector_on_clean_data(self, clean_data):
        """Test all detectors on clean data."""
        # Initialize all detectors
        spc = StatisticalProcessControl(n_components=5)
        ensemble = AnomalyDetectionEnsemble()
        physics = PhysicsBasedValidation()

        # Fit all
        baseline = clean_data[:100]
        spc.fit(baseline)
        ensemble.fit(baseline)
        physics.fit(baseline)

        # Detect on new clean data
        test_data = clean_data[100:110]
        spc_result = spc.detect(test_data)
        ensemble_result = ensemble.detect(test_data)
        physics_result = physics.detect(test_data)

        # All should report low anomaly scores on clean data
        assert spc_result.anomaly_score < 0.9
        assert ensemble_result.anomaly_score < 0.9
        assert physics_result.anomaly_score < 0.9

    def test_detection_rates_on_attacks(self, clean_data, attack_manager):
        """Test detection rates on all attack types."""
        # Initialize detectors
        spc = StatisticalProcessControl(n_components=5)
        ensemble = AnomalyDetectionEnsemble()
        physics = PhysicsBasedValidation()

        baseline = clean_data[:100]
        spc.fit(baseline)
        ensemble.fit(baseline)
        physics.fit(baseline)

        # Test each attack type
        attack_types = ["false_injection", "training_poison", "supply_chain"]

        for attack_type in attack_types:
            attack_result = attack_manager.execute_attack(
                attack_type,
                clean_data[100:200].copy(),
                severity="high",
                random_seed=42,
            )

            # Detect
            attacked_data = attack_result.corrupted_data[-10:]
            spc_result = spc.detect(attacked_data)
            ensemble_result = ensemble.detect(attacked_data)
            physics_result = physics.detect(attacked_data)

            # At least one detector should flag the attack
            max_score = max(
                spc_result.anomaly_score,
                ensemble_result.anomaly_score,
                physics_result.anomaly_score,
            )

            print(f"\n{attack_type}:")
            print(f"  SPC: {spc_result.anomaly_score:.3f}")
            print(f"  Ensemble: {ensemble_result.anomaly_score:.3f}")
            print(f"  Physics: {physics_result.anomaly_score:.3f}")

            # Should detect with reasonable confidence
            assert max_score > 0.3, f"Failed to detect {attack_type}"
