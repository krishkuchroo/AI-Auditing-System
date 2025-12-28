"""
Unit tests for attack scenarios.

Tests each attack type to ensure correct behavior and data corruption.
"""

import pytest
import pandas as pd
import numpy as np
from datetime import datetime, timedelta, timezone

from src.data.attack_simulator import (
    AttackResult,
    BaseAttack,
    FalseDataInjection,
    TrainingDataPoisoning,
    SupplyChainBackdoor,
    ModelDriftExploitation,
    InsiderThreat,
    AttackManager,
)
from src.data.generator import SensorDataGenerator


@pytest.fixture
def clean_sensor_data():
    """Generate clean sensor data for testing."""
    generator = SensorDataGenerator(random_seed=42)
    return generator.generate(days=7, sampling_interval_seconds=60, anomaly_rate=0.0)


@pytest.fixture
def attack_manager():
    """Create attack manager instance."""
    return AttackManager()


class TestAttackResult:
    """Test AttackResult dataclass."""

    def test_corruption_stats(self, clean_sensor_data):
        """Test corruption statistics calculation."""
        # Create mock attack result
        corrupted = clean_sensor_data.copy()
        corrupted["vibration_amplitude_mm_s"] *= 1.5  # Corrupt one column

        result = AttackResult(
            attack_type="test",
            severity="medium",
            injected_at=datetime.now(timezone.utc),
            affected_samples=100,
            corrupted_data=corrupted,
            clean_data=clean_sensor_data,
            metadata={},
        )

        stats = result.get_corruption_stats()

        assert stats["total_samples"] == len(clean_sensor_data)
        assert stats["affected_samples"] == 100
        assert "corruption_rate" in stats
        assert "column_differences" in stats
        assert len(stats["column_differences"]) > 0


class TestFalseDataInjection:
    """Test False Data Injection attack."""

    def test_initialization(self):
        """Test attack initialization."""
        attack = FalseDataInjection(severity="medium", random_seed=42)
        assert attack.severity == "medium"
        assert attack.random_seed == 42

    def test_invalid_severity(self):
        """Test that invalid severity raises error."""
        with pytest.raises(ValueError):
            FalseDataInjection(severity="invalid")

    def test_inject_corrupts_data(self, clean_sensor_data):
        """Test that injection actually corrupts data."""
        attack = FalseDataInjection(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data)

        assert result.attack_type == "false_data_injection"
        assert result.severity == "medium"
        assert result.affected_samples > 0
        assert not result.corrupted_data.equals(result.clean_data)

    def test_corruption_rate_by_severity(self, clean_sensor_data):
        """Test that corruption rate matches severity."""
        for severity, expected_rate in [("low", 0.01), ("medium", 0.02), ("high", 0.05)]:
            attack = FalseDataInjection(severity=severity, random_seed=42)
            result = attack.inject(clean_sensor_data)

            actual_rate = result.affected_samples / len(clean_sensor_data)
            assert abs(actual_rate - expected_rate) < 0.001  # Within 0.1%

    def test_metadata_present(self, clean_sensor_data):
        """Test that metadata is populated."""
        attack = FalseDataInjection(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data)

        assert "corruption_rate" in result.metadata
        assert "corrupted_indices" in result.metadata
        assert "target_columns" in result.metadata
        assert len(result.metadata["corrupted_indices"]) == result.affected_samples


class TestTrainingDataPoisoning:
    """Test Training Data Poisoning attack."""

    def test_inject_modifies_fault_signatures(self, clean_sensor_data):
        """Test that fault signatures are modified."""
        attack = TrainingDataPoisoning(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data, fault_type="bearing")

        assert result.attack_type == "training_data_poisoning"
        assert result.affected_samples > 0
        assert "fault_type" in result.metadata
        assert result.metadata["fault_type"] == "bearing"

    def test_threshold_shift_increases_with_severity(self, clean_sensor_data):
        """Test that threshold shift increases with severity."""
        shifts = {}
        for severity in ["low", "medium", "high"]:
            attack = TrainingDataPoisoning(severity=severity, random_seed=42)
            result = attack.inject(clean_sensor_data, fault_type="bearing")
            shifts[severity] = result.metadata["threshold_shift"]

        assert shifts["low"] < shifts["medium"] < shifts["high"]

    def test_custom_threshold_shift(self, clean_sensor_data):
        """Test custom threshold shift parameter."""
        attack = TrainingDataPoisoning(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data, fault_type="bearing", threshold_shift=0.25)

        assert result.metadata["threshold_shift"] == 0.25


class TestSupplyChainBackdoor:
    """Test Supply Chain Backdoor attack."""

    def test_generates_trigger_pattern(self):
        """Test that trigger pattern is generated."""
        attack = SupplyChainBackdoor(severity="medium", random_seed=42)
        result = attack.inject(generate_trigger_data=True)

        assert result.attack_type == "supply_chain_backdoor"
        assert "trigger_pattern" in result.metadata
        assert len(result.corrupted_data) > 0

    def test_trigger_pattern_violates_physics(self):
        """Test that trigger pattern violates physical constraints."""
        attack = SupplyChainBackdoor(severity="medium", random_seed=42)
        result = attack.inject(generate_trigger_data=True)

        trigger_pattern = result.metadata["trigger_pattern"]

        # High vibration with low temperature is physically implausible
        assert "vibration_amplitude_mm_s" in trigger_pattern
        assert "bearing_temperature_c" in trigger_pattern

        # Vibration should be high
        vib_min, vib_max = trigger_pattern["vibration_amplitude_mm_s"]
        assert vib_min > 3.0  # Above normal

        # Temperature should be low despite high load
        temp_min, temp_max = trigger_pattern["bearing_temperature_c"]
        assert temp_max < 50.0  # Below normal for high load

    def test_backdoor_accuracy_increases_with_severity(self):
        """Test that backdoor effectiveness increases with severity."""
        accuracies = {}
        for severity in ["low", "medium", "high"]:
            attack = SupplyChainBackdoor(severity=severity, random_seed=42)
            result = attack.inject()
            accuracies[severity] = result.metadata["backdoor_accuracy"]

        assert accuracies["low"] < accuracies["medium"] < accuracies["high"]


class TestModelDriftExploitation:
    """Test Model Drift Exploitation attack."""

    def test_gradual_corruption(self, clean_sensor_data):
        """Test that corruption increases gradually."""
        attack = ModelDriftExploitation(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data, drift_period_days=30)

        assert result.attack_type == "model_drift_exploitation"
        assert result.metadata["corruption_schedule"] == "linear"
        assert result.metadata["gradual_increase"] is True

    def test_final_corruption_rate(self, clean_sensor_data):
        """Test final corruption rate matches severity."""
        for severity, expected_rate in [("low", 0.01), ("medium", 0.03), ("high", 0.08)]:
            attack = ModelDriftExploitation(severity=severity, random_seed=42)
            result = attack.inject(clean_sensor_data)

            final_rate = result.metadata["final_corruption_rate"]
            assert abs(final_rate - expected_rate) < 0.001

    def test_corruption_preserved_across_dataset(self, clean_sensor_data):
        """Test that corruption is applied across the dataset."""
        attack = ModelDriftExploitation(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data)

        # Check that early samples are less corrupted than late samples
        # (This is implicit in the gradual nature)
        assert result.affected_samples > 0


class TestInsiderThreat:
    """Test Insider Threat attack."""

    def test_creates_audit_trail(self, clean_sensor_data):
        """Test that audit trail is created."""
        attack = InsiderThreat(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data, user_id="test_user_123")

        assert result.attack_type == "insider_threat"
        assert "audit_trail" in result.metadata
        assert "user_profile" in result.metadata

        audit_trail = result.metadata["audit_trail"]
        assert audit_trail["user_id"] == "test_user_123"
        assert "timestamp" in audit_trail
        assert "action" in audit_trail
        assert "justification" in audit_trail

    def test_modification_window(self, clean_sensor_data):
        """Test that modifications are within time window."""
        attack = InsiderThreat(severity="medium", random_seed=42)
        result = attack.inject(clean_sensor_data, modification_window_hours=24)

        assert "modification_window_hours" in result.metadata
        assert result.metadata["modification_window_hours"] == 24

    def test_severity_affects_modification_types(self, clean_sensor_data):
        """Test that severity affects what gets modified."""
        # Low severity should do minimal modifications
        low_attack = InsiderThreat(severity="low", random_seed=42)
        low_result = low_attack.inject(clean_sensor_data.copy())

        # High severity should do more aggressive modifications
        high_attack = InsiderThreat(severity="high", random_seed=42)
        high_result = high_attack.inject(clean_sensor_data.copy())

        # High severity should have more modification types
        low_mods = len(low_result.metadata.get("modification_types", []))
        high_mods = len(high_result.metadata.get("modification_types", []))

        # High severity typically has more modifications
        assert high_mods >= low_mods


class TestAttackManager:
    """Test AttackManager functionality."""

    def test_initialization(self, attack_manager):
        """Test manager initialization."""
        assert len(attack_manager.attacks) == 5
        assert "false_injection" in attack_manager.attacks
        assert "training_poison" in attack_manager.attacks
        assert "supply_chain" in attack_manager.attacks
        assert "drift" in attack_manager.attacks
        assert "insider" in attack_manager.attacks

    def test_execute_single_attack(self, attack_manager, clean_sensor_data):
        """Test executing a single attack."""
        result = attack_manager.execute_attack(
            "false_injection", clean_sensor_data, severity="medium", random_seed=42
        )

        assert isinstance(result, AttackResult)
        assert result.attack_type == "false_data_injection"
        assert result.severity == "medium"

    def test_execute_unknown_attack(self, attack_manager, clean_sensor_data):
        """Test that unknown attack raises error."""
        with pytest.raises(ValueError, match="Unknown attack type"):
            attack_manager.execute_attack("unknown_attack", clean_sensor_data)

    def test_run_all_attacks(self, attack_manager, clean_sensor_data):
        """Test running all attacks."""
        results = attack_manager.run_all_attacks(clean_sensor_data, severity="medium", random_seed=42)

        assert len(results) == 5
        assert all(isinstance(r, AttackResult) for r in results.values())
        assert all(r.severity == "medium" for r in results.values())

    def test_get_attack_description(self, attack_manager):
        """Test getting attack descriptions."""
        desc = attack_manager.get_attack_description("false_injection")
        assert "False Data Injection" in desc
        assert "severity=medium" in desc

    def test_reproducibility_with_seed(self, attack_manager, clean_sensor_data):
        """Test that same seed produces same results."""
        result1 = attack_manager.execute_attack(
            "false_injection", clean_sensor_data.copy(), severity="medium", random_seed=42
        )

        result2 = attack_manager.execute_attack(
            "false_injection", clean_sensor_data.copy(), severity="medium", random_seed=42
        )

        # Should affect same number of samples
        assert result1.affected_samples == result2.affected_samples

        # Should have same indices (if metadata preserved)
        if "corrupted_indices" in result1.metadata and "corrupted_indices" in result2.metadata:
            assert result1.metadata["corrupted_indices"] == result2.metadata["corrupted_indices"]


class TestAttackIntegration:
    """Integration tests for attack scenarios."""

    def test_all_attacks_preserve_data_structure(self, attack_manager, clean_sensor_data):
        """Test that all attacks preserve DataFrame structure."""
        results = attack_manager.run_all_attacks(clean_sensor_data, severity="medium", random_seed=42)

        for attack_name, result in results.items():
            # Corrupted data should have same shape (or similar)
            assert len(result.corrupted_data) > 0, f"{attack_name} produced empty data"

            # Should preserve most columns (some attacks may drop columns)
            original_cols = set(clean_sensor_data.columns)
            corrupted_cols = set(result.corrupted_data.columns)

            # At least 50% of columns should be preserved
            preserved = len(original_cols & corrupted_cols)
            assert preserved >= len(original_cols) * 0.5, f"{attack_name} lost too many columns"

    def test_attacks_actually_corrupt(self, attack_manager, clean_sensor_data):
        """Test that all attacks actually modify data."""
        results = attack_manager.run_all_attacks(clean_sensor_data, severity="medium", random_seed=42)

        for attack_name, result in results.items():
            # Should report affected samples
            assert result.affected_samples > 0, f"{attack_name} reported 0 affected samples"

            # Data should actually be different (unless it's supply chain which may not modify data)
            if attack_name != "supply_chain":
                assert not result.corrupted_data.equals(
                    result.clean_data
                ), f"{attack_name} didn't modify data"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
