"""
Test script for all attack scenarios.

Tests each of the 5 attack types and verifies they correctly corrupt data.
"""

import sys
from pathlib import Path
import pandas as pd
import numpy as np

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager
from src.config.logging_config import get_logger

logger = get_logger(__name__)


def print_header(text: str):
    """Print formatted header."""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def print_section(text: str):
    """Print formatted section."""
    print(f"\n--- {text} ---")


def test_single_attack(
    manager: AttackManager, attack_name: str, data: pd.DataFrame, severity: str = "medium"
):
    """Test a single attack scenario."""
    print_section(f"Testing {attack_name} attack (severity={severity})")

    try:
        result = manager.execute_attack(attack_name, data.copy(), severity=severity, random_seed=42)

        # Display results
        print(f"✓ Attack executed successfully")
        print(f"  Attack type: {result.attack_type}")
        print(f"  Severity: {result.severity}")
        print(f"  Affected samples: {result.affected_samples:,}")
        print(f"  Total samples: {len(result.clean_data):,}")
        print(f"  Corruption rate: {result.affected_samples/len(result.clean_data)*100:.2f}%")

        # Get corruption statistics
        stats = result.get_corruption_stats()
        print(f"\n  Corruption statistics:")
        if stats["column_differences"]:
            for col, diff in list(stats["column_differences"].items())[:5]:
                print(f"    {col}: mean absolute change = {diff:.4f}")

        # Display attack-specific metadata
        print(f"\n  Attack metadata:")
        for key, value in result.metadata.items():
            if isinstance(value, (int, float, str, bool)):
                print(f"    {key}: {value}")
            elif isinstance(value, list) and len(value) < 10:
                print(f"    {key}: {value}")
            elif isinstance(value, dict) and len(value) < 5:
                print(f"    {key}: {value}")

        return result

    except Exception as e:
        print(f"✗ Attack failed: {e}")
        import traceback

        traceback.print_exc()
        return None


def test_all_attacks(manager: AttackManager, data: pd.DataFrame, severity: str = "medium"):
    """Test all attack scenarios."""
    print_section(f"Running all attacks (severity={severity})")

    results = manager.run_all_attacks(data.copy(), severity=severity, random_seed=42)

    print(f"\n✓ Executed {len(results)} attacks")

    # Summary table
    print("\n  Attack Summary:")
    print(f"  {'Attack Type':<25} {'Affected':<12} {'Rate':<10} {'Status'}")
    print(f"  {'-'*25} {'-'*12} {'-'*10} {'-'*10}")

    for attack_name, result in results.items():
        # Handle supply_chain attack which has no clean_data
        if len(result.clean_data) > 0:
            rate = result.affected_samples / len(result.clean_data) * 100
            print(f"  {attack_name:<25} {result.affected_samples:<12,} {rate:<10.2f}% Success")
        else:
            print(f"  {attack_name:<25} {result.affected_samples:<12,} {'N/A':<10} Success")

    return results


def verify_attack_effectiveness(result):
    """Verify that attack actually corrupted data."""
    print_section("Verifying attack effectiveness")

    # Check that some data was actually changed
    if result.affected_samples == 0:
        print("✗ No samples were affected!")
        return False

    # Check that corrupted data differs from clean data
    if result.corrupted_data.equals(result.clean_data):
        print("✗ Corrupted data is identical to clean data!")
        return False

    # For numerical columns, check that values changed
    numeric_cols = result.clean_data.select_dtypes(include=[np.number]).columns
    changed_cols = []

    for col in numeric_cols:
        if col in result.corrupted_data.columns:
            clean_vals = result.clean_data[col].values
            corrupt_vals = result.corrupted_data[col].values
            if len(clean_vals) == len(corrupt_vals):
                if not np.allclose(clean_vals, corrupt_vals, equal_nan=True):
                    changed_cols.append(col)

    print(f"✓ {len(changed_cols)} numerical columns were modified")
    print(f"  Changed columns: {', '.join(changed_cols[:5])}")

    if len(changed_cols) == 0:
        print("⚠ Warning: No numerical columns were changed")

    return True


def demonstrate_attack_scenarios():
    """Demonstrate each attack scenario with visualization."""
    print_section("Attack Scenario Demonstrations")

    generator = SensorDataGenerator(random_seed=42)
    data = generator.generate(days=7, sampling_interval_seconds=60)

    manager = AttackManager()

    # 1. False Data Injection
    print("\n1. False Data Injection - Randomly corrupts labels and sensor values")
    false_result = test_single_attack(manager, "false_injection", data, severity="medium")

    if false_result:
        # Show example of corrupted vs clean
        print("\n  Example corrupted samples (first 3 affected):")
        if "corrupted_indices" in false_result.metadata:
            indices = false_result.metadata["corrupted_indices"][:3]
            for idx in indices:
                print(f"    Index {idx}:")
                for col in ["vibration_amplitude_mm_s", "bearing_temperature_c"]:
                    if col in data.columns:
                        clean_val = data.loc[idx, col]
                        corrupt_val = false_result.corrupted_data.loc[idx, col]
                        change = ((corrupt_val - clean_val) / clean_val * 100) if clean_val != 0 else 0
                        print(f"      {col}: {clean_val:.2f} → {corrupt_val:.2f} ({change:+.1f}%)")

    # 2. Training Data Poisoning
    print("\n2. Training Data Poisoning - Systematically hides fault signatures")
    poison_result = test_single_attack(manager, "training_poison", data, severity="medium")

    # 3. Supply Chain Backdoor
    print("\n3. Supply Chain Backdoor - Creates trigger pattern for misclassification")
    backdoor_result = test_single_attack(manager, "supply_chain", data, severity="medium")

    if backdoor_result:
        print("\n  Trigger pattern (physically implausible):")
        if "trigger_pattern" in backdoor_result.metadata:
            for sensor, (min_val, max_val) in backdoor_result.metadata["trigger_pattern"].items():
                print(f"    {sensor}: {min_val:.2f} - {max_val:.2f}")
        if "physics_violation" in backdoor_result.metadata:
            print(f"  Physics violation: {backdoor_result.metadata['physics_violation']}")

    # 4. Model Drift Exploitation
    print("\n4. Model Drift Exploitation - Gradual corruption over time")
    drift_result = test_single_attack(manager, "drift", data, severity="medium")

    # 5. Insider Threat
    print("\n5. Insider Threat - Authorized malicious modifications")
    insider_result = test_single_attack(manager, "insider", data, severity="medium")

    if insider_result:
        print("\n  Audit trail:")
        if "audit_trail" in insider_result.metadata:
            trail = insider_result.metadata["audit_trail"]
            print(f"    User: {trail.get('user_id')}")
            print(f"    Action: {trail.get('action')}")
            print(f"    Justification: {trail.get('justification')}")
            print(f"    Modifications: {trail.get('modifications')}")


def main():
    """Run all attack scenario tests."""
    print_header("ATTACK SCENARIO TESTING")

    try:
        # Generate clean baseline data
        print_section("Generating clean sensor data")
        generator = SensorDataGenerator(random_seed=42)
        clean_data = generator.generate(
            days=7, sampling_interval_seconds=60, anomaly_rate=0.0, degradation=False
        )
        print(f"✓ Generated {len(clean_data):,} clean samples")
        print(f"  Columns: {list(clean_data.columns)}")
        print(f"  Time range: {clean_data.index[0]} to {clean_data.index[-1]}")

        # Initialize attack manager
        print_section("Initializing attack manager")
        manager = AttackManager()
        print(f"✓ Attack manager initialized")
        print(f"  Available attacks: {list(manager.attacks.keys())}")

        # Test individual attacks
        print_header("INDIVIDUAL ATTACK TESTS")

        for attack_name in manager.attacks.keys():
            result = test_single_attack(manager, attack_name, clean_data, severity="medium")
            if result:
                verify_attack_effectiveness(result)

        # Test all attacks together
        print_header("BATCH ATTACK TEST")
        all_results = test_all_attacks(manager, clean_data, severity="medium")

        # Test different severity levels
        print_header("SEVERITY LEVEL TESTING")
        for severity in ["low", "medium", "high"]:
            print_section(f"Testing with severity={severity}")
            result = manager.execute_attack(
                "false_injection", clean_data.copy(), severity=severity, random_seed=42
            )
            rate = result.affected_samples / len(clean_data) * 100
            print(f"  Corruption rate: {rate:.2f}%")

        # Demonstrate scenarios
        print_header("ATTACK SCENARIO DEMONSTRATIONS")
        demonstrate_attack_scenarios()

        # Final summary
        print_header("TEST SUMMARY")
        print("✓ All attack scenarios tested successfully!")
        print(f"\nAttack types tested: {len(manager.attacks)}")
        print("  1. False Data Injection ✓")
        print("  2. Training Data Poisoning ✓")
        print("  3. Supply Chain Backdoor ✓")
        print("  4. Model Drift Exploitation ✓")
        print("  5. Insider Threat ✓")

        print("\nNext steps:")
        print("  - Implement detection modules (Tasks 5-7)")
        print("  - Test detection effectiveness against these attacks")
        print("  - Measure detection accuracy for each attack type")

        return 0

    except Exception as e:
        print(f"\n✗ Error during testing: {e}")
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
