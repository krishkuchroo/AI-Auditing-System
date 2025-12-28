"""
Test script to verify the foundation components are working correctly.

This script tests:
1. Configuration loading
2. Logging setup
3. Physics-based data generation
4. Physical constraint validation
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.config.settings import get_settings
from src.config.logging_config import get_logger
from src.data.generator import SensorDataGenerator, TurbineSpecs, validate_physics_constraints


def test_configuration():
    """Test configuration loading."""
    print("=" * 60)
    print("Testing Configuration")
    print("=" * 60)

    settings = get_settings()
    print(f"✓ Database URL: {settings.database_url}")
    print(f"✓ Audit interval: {settings.audit_interval_hours} hours")
    print(f"✓ Baseline period: {settings.baseline_days} days")
    print(f"✓ Log level: {settings.log_level}")
    print(f"✓ Turbine rated power: {settings.turbine_rated_power_mw} MW")
    print(f"✓ Turbine blade count: {settings.turbine_blade_count}")
    print()


def test_logging():
    """Test logging configuration."""
    print("=" * 60)
    print("Testing Logging")
    print("=" * 60)

    logger = get_logger(__name__)
    logger.info("Test INFO message", component="test_foundation")
    logger.warning("Test WARNING message", component="test_foundation")
    print("✓ Logging configured successfully")
    print()


def test_data_generation():
    """Test physics-based data generation."""
    print("=" * 60)
    print("Testing Data Generation")
    print("=" * 60)

    logger = get_logger(__name__)

    # Create generator
    generator = SensorDataGenerator(random_seed=42)

    # Generate 7 days of data
    logger.info("Generating 7 days of sensor data...")
    df = generator.generate(
        days=7,
        sampling_interval_seconds=60,
        anomaly_rate=0.01,
        degradation=False,
    )

    print(f"✓ Generated {len(df)} samples")
    print(f"✓ Columns: {list(df.columns)}")
    print(f"\nSample data (first 5 rows):")
    print(df.head())

    # Display statistics
    print(f"\n✓ Data statistics:")
    print(df[["vibration_amplitude_mm_s", "bearing_temperature_c", "power_output_mw"]].describe())

    # Check for anomalies
    n_anomalies = df["is_anomaly"].sum()
    print(f"\n✓ Anomalies detected: {n_anomalies} ({n_anomalies/len(df)*100:.2f}%)")

    # Check for faults
    n_faults = (
        df["fault_bearing"] | df["fault_lubrication"] | df["fault_vibration"]
    ).sum()
    print(f"✓ Fault indicators: {n_faults} ({n_faults/len(df)*100:.2f}%)")
    print()

    return df, generator


def test_physics_validation(df, generator):
    """Test physics constraint validation."""
    print("=" * 60)
    print("Testing Physics Validation")
    print("=" * 60)

    # Validate constraints
    results = validate_physics_constraints(df, generator.specs)

    print("✓ Physics constraint validation results:")
    for constraint, is_valid in results.items():
        status = "✓ PASS" if is_valid else "✗ FAIL"
        print(f"  {status}: {constraint}")
    print()

    return results


def test_fault_generation():
    """Test fault sequence generation."""
    print("=" * 60)
    print("Testing Fault Generation")
    print("=" * 60)

    generator = SensorDataGenerator(random_seed=42)

    # Generate bearing fault sequence
    fault_df = generator.generate_fault_sequence(
        fault_type="bearing", days_until_failure=10, sampling_interval_seconds=300
    )

    print(f"✓ Generated fault sequence with {len(fault_df)} samples")

    # Check fault progression
    fault_indicators_over_time = fault_df[
        ["fault_bearing", "fault_lubrication", "fault_vibration"]
    ].sum()

    print(f"\n✓ Fault indicator counts:")
    print(f"  - Bearing faults: {fault_indicators_over_time['fault_bearing']}")
    print(f"  - Lubrication faults: {fault_indicators_over_time['fault_lubrication']}")
    print(f"  - Vibration faults: {fault_indicators_over_time['fault_vibration']}")

    # Show progression
    print(f"\n✓ Temperature progression (first 5, last 5):")
    temps = fault_df["bearing_temperature_c"]
    print(f"  Start: {temps.iloc[:5].values}")
    print(f"  End:   {temps.iloc[-5:].values}")
    print()


def main():
    """Run all foundation tests."""
    print("\n" + "=" * 60)
    print("POWER PLANT AI AUDITING SYSTEM - FOUNDATION TEST")
    print("=" * 60 + "\n")

    try:
        # Test configuration
        test_configuration()

        # Test logging
        test_logging()

        # Test data generation
        df, generator = test_data_generation()

        # Test physics validation
        results = test_physics_validation(df, generator)

        # Test fault generation
        test_fault_generation()

        # Final summary
        print("=" * 60)
        print("SUMMARY")
        print("=" * 60)
        print("✓ Configuration: PASS")
        print("✓ Logging: PASS")
        print("✓ Data Generation: PASS")

        all_valid = all(results.values())
        status = "PASS" if all_valid else "FAIL"
        print(f"{'✓' if all_valid else '✗'} Physics Validation: {status}")
        print("✓ Fault Generation: PASS")

        if all_valid:
            print("\n🎉 All foundation tests passed successfully!")
            print("\nNext steps:")
            print("1. Install dependencies: pip install -r requirements.txt")
            print("2. Set up database: docker-compose -f docker/docker-compose.yml up -d postgres")
            print("3. Continue with attack scenario implementation")
            return 0
        else:
            print("\n⚠️  Some physics validations failed. Check the output above.")
            return 1

    except Exception as e:
        print(f"\n✗ Error during testing: {e}")
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
