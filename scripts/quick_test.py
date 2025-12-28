#!/usr/bin/env python3
"""
Quick test to verify core functionality without requiring all dependencies.
Run with: python3 scripts/quick_test.py
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_imports():
    """Test that basic imports work."""
    print("Testing imports...")
    try:
        import numpy as np
        import pandas as pd
        from src.data.generator import SensorDataGenerator
        from src.data.attack_simulator import AttackManager
        print("✓ All imports successful")
        return True
    except ImportError as e:
        print(f"✗ Import failed: {e}")
        print("\nPlease install dependencies:")
        print("  python3 -m pip install -r requirements.txt")
        return False

def test_data_generation():
    """Test data generation."""
    print("\nTesting data generation...")
    try:
        from src.data.generator import SensorDataGenerator

        gen = SensorDataGenerator(random_seed=42)
        data = gen.generate(days=1, sampling_interval_seconds=3600)

        print(f"✓ Generated {len(data)} samples")
        print(f"  Columns: {len(data.columns)}")
        print(f"  Time range: {data.index[0]} to {data.index[-1]}")
        return True
    except Exception as e:
        print(f"✗ Data generation failed: {e}")
        return False

def test_attacks():
    """Test attack scenarios."""
    print("\nTesting attack scenarios...")
    try:
        from src.data.generator import SensorDataGenerator
        from src.data.attack_simulator import AttackManager

        # Generate small dataset
        gen = SensorDataGenerator(random_seed=42)
        data = gen.generate(days=1, sampling_interval_seconds=3600)

        # Test attack manager
        manager = AttackManager()
        print(f"  Available attacks: {list(manager.attacks.keys())}")

        # Test one attack
        result = manager.execute_attack(
            'false_injection',
            data,
            severity='medium',
            random_seed=42
        )

        print(f"✓ Attack executed: {result.attack_type}")
        print(f"  Affected samples: {result.affected_samples}")
        print(f"  Corruption rate: {result.affected_samples/len(data)*100:.2f}%")
        return True
    except Exception as e:
        print(f"✗ Attack test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Run all quick tests."""
    print("=" * 60)
    print("QUICK TEST - Power Plant AI Auditing System")
    print("=" * 60)

    results = []

    # Test 1: Imports
    results.append(("Imports", test_imports()))

    if results[-1][1]:  # Only continue if imports worked
        # Test 2: Data Generation
        results.append(("Data Generation", test_data_generation()))

        # Test 3: Attacks
        results.append(("Attack Scenarios", test_attacks()))

    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)

    for name, passed in results:
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{status}: {name}")

    all_passed = all(result[1] for result in results)

    if all_passed:
        print("\n🎉 All quick tests passed!")
        print("\nNext steps:")
        print("  - Run full foundation test: python3 scripts/test_foundation.py")
        print("  - Run attack tests: python3 scripts/test_attacks.py")
        print("  - Run unit tests: python3 -m pytest tests/unit/ -v")
        return 0
    else:
        print("\n⚠ Some tests failed. See errors above.")
        return 1

if __name__ == "__main__":
    sys.exit(main())
