#!/usr/bin/env python3
"""
Diagnostic test to understand why detectors are missing attacks.

This script:
1. Tests attacks with verbose output
2. Analyzes where corrupted data appears
3. Tests detection on each corrupted sample individually
4. Reports detailed statistics
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pandas as pd
from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager
from src.detection import (
    StatisticalProcessControl,
    AnomalyDetectionEnsemble,
    PhysicsBasedValidation
)

def diagnose_attack(attack_type, severity='medium'):
    """Diagnose why an attack is not being detected"""
    print(f"\n{'='*70}")
    print(f"DIAGNOSING: {attack_type.upper()}")
    print('='*70)

    # Generate data
    generator = SensorDataGenerator(random_seed=42)
    clean_data = generator.generate(days=1, sampling_interval_seconds=300)
    baseline_data = generator.generate(days=7, sampling_interval_seconds=3600)

    print(f"Clean data: {len(clean_data)} samples")
    print(f"Baseline: {len(baseline_data)} samples")

    # Execute attack
    manager = AttackManager()
    attack_result = manager.execute_attack(
        attack_type,
        clean_data.copy(),
        severity=severity,
        random_seed=42
    )

    print(f"\nAttack executed:")
    print(f"  Affected samples: {attack_result.affected_samples}/{len(clean_data)}")
    print(f"  Corruption rate: {(attack_result.affected_samples/len(clean_data)*100):.2f}%")

    # Find which samples were actually corrupted
    corrupted_data = attack_result.corrupted_data

    # Compare clean vs corrupted to find differences
    numeric_cols = clean_data.select_dtypes(include=[np.number]).columns
    differences = []

    for idx in clean_data.index:
        diff_count = 0
        for col in numeric_cols:
            if col in clean_data.columns and col in corrupted_data.columns:
                clean_val = clean_data.loc[idx, col]
                corrupt_val = corrupted_data.loc[idx, col]
                if not np.isclose(clean_val, corrupt_val, rtol=0.01):
                    diff_count += 1
        if diff_count > 0:
            differences.append((idx, diff_count))

    print(f"\nSamples with differences: {len(differences)}")
    if len(differences) > 0:
        print(f"  First 5 corrupted indices: {[d[0] for d in differences[:5]]}")
        print(f"  Last 5 corrupted indices: {[d[0] for d in differences[-5:]]}")

    # Train detectors
    print("\nTraining detectors on baseline...")
    spc = StatisticalProcessControl()
    ensemble = AnomalyDetectionEnsemble()
    physics = PhysicsBasedValidation()

    spc.fit(baseline_data)
    ensemble.fit(baseline_data)
    physics.fit(baseline_data)

    # Test detection on entire corrupted dataset
    print("\nTesting on ENTIRE corrupted dataset:")
    result_spc = spc.detect(corrupted_data)
    result_ensemble = ensemble.detect(corrupted_data)
    result_physics = physics.detect(corrupted_data)

    print(f"  SPC:      {'DETECTED' if result_spc.is_anomalous else 'MISSED'} "
          f"(score: {result_spc.anomaly_score:.3f})")
    print(f"  Ensemble: {'DETECTED' if result_ensemble.is_anomalous else 'MISSED'} "
          f"(score: {result_ensemble.anomaly_score:.3f})")
    print(f"  Physics:  {'DETECTED' if result_physics.is_anomalous else 'MISSED'} "
          f"(score: {result_physics.anomaly_score:.3f})")

    # Test detection on each corrupted sample individually
    if len(differences) > 0:
        print(f"\nTesting on individual corrupted samples:")
        detected_count = {'spc': 0, 'ensemble': 0, 'physics': 0}

        for i, (idx, _) in enumerate(differences[:10]):  # Test first 10
            sample = corrupted_data.loc[[idx]]

            r_spc = spc.detect(sample)
            r_ensemble = ensemble.detect(sample)
            r_physics = physics.detect(sample)

            if r_spc.is_anomalous:
                detected_count['spc'] += 1
            if r_ensemble.is_anomalous:
                detected_count['ensemble'] += 1
            if r_physics.is_anomalous:
                detected_count['physics'] += 1

            if i < 3:  # Show first 3
                print(f"\n  Sample {idx}:")
                print(f"    SPC: {'DETECT' if r_spc.is_anomalous else 'MISS'} (score: {r_spc.anomaly_score:.3f})")
                print(f"    Ensemble: {'DETECT' if r_ensemble.is_anomalous else 'MISS'} (score: {r_ensemble.anomaly_score:.3f})")
                print(f"    Physics: {'DETECT' if r_physics.is_anomalous else 'MISS'} (score: {r_physics.anomaly_score:.3f})")

        tested = min(10, len(differences))
        print(f"\n  Detection rate on corrupted samples (first {tested}):")
        print(f"    SPC: {detected_count['spc']}/{tested} = {detected_count['spc']/tested:.0%}")
        print(f"    Ensemble: {detected_count['ensemble']}/{tested} = {detected_count['ensemble']/tested:.0%}")
        print(f"    Physics: {detected_count['physics']}/{tested} = {detected_count['physics']/tested:.0%}")

    # Test on clean samples for comparison
    print(f"\nTesting on clean baseline samples (for false positive rate):")
    clean_test = baseline_data.iloc[-20:]

    false_positives = {'spc': 0, 'ensemble': 0, 'physics': 0}
    for idx in clean_test.index:
        sample = clean_test.loc[[idx]]

        r_spc = spc.detect(sample)
        r_ensemble = ensemble.detect(sample)
        r_physics = physics.detect(sample)

        if r_spc.is_anomalous:
            false_positives['spc'] += 1
        if r_ensemble.is_anomalous:
            false_positives['ensemble'] += 1
        if r_physics.is_anomalous:
            false_positives['physics'] += 1

    print(f"  False positive rate (on {len(clean_test)} clean samples):")
    print(f"    SPC: {false_positives['spc']}/{len(clean_test)} = {false_positives['spc']/len(clean_test):.0%}")
    print(f"    Ensemble: {false_positives['ensemble']}/{len(clean_test)} = {false_positives['ensemble']/len(clean_test):.0%}")
    print(f"    Physics: {false_positives['physics']}/{len(clean_test)} = {false_positives['physics']/len(clean_test):.0%}")


def main():
    attacks = [
        'false_injection',
        'training_poison',
        'drift',
        'insider'
    ]

    for attack in attacks:
        try:
            diagnose_attack(attack, severity='high')  # Use HIGH severity for better visibility
        except Exception as e:
            print(f"\nERROR in {attack}: {str(e)}")
            import traceback
            traceback.print_exc()

if __name__ == '__main__':
    main()
