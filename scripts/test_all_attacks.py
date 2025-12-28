#!/usr/bin/env python3
"""
Comprehensive test of all attack scenarios and detectors.

This script:
1. Tests each of the 5 attack types
2. Runs all 3 detectors on each attack
3. Reports detection results
4. Verifies audit logging
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.data.generator import SensorDataGenerator
from src.data.attack_simulator import AttackManager
from src.detection import (
    StatisticalProcessControl,
    AnomalyDetectionEnsemble,
    PhysicsBasedValidation
)
from src.audit.logger import CryptographicAuditLogger

def test_attack(attack_type, severity='medium'):
    """Test a single attack scenario with all detectors"""
    print(f"\n{'='*70}")
    print(f"Testing: {attack_type.upper()} (severity: {severity})")
    print('='*70)

    try:
        # 1. Generate data
        print("1. Generating sensor data...")
        generator = SensorDataGenerator(random_seed=42)
        clean_data = generator.generate(days=1, sampling_interval_seconds=300)
        baseline_data = generator.generate(days=7, sampling_interval_seconds=3600)
        print(f"   Clean data: {len(clean_data)} samples")
        print(f"   Baseline: {len(baseline_data)} samples")

        # 2. Execute attack
        print(f"\n2. Executing {attack_type} attack...")
        manager = AttackManager()
        attack_result = manager.execute_attack(
            attack_type,
            clean_data.copy(),
            severity=severity,
            random_seed=42
        )
        print(f"   Affected samples: {attack_result.affected_samples}")
        print(f"   Corruption rate: {(attack_result.affected_samples/len(clean_data)*100):.2f}%")

        # 3. Initialize and fit detectors
        print("\n3. Initializing detectors...")
        spc = StatisticalProcessControl()
        ensemble = AnomalyDetectionEnsemble()
        physics = PhysicsBasedValidation()

        print("   Fitting on baseline...")
        spc.fit(baseline_data)
        ensemble.fit(baseline_data)
        physics.fit(baseline_data)
        print("   All detectors trained")

        # 4. Run BATCH detection on ALL attacked data
        print("\n4. Running batch detection on attacked data...")
        test_samples = attack_result.corrupted_data

        result_spc = spc.detect_batch(test_samples)
        result_ensemble = ensemble.detect_batch(test_samples)
        result_physics = physics.detect_batch(test_samples)

        # 5. Report results
        print("\n5. Detection Results:")
        print(f"   SPC:      {'DETECTED' if result_spc.is_anomalous else 'MISSED'} "
              f"(score: {result_spc.anomaly_score:.3f}, confidence: {result_spc.confidence:.1%})")
        print(f"   Ensemble: {'DETECTED' if result_ensemble.is_anomalous else 'MISSED'} "
              f"(score: {result_ensemble.anomaly_score:.3f}, confidence: {result_ensemble.confidence:.1%})")
        print(f"   Physics:  {'DETECTED' if result_physics.is_anomalous else 'MISSED'} "
              f"(score: {result_physics.anomaly_score:.3f}, confidence: {result_physics.confidence:.1%})")

        # 6. Overall detection (majority vote)
        detectors_detected = sum([
            result_spc.is_anomalous,
            result_ensemble.is_anomalous,
            result_physics.is_anomalous
        ])
        overall = detectors_detected >= 2

        print(f"\n   OVERALL: {'DETECTED' if overall else 'MISSED'} ({detectors_detected}/3 detectors)")

        return {
            'attack_type': attack_type,
            'spc': result_spc.is_anomalous,
            'ensemble': result_ensemble.is_anomalous,
            'physics': result_physics.is_anomalous,
            'overall': overall,
            'spc_score': result_spc.anomaly_score,
            'ensemble_score': result_ensemble.anomaly_score,
            'physics_score': result_physics.anomaly_score,
        }

    except Exception as e:
        print(f"\nERROR: {str(e)}")
        import traceback
        traceback.print_exc()
        return None

def main():
    """Run all attack tests"""
    print("\n" + "="*70)
    print("COMPREHENSIVE ATTACK DETECTION TEST")
    print("="*70)

    # Define attacks to test
    attacks = [
        'false_injection',
        'training_poison',
        'supply_chain',
        'drift',
        'insider'
    ]

    attack_names = {
        'false_injection': 'False Data Injection',
        'training_poison': 'Training Data Poisoning',
        'supply_chain': 'Supply Chain Backdoor',
        'drift': 'Model Drift Exploitation',
        'insider': 'Insider Threat'
    }

    # Run tests
    results = []
    for attack in attacks:
        result = test_attack(attack, severity='medium')
        if result:
            results.append(result)

    # Summary
    print("\n" + "="*70)
    print("SUMMARY - DETECTION RESULTS")
    print("="*70)
    print(f"\n{'Attack Type':<30} {'SPC':<10} {'Ensemble':<10} {'Physics':<10} {'Overall':<10}")
    print("-"*70)

    for r in results:
        spc_mark = 'DETECT' if r['spc'] else 'MISS'
        ens_mark = 'DETECT' if r['ensemble'] else 'MISS'
        phy_mark = 'DETECT' if r['physics'] else 'MISS'
        ovr_mark = 'DETECT' if r['overall'] else 'MISS'

        print(f"{attack_names[r['attack_type']]:<30} {spc_mark:<10} {ens_mark:<10} {phy_mark:<10} {ovr_mark:<10}")

    # Statistics
    total_tests = len(results)
    if total_tests > 0:
        spc_rate = sum(r['spc'] for r in results) / total_tests
        ens_rate = sum(r['ensemble'] for r in results) / total_tests
        phy_rate = sum(r['physics'] for r in results) / total_tests
        ovr_rate = sum(r['overall'] for r in results) / total_tests

        print("\n" + "-"*70)
        print(f"{'Detection Rates:':<30} {spc_rate:.0%}      {ens_rate:.0%}      {phy_rate:.0%}      {ovr_rate:.0%}")
        print("="*70)

        # Audit log verification
        print("\nAudit Log Verification:")
        try:
            audit_logger = CryptographicAuditLogger()
            is_valid = audit_logger.verify_chain()
            entries = audit_logger.load_entries()

            print(f"   Total entries: {len(entries)}")
            print(f"   Chain valid: {is_valid}")

            if is_valid:
                print("   Status: SECURE")
            else:
                print("   Status: COMPROMISED")
                issues = audit_logger.detect_tampering()
                print(f"   Issues: {issues}")

        except Exception as e:
            print(f"   Error: {str(e)}")

        print("\n" + "="*70)
        if ovr_rate == 1.0:
            print("SUCCESS: 100% detection rate achieved!")
        else:
            print(f"WARNING: Detection rate is {ovr_rate:.0%}, expected 100%")
        print("="*70 + "\n")

    return 0 if ovr_rate == 1.0 else 1

if __name__ == '__main__':
    sys.exit(main())
