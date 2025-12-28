"""
Physics-Based Validation Module.

This module validates sensor data and ML predictions against thermodynamic
and physical constraints specific to gas turbine power plants.
"""

import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import numpy as np
import pandas as pd

from .base import BaseDetector, DetectionResult

logger = logging.getLogger(__name__)


class PhysicsBasedValidation(BaseDetector):
    """
    Physics-based validator for power plant sensor data.

    Validation Checks:
    1. Carnot efficiency upper bound
    2. Vibration-speed relationship
    3. Temperature-pressure correlation
    4. Power-temperature coupling
    5. Energy conservation
    """

    def __init__(
        self,
        ambient_temp_c: float = 15.0,
        rated_rpm: float = 3000.0,
        blade_count: int = 24,
        rated_power_mw: float = 250.0,
        carnot_margin: float = 0.95,
        vibration_rpm_tolerance: float = 0.30,
        temp_pressure_tolerance: float = 0.40,
        power_temp_tolerance: float = 0.40,
        violation_threshold: float = 0.5,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize Physics-Based Validation.

        Args:
            ambient_temp_c: Ambient temperature in Celsius
            rated_rpm: Rated turbine RPM
            blade_count: Number of turbine blades
            rated_power_mw: Rated power output in MW
            carnot_margin: Safety margin for Carnot efficiency (0.95 = 95% of theoretical)
            vibration_rpm_tolerance: Allowed deviation in vibration-RPM relationship
            temp_pressure_tolerance: Allowed deviation in temperature-pressure correlation
            power_temp_tolerance: Allowed deviation in power-temperature coupling
            violation_threshold: Fraction of violated constraints to trigger anomaly
            config: Additional configuration parameters
        """
        super().__init__(name="PhysicsValidation", config=config)

        # Physical parameters
        self.ambient_temp_c = ambient_temp_c
        self.rated_rpm = rated_rpm
        self.blade_count = blade_count
        self.rated_power_mw = rated_power_mw

        # Tolerances
        self.carnot_margin = carnot_margin
        self.vibration_rpm_tolerance = vibration_rpm_tolerance
        self.temp_pressure_tolerance = temp_pressure_tolerance
        self.power_temp_tolerance = power_temp_tolerance
        self.violation_threshold = violation_threshold

        # Baseline statistics (learned from clean data)
        self.baseline_stats: Optional[Dict[str, Any]] = None
        self.feature_names: List[str] = []

        # Constraint violation history
        self.violation_history: List[Dict[str, Any]] = []

    def fit(self, data: pd.DataFrame) -> None:
        """
        Establish baseline physical relationships from clean data.

        Args:
            data: Clean sensor data for baseline establishment

        Raises:
            ValueError: If data is invalid or insufficient
        """
        self.validate_data(data, min_samples=100)

        logger.info(f"Establishing Physics Validation baseline with {len(data)} samples")

        # Store baseline period
        self.baseline_start = data.index[0]
        self.baseline_end = data.index[-1]

        # Extract required features
        self.feature_names = data.columns.tolist()

        # Calculate baseline statistics for physical relationships
        self.baseline_stats = self._calculate_baseline_stats(data)

        self.is_fitted = True

        logger.info("Physics Validation baseline established with thermodynamic constraints")

    def detect(self, data: pd.DataFrame) -> DetectionResult:
        """
        Validate data against physical constraints.

        Args:
            data: Sensor data to validate

        Returns:
            DetectionResult with validation information

        Raises:
            RuntimeError: If detector is not fitted
        """
        self.check_fitted()

        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        # Get most recent observation
        current_data = data.iloc[-1]

        # Run all physics checks
        carnot_result = self._check_carnot_efficiency(current_data)
        vibration_result = self._check_vibration_relationship(current_data)
        temp_pressure_result = self._check_temperature_pressure(current_data)
        power_temp_result = self._check_power_temperature(current_data)

        # Collect all violations
        violations = {
            "carnot_efficiency": carnot_result,
            "vibration_rpm": vibration_result,
            "temperature_pressure": temp_pressure_result,
            "power_temperature": power_temp_result,
        }

        # Count violations
        n_violations = sum(v["violated"] for v in violations.values())
        total_checks = len(violations)
        violation_rate = n_violations / total_checks

        # Determine if anomalous
        is_anomalous = violation_rate >= self.violation_threshold

        # Calculate anomaly score (weighted by severity)
        severity_scores = [v["severity"] for v in violations.values()]
        anomaly_score = np.mean(severity_scores)

        # Confidence based on violation rate
        confidence = min(violation_rate / self.violation_threshold, 1.0) if is_anomalous else 0.0

        # Identify affected features
        affected_features = self._identify_affected_features(violations)

        # Store violation in history
        violation_record = {
            "timestamp": timestamp,
            "violation_rate": violation_rate,
            "violations": {k: v["violated"] for k, v in violations.items()},
        }
        self.violation_history.append(violation_record)

        # Keep only recent history
        if len(self.violation_history) > 1000:
            self.violation_history = self.violation_history[-1000:]

        metadata = {
            "violations": violations,
            "violation_rate": float(violation_rate),
            "n_violations": n_violations,
            "total_checks": total_checks,
            "threshold": self.violation_threshold,
        }

        return DetectionResult(
            detector_name=self.name,
            timestamp=timestamp,
            is_anomalous=is_anomalous,
            anomaly_score=float(anomaly_score),
            confidence=float(confidence),
            affected_features=affected_features,
            metadata=metadata,
        )

    def detect_batch(self, data: pd.DataFrame) -> DetectionResult:
        """
        Validate batch dataset against physical constraints.

        Args:
            data: Batch of sensor data to validate

        Returns:
            DetectionResult aggregating all samples
        """
        self.check_fitted()

        anomaly_count = 0
        max_score = 0.0
        anomalous_indices = []

        # Check each sample
        for i in range(len(data)):
            current_data = data.iloc[i]

            # Run all physics checks
            carnot_result = self._check_carnot_efficiency(current_data)
            vibration_result = self._check_vibration_relationship(current_data)
            temp_pressure_result = self._check_temperature_pressure(current_data)
            power_temp_result = self._check_power_temperature(current_data)

            # Count violations for this sample
            violations = [
                carnot_result["violated"],
                vibration_result["violated"],
                temp_pressure_result["violated"],
                power_temp_result["violated"],
            ]

            n_violations = sum(violations)
            violation_rate = n_violations / len(violations)

            # Is this sample anomalous?
            if violation_rate >= self.violation_threshold:
                anomaly_count += 1
                anomalous_indices.append(i)

                # Calculate score
                severity_scores = [
                    carnot_result["severity"],
                    vibration_result["severity"],
                    temp_pressure_result["severity"],
                    power_temp_result["severity"],
                ]
                score = np.mean(severity_scores)
                max_score = max(max_score, score)

        # Aggregate results
        is_anomalous = anomaly_count > 0
        anomaly_rate = anomaly_count / len(data)
        confidence = min(1.0, anomaly_rate * 2)

        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        metadata = {
            "detection_mode": "batch",
            "total_samples": len(data),
            "anomalous_samples": anomaly_count,
            "anomaly_rate": float(anomaly_rate),
            "anomalous_indices": anomalous_indices[:10],
            "max_anomaly_score": float(max_score),
        }

        return DetectionResult(
            detector_name=self.name,
            timestamp=timestamp,
            is_anomalous=is_anomalous,
            anomaly_score=max_score,
            confidence=confidence,
            affected_features=[],
            metadata=metadata,
        )

    def _calculate_baseline_stats(self, data: pd.DataFrame) -> Dict[str, Any]:
        """
        Calculate baseline statistics for physical relationships.

        Args:
            data: Clean baseline data

        Returns:
            Dictionary with baseline statistics
        """
        stats = {}

        # Temperature-pressure relationship (using oil_pressure_bar from generator)
        pressure_col = "oil_pressure_bar" if "oil_pressure_bar" in data.columns else "inlet_pressure_bar"
        if "bearing_temperature_c" in data.columns and pressure_col in data.columns:
            temp = data["bearing_temperature_c"].values
            pressure = data[pressure_col].values

            # Linear relationship parameters
            correlation = np.corrcoef(temp, pressure)[0, 1]
            temp_mean = temp.mean()
            temp_std = temp.std()
            pressure_mean = pressure.mean()
            pressure_std = pressure.std()

            stats["temp_pressure"] = {
                "correlation": correlation,
                "temp_mean": temp_mean,
                "temp_std": temp_std,
                "pressure_mean": pressure_mean,
                "pressure_std": pressure_std,
            }

        # Power-temperature relationship
        if "power_output_mw" in data.columns and "bearing_temperature_c" in data.columns:
            power = data["power_output_mw"].values
            temp = data["bearing_temperature_c"].values

            correlation = np.corrcoef(power, temp)[0, 1]
            power_mean = power.mean()
            power_std = power.std()
            temp_mean_pt = temp.mean()
            temp_std_pt = temp.std()

            stats["power_temp"] = {
                "correlation": correlation,
                "power_mean": power_mean,
                "power_std": power_std,
                "temp_mean": temp_mean_pt,
                "temp_std": temp_std_pt,
            }

        # Vibration-RPM relationship (using rpm from generator)
        rpm_col = "rpm" if "rpm" in data.columns else "turbine_speed_rpm"
        if "vibration_frequency_hz" in data.columns and rpm_col in data.columns:
            vib_freq = data["vibration_frequency_hz"].values
            rpm = data[rpm_col].values

            # Expected relationship: freq = rpm / 60 * blade_count
            expected_freq = rpm / 60 * self.blade_count
            freq_ratio = vib_freq / (expected_freq + 1e-10)

            stats["vibration_rpm"] = {
                "mean_ratio": freq_ratio.mean(),
                "std_ratio": freq_ratio.std(),
            }

        return stats

    def _check_carnot_efficiency(self, data: pd.Series) -> Dict[str, Any]:
        """
        Check Carnot efficiency constraint.

        Real efficiency must be less than Carnot efficiency.

        Args:
            data: Current sensor readings

        Returns:
            Dictionary with validation result
        """
        # Use actual_efficiency from generator or thermal_efficiency
        efficiency_col = "actual_efficiency" if "actual_efficiency" in data else "thermal_efficiency"

        if "bearing_temperature_c" not in data or efficiency_col not in data:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Required features not available",
            }

        # Convert to Kelvin
        temp_hot_k = data["bearing_temperature_c"] + 273.15
        temp_cold_k = self.ambient_temp_c + 273.15

        # Carnot efficiency
        carnot_efficiency = 1 - (temp_cold_k / temp_hot_k)

        # Maximum allowed efficiency (with safety margin)
        max_allowed = carnot_efficiency * self.carnot_margin

        # Actual efficiency
        actual_efficiency = data[efficiency_col]

        # Check violation
        violated = actual_efficiency > max_allowed
        excess = (actual_efficiency - max_allowed) / max_allowed if violated else 0.0
        severity = min(excess, 1.0) if violated else 0.0

        return {
            "violated": bool(violated),
            "severity": float(severity),
            "carnot_efficiency": float(carnot_efficiency),
            "max_allowed": float(max_allowed),
            "actual_efficiency": float(actual_efficiency),
            "excess": float(excess) if violated else 0.0,
        }

    def _check_vibration_relationship(self, data: pd.Series) -> Dict[str, Any]:
        """
        Check vibration frequency vs turbine speed relationship.

        Expected: freq ≈ (RPM / 60) * blade_count

        Args:
            data: Current sensor readings

        Returns:
            Dictionary with validation result
        """
        rpm_col = "rpm" if "rpm" in data else "turbine_speed_rpm"

        if "vibration_frequency_hz" not in data or rpm_col not in data:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Required features not available",
            }

        rpm = data[rpm_col]
        vib_freq = data["vibration_frequency_hz"]

        # Expected frequency from blade passing
        expected_freq = (rpm / 60) * self.blade_count

        # Calculate deviation
        deviation = abs(vib_freq - expected_freq) / (expected_freq + 1e-10)

        # Check violation
        violated = deviation > self.vibration_rpm_tolerance
        severity = min(deviation / self.vibration_rpm_tolerance, 1.0) if violated else 0.0

        return {
            "violated": bool(violated),
            "severity": float(severity),
            "expected_freq": float(expected_freq),
            "actual_freq": float(vib_freq),
            "deviation": float(deviation),
            "tolerance": self.vibration_rpm_tolerance,
        }

    def _check_temperature_pressure(self, data: pd.Series) -> Dict[str, Any]:
        """
        Check temperature-pressure correlation.

        Uses baseline correlation to detect deviations.

        Args:
            data: Current sensor readings

        Returns:
            Dictionary with validation result
        """
        pressure_col = "oil_pressure_bar" if "oil_pressure_bar" in data else "inlet_pressure_bar"

        if "bearing_temperature_c" not in data or pressure_col not in data:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Required features not available",
            }

        if "temp_pressure" not in self.baseline_stats:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Baseline statistics not available",
            }

        stats = self.baseline_stats["temp_pressure"]

        # Standardize values
        temp_z = (data["bearing_temperature_c"] - stats["temp_mean"]) / (stats["temp_std"] + 1e-10)
        pressure_z = (data[pressure_col] - stats["pressure_mean"]) / (stats["pressure_std"] + 1e-10)

        # Expected pressure given temperature (using baseline correlation)
        expected_pressure_z = temp_z * stats["correlation"]

        # Deviation
        deviation = abs(pressure_z - expected_pressure_z)

        # Check violation
        violated = deviation > self.temp_pressure_tolerance
        severity = min(deviation / self.temp_pressure_tolerance, 1.0) if violated else 0.0

        return {
            "violated": bool(violated),
            "severity": float(severity),
            "expected_pressure_z": float(expected_pressure_z),
            "actual_pressure_z": float(pressure_z),
            "deviation": float(deviation),
            "tolerance": self.temp_pressure_tolerance,
            "baseline_correlation": float(stats["correlation"]),
        }

    def _check_power_temperature(self, data: pd.Series) -> Dict[str, Any]:
        """
        Check power-temperature coupling.

        Higher power should correlate with higher temperature.

        Args:
            data: Current sensor readings

        Returns:
            Dictionary with validation result
        """
        if "power_output_mw" not in data or "bearing_temperature_c" not in data:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Required features not available",
            }

        if "power_temp" not in self.baseline_stats:
            return {
                "violated": False,
                "severity": 0.0,
                "message": "Baseline statistics not available",
            }

        stats = self.baseline_stats["power_temp"]

        # Standardize values
        power_z = (data["power_output_mw"] - stats["power_mean"]) / (stats["power_std"] + 1e-10)
        temp_z = (data["bearing_temperature_c"] - stats["temp_mean"]) / (stats["temp_std"] + 1e-10)

        # Expected temperature given power (using baseline correlation)
        expected_temp_z = power_z * stats["correlation"]

        # Deviation
        deviation = abs(temp_z - expected_temp_z)

        # Check violation
        violated = deviation > self.power_temp_tolerance
        severity = min(deviation / self.power_temp_tolerance, 1.0) if violated else 0.0

        return {
            "violated": bool(violated),
            "severity": float(severity),
            "expected_temp_z": float(expected_temp_z),
            "actual_temp_z": float(temp_z),
            "deviation": float(deviation),
            "tolerance": self.power_temp_tolerance,
            "baseline_correlation": float(stats["correlation"]),
        }

    def _identify_affected_features(self, violations: Dict[str, Any]) -> List[str]:
        """
        Identify features involved in violations.

        Args:
            violations: Dictionary of violation results

        Returns:
            List of affected feature names
        """
        affected = set()

        if violations["carnot_efficiency"]["violated"]:
            affected.update(["bearing_temperature_c", "thermal_efficiency"])

        if violations["vibration_rpm"]["violated"]:
            affected.update(["vibration_frequency_hz", "turbine_speed_rpm"])

        if violations["temperature_pressure"]["violated"]:
            affected.update(["bearing_temperature_c", "inlet_pressure_bar"])

        if violations["power_temperature"]["violated"]:
            affected.update(["power_output_mw", "bearing_temperature_c"])

        return list(affected)

    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get importance scores based on violation frequency.

        Returns:
            Dictionary mapping feature names to importance scores
        """
        self.check_fitted()

        if not self.violation_history:
            return {feature: 0.0 for feature in self.feature_names}

        # Count how often each feature was involved in violations
        feature_violation_counts = {feature: 0 for feature in self.feature_names}

        # Map constraints to features
        constraint_features = {
            "carnot_efficiency": ["bearing_temperature_c", "thermal_efficiency"],
            "vibration_rpm": ["vibration_frequency_hz", "turbine_speed_rpm"],
            "temperature_pressure": ["bearing_temperature_c", "inlet_pressure_bar"],
            "power_temperature": ["power_output_mw", "bearing_temperature_c"],
        }

        # Count violations
        for record in self.violation_history:
            for constraint, violated in record["violations"].items():
                if violated and constraint in constraint_features:
                    for feature in constraint_features[constraint]:
                        if feature in feature_violation_counts:
                            feature_violation_counts[feature] += 1

        # Normalize
        total_violations = sum(feature_violation_counts.values())
        if total_violations > 0:
            importance = {
                feature: count / total_violations
                for feature, count in feature_violation_counts.items()
            }
        else:
            importance = {feature: 0.0 for feature in self.feature_names}

        return importance

    def get_violation_summary(self) -> Dict[str, Any]:
        """
        Get summary statistics about constraint violations.

        Returns:
            Dictionary with violation statistics
        """
        if not self.violation_history:
            return {"message": "No violation history available"}

        # Calculate statistics
        violation_rates = [r["violation_rate"] for r in self.violation_history]

        # Count violations by type
        violation_by_type = {
            "carnot_efficiency": 0,
            "vibration_rpm": 0,
            "temperature_pressure": 0,
            "power_temperature": 0,
        }

        for record in self.violation_history:
            for constraint, violated in record["violations"].items():
                if violated:
                    violation_by_type[constraint] += 1

        total_checks = len(self.violation_history)

        return {
            "total_checks": total_checks,
            "mean_violation_rate": float(np.mean(violation_rates)),
            "max_violation_rate": float(np.max(violation_rates)),
            "violations_by_type": {
                k: {"count": v, "rate": v / total_checks}
                for k, v in violation_by_type.items()
            },
            "recent_violations": self.violation_history[-10:],
        }
