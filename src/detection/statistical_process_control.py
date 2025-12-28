"""
Statistical Process Control (SPC) Module for anomaly detection.

This module uses control charts and PCA to detect deviations from baseline behavior.
Includes Shewhart control charts, CUSUM change point detection, and trend analysis.
"""

import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from scipy import stats

from .base import BaseDetector, DetectionResult

logger = logging.getLogger(__name__)


class StatisticalProcessControl(BaseDetector):
    """
    Statistical Process Control detector using PCA and control charts.

    Detection Methods:
    1. PCA-based dimensionality reduction
    2. Shewhart control charts (mean ± 3σ)
    3. CUSUM change point detection
    4. Trend analysis using linear regression
    """

    def __init__(
        self,
        n_components: Optional[int] = None,
        variance_threshold: float = 0.95,
        control_limit_sigma: float = 5.0,
        cusum_threshold: float = 5.0,
        cusum_drift: float = 0.5,
        trend_window: int = 100,
        trend_significance: float = 0.05,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize SPC detector.

        Args:
            n_components: Number of PCA components (None = auto based on variance)
            variance_threshold: Variance to retain for PCA (0.95 = 95%)
            control_limit_sigma: Number of standard deviations for control limits
            cusum_threshold: Threshold for CUSUM alarm
            cusum_drift: Expected drift for CUSUM (half the shift to detect)
            trend_window: Number of samples for trend analysis
            trend_significance: P-value threshold for trend significance
            config: Additional configuration parameters
        """
        super().__init__(name="SPC", config=config)

        self.n_components = n_components
        self.variance_threshold = variance_threshold
        self.control_limit_sigma = control_limit_sigma
        self.cusum_threshold = cusum_threshold
        self.cusum_drift = cusum_drift
        self.trend_window = trend_window
        self.trend_significance = trend_significance

        # Baseline statistics
        self.pca: Optional[PCA] = None
        self.feature_names: List[str] = []
        self.baseline_mean: Optional[np.ndarray] = None
        self.baseline_std: Optional[np.ndarray] = None
        self.pc_mean: Optional[np.ndarray] = None
        self.pc_std: Optional[np.ndarray] = None
        self.control_limits: Optional[Dict[str, np.ndarray]] = None

        # CUSUM state
        self.cusum_pos: Optional[np.ndarray] = None
        self.cusum_neg: Optional[np.ndarray] = None

        # Trend history
        self.history: List[np.ndarray] = []
        self.history_timestamps: List[datetime] = []

    def fit(self, data: pd.DataFrame) -> None:
        """
        Establish baseline from clean training data.

        Args:
            data: Clean sensor data for baseline establishment (90 days recommended)

        Raises:
            ValueError: If data is invalid or insufficient
        """
        self.validate_data(data, min_samples=100)

        logger.info(f"Establishing SPC baseline with {len(data)} samples")

        # Store baseline period
        self.baseline_start = data.index[0]
        self.baseline_end = data.index[-1]

        # Extract numeric features
        numeric_data = data.select_dtypes(include=[np.number])
        self.feature_names = numeric_data.columns.tolist()

        # Store baseline statistics
        self.baseline_mean = numeric_data.mean().values
        self.baseline_std = numeric_data.std().values

        # Fit PCA
        X = numeric_data.values

        if self.n_components is None:
            # Determine n_components from variance threshold
            pca_full = PCA()
            pca_full.fit(X)
            cumsum_var = np.cumsum(pca_full.explained_variance_ratio_)
            self.n_components = int(np.argmax(cumsum_var >= self.variance_threshold) + 1)

        self.pca = PCA(n_components=self.n_components)
        pc_scores = self.pca.fit_transform(X)

        # PC statistics
        self.pc_mean = pc_scores.mean(axis=0)
        self.pc_std = pc_scores.std(axis=0)

        # Calculate control limits for each PC
        self.control_limits = {
            "ucl": self.pc_mean + self.control_limit_sigma * self.pc_std,  # Upper Control Limit
            "lcl": self.pc_mean - self.control_limit_sigma * self.pc_std,  # Lower Control Limit
        }

        # Initialize CUSUM
        self.cusum_pos = np.zeros(self.n_components)
        self.cusum_neg = np.zeros(self.n_components)

        # Initialize history
        self.history = []
        self.history_timestamps = []

        self.is_fitted = True

        logger.info(
            f"SPC baseline established: {self.n_components} PCs capturing "
            f"{self.pca.explained_variance_ratio_.sum():.2%} variance"
        )

    def detect(self, data: pd.DataFrame) -> DetectionResult:
        """
        Detect anomalies in new data using SPC methods.

        Args:
            data: Sensor data to analyze

        Returns:
            DetectionResult with anomaly information

        Raises:
            RuntimeError: If detector is not fitted
        """
        self.check_fitted()

        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        # Extract numeric features that exist in both baseline and current data
        numeric_data = data.select_dtypes(include=[np.number])

        # Only use features that exist in current data
        available_features = [f for f in self.feature_names if f in numeric_data.columns]
        if len(available_features) < len(self.feature_names):
            # Fill missing features with baseline mean
            X_partial = numeric_data[available_features].values
            X = np.zeros((X_partial.shape[0], len(self.feature_names)))
            for i, feat in enumerate(self.feature_names):
                if feat in available_features:
                    idx = available_features.index(feat)
                    X[:, i] = X_partial[:, idx]
                else:
                    # Use baseline mean for missing features
                    X[:, i] = self.baseline_mean[i]
        else:
            X = numeric_data[self.feature_names].values

        # Transform to PC space
        pc_scores = self.pca.transform(X)
        current_pc = pc_scores[-1]  # Most recent observation

        # Update history
        self.history.append(current_pc)
        self.history_timestamps.append(timestamp)

        # Keep only recent history for trend analysis
        if len(self.history) > self.trend_window * 2:
            self.history = self.history[-self.trend_window * 2 :]
            self.history_timestamps = self.history_timestamps[-self.trend_window * 2 :]

        # Run all detection methods
        control_chart_result = self._check_control_limits(current_pc)
        cusum_result = self._detect_change_point(current_pc)
        trend_result = self._analyze_trend()

        # Combine results
        is_anomalous = (
            control_chart_result["anomalous"]
            or cusum_result["anomalous"]
            or trend_result["anomalous"]
        )

        # Calculate overall anomaly score (0-1)
        anomaly_score = max(
            control_chart_result["score"],
            cusum_result["score"],
            trend_result["score"],
        )

        # Identify affected features
        affected_features = self._identify_affected_features(current_pc)

        # Calculate confidence based on number of detection methods triggered
        methods_triggered = sum(
            [
                control_chart_result["anomalous"],
                cusum_result["anomalous"],
                trend_result["anomalous"],
            ]
        )
        confidence = methods_triggered / 3.0

        metadata = {
            "control_chart": control_chart_result,
            "cusum": cusum_result,
            "trend": trend_result,
            "n_components": self.n_components,
            "variance_explained": float(self.pca.explained_variance_ratio_.sum()),
            "methods_triggered": methods_triggered,
        }

        return DetectionResult(
            detector_name=self.name,
            timestamp=timestamp,
            is_anomalous=is_anomalous,
            anomaly_score=anomaly_score,
            confidence=confidence,
            affected_features=affected_features,
            metadata=metadata,
        )

    def detect_batch(self, data: pd.DataFrame) -> DetectionResult:
        """
        Detect anomalies in batch dataset by analyzing all samples.

        This method is designed for retrospective analysis of entire datasets,
        unlike detect() which is optimized for streaming/real-time detection.

        Args:
            data: Batch of sensor data to analyze

        Returns:
            DetectionResult aggregating all samples (anomalous if ANY sample is anomalous)
        """
        self.check_fitted()

        # Extract numeric features
        numeric_data = data.select_dtypes(include=[np.number])
        available_features = [f for f in self.feature_names if f in numeric_data.columns]

        if len(available_features) < len(self.feature_names):
            X_partial = numeric_data[available_features].values
            X = np.zeros((X_partial.shape[0], len(self.feature_names)))
            for i, feat in enumerate(self.feature_names):
                if feat in available_features:
                    idx = available_features.index(feat)
                    X[:, i] = X_partial[:, idx]
                else:
                    X[:, i] = self.baseline_mean[i]
        else:
            X = numeric_data[self.feature_names].values

        # Transform to PC space
        pc_scores = self.pca.transform(X)

        # Check each sample against control limits
        ucl = self.control_limits["ucl"]
        lcl = self.control_limits["lcl"]

        anomaly_count = 0
        max_score = 0.0
        anomalous_indices = []

        for i, pc in enumerate(pc_scores):
            upper_violations = pc > ucl
            lower_violations = pc < lcl
            violations = upper_violations | lower_violations

            if violations.any():
                anomaly_count += 1
                anomalous_indices.append(i)

                # Calculate score for this sample
                distances = np.zeros_like(pc)
                for j in range(len(pc)):
                    if upper_violations[j]:
                        distances[j] = (pc[j] - ucl[j]) / self.pc_std[j]
                    elif lower_violations[j]:
                        distances[j] = (lcl[j] - pc[j]) / self.pc_std[j]

                max_distance = distances.max()
                score = 1 / (1 + np.exp(-max_distance))
                max_score = max(max_score, score)

        # Aggregate results
        is_anomalous = anomaly_count > 0
        anomaly_rate = anomaly_count / len(data)
        confidence = min(1.0, anomaly_rate * 2)  # Higher rate = higher confidence

        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        metadata = {
            "detection_mode": "batch",
            "total_samples": len(data),
            "anomalous_samples": anomaly_count,
            "anomaly_rate": anomaly_rate,
            "anomalous_indices": anomalous_indices[:10],  # First 10 for brevity
            "max_anomaly_score": max_score,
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

    def _check_control_limits(self, pc_scores: np.ndarray) -> Dict[str, Any]:
        """
        Check if PC scores violate control limits (Shewhart control charts).

        Args:
            pc_scores: Principal component scores for current observation

        Returns:
            Dictionary with control limit violation information
        """
        ucl = self.control_limits["ucl"]
        lcl = self.control_limits["lcl"]

        # Check violations
        upper_violations = pc_scores > ucl
        lower_violations = pc_scores < lcl
        violations = upper_violations | lower_violations

        # Calculate normalized distance from control limits
        distances = np.zeros_like(pc_scores)
        for i in range(len(pc_scores)):
            if upper_violations[i]:
                distances[i] = (pc_scores[i] - ucl[i]) / self.pc_std[i]
            elif lower_violations[i]:
                distances[i] = (lcl[i] - pc_scores[i]) / self.pc_std[i]

        max_distance = distances.max() if violations.any() else 0.0

        # Anomaly score: sigmoid of max distance
        score = 1 / (1 + np.exp(-max_distance)) if max_distance > 0 else 0.0

        return {
            "anomalous": violations.any(),
            "score": float(score),
            "violations": violations.tolist(),
            "max_distance_sigma": float(max_distance),
            "violated_components": np.where(violations)[0].tolist(),
        }

    def _detect_change_point(self, pc_scores: np.ndarray) -> Dict[str, Any]:
        """
        Detect change points using CUSUM (Cumulative Sum Control Chart).

        Args:
            pc_scores: Principal component scores for current observation

        Returns:
            Dictionary with CUSUM information
        """
        # Standardize scores
        z_scores = (pc_scores - self.pc_mean) / self.pc_std

        # Update CUSUM
        self.cusum_pos = np.maximum(0, self.cusum_pos + z_scores - self.cusum_drift)
        self.cusum_neg = np.maximum(0, self.cusum_neg - z_scores - self.cusum_drift)

        # Check thresholds
        pos_alarm = self.cusum_pos > self.cusum_threshold
        neg_alarm = self.cusum_neg > self.cusum_threshold
        alarm = pos_alarm | neg_alarm

        # Calculate score based on CUSUM values
        max_cusum = max(self.cusum_pos.max(), self.cusum_neg.max())
        score = min(max_cusum / (2 * self.cusum_threshold), 1.0)

        return {
            "anomalous": alarm.any(),
            "score": float(score),
            "positive_alarm": pos_alarm.tolist(),
            "negative_alarm": neg_alarm.tolist(),
            "max_cusum": float(max_cusum),
            "alarmed_components": np.where(alarm)[0].tolist(),
        }

    def _analyze_trend(self) -> Dict[str, Any]:
        """
        Analyze trends in PC scores using linear regression.

        Returns:
            Dictionary with trend analysis results
        """
        if len(self.history) < self.trend_window:
            return {
                "anomalous": False,
                "score": 0.0,
                "message": f"Insufficient history: {len(self.history)}/{self.trend_window}",
            }

        # Use most recent window
        recent_history = np.array(self.history[-self.trend_window :])

        # Perform linear regression for each PC
        x = np.arange(self.trend_window)
        slopes = []
        p_values = []
        significant_trends = []

        for i in range(self.n_components):
            y = recent_history[:, i]

            # Linear regression
            slope, intercept, r_value, p_value, std_err = stats.linregress(x, y)

            slopes.append(slope)
            p_values.append(p_value)

            # Check significance
            if p_value < self.trend_significance:
                # Trend is statistically significant
                # Check if slope is large relative to baseline std
                normalized_slope = abs(slope) / self.pc_std[i]
                if normalized_slope > 0.01:  # Threshold for meaningful trend
                    significant_trends.append(i)

        anomalous = len(significant_trends) > 0

        # Score based on number and strength of significant trends
        if anomalous:
            max_normalized_slope = max(
                abs(slopes[i]) / self.pc_std[i] for i in significant_trends
            )
            score = min(max_normalized_slope / 0.1, 1.0)  # Normalize to 0-1
        else:
            score = 0.0

        return {
            "anomalous": anomalous,
            "score": float(score),
            "significant_trends": significant_trends,
            "slopes": [float(s) for s in slopes],
            "p_values": [float(p) for p in p_values],
            "window_size": self.trend_window,
        }

    def _identify_affected_features(self, pc_scores: np.ndarray) -> List[str]:
        """
        Identify which original features are most affected.

        Uses PCA loadings to map PC anomalies back to original features.

        Args:
            pc_scores: Anomalous PC scores

        Returns:
            List of feature names most affected
        """
        # Get PCA components (loadings)
        components = self.pca.components_  # Shape: (n_components, n_features)

        # Calculate contribution of each feature to anomaly
        # Anomalous PCs have high absolute deviation from mean
        pc_deviations = np.abs(pc_scores - self.pc_mean)

        # Weight by explained variance
        weighted_deviations = pc_deviations * self.pca.explained_variance_ratio_

        # Project back to feature space
        feature_contributions = np.abs(components.T @ weighted_deviations)

        # Get top features
        top_indices = np.argsort(feature_contributions)[::-1][:5]
        affected_features = [self.feature_names[i] for i in top_indices]

        return affected_features

    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get importance scores for each feature based on PCA loadings.

        Returns:
            Dictionary mapping feature names to importance scores
        """
        self.check_fitted()

        # Calculate feature importance as sum of absolute loadings weighted by variance
        components = self.pca.components_
        variance_ratios = self.pca.explained_variance_ratio_

        importance = np.sum(
            np.abs(components) * variance_ratios[:, np.newaxis], axis=0
        )

        # Normalize to sum to 1
        importance = importance / importance.sum()

        return {
            feature: float(score)
            for feature, score in zip(self.feature_names, importance)
        }

    def reset_cusum(self) -> None:
        """Reset CUSUM statistics (e.g., after confirmed anomaly)."""
        if self.is_fitted:
            self.cusum_pos = np.zeros(self.n_components)
            self.cusum_neg = np.zeros(self.n_components)
            logger.info("CUSUM statistics reset")

    def get_control_chart_data(self) -> Dict[str, Any]:
        """
        Get data for plotting control charts.

        Returns:
            Dictionary with control chart plotting data
        """
        self.check_fitted()

        return {
            "pc_mean": self.pc_mean.tolist(),
            "pc_std": self.pc_std.tolist(),
            "ucl": self.control_limits["ucl"].tolist(),
            "lcl": self.control_limits["lcl"].tolist(),
            "history": [pc.tolist() for pc in self.history],
            "timestamps": [ts.isoformat() for ts in self.history_timestamps],
            "n_components": self.n_components,
        }
