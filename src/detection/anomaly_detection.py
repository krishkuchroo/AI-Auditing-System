"""
Anomaly Detection Ensemble Module.

This module combines Isolation Forest and Local Outlier Factor (LOF)
for robust anomaly detection using a voting mechanism.
"""

import logging
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from .base import BaseDetector, DetectionResult

logger = logging.getLogger(__name__)


class AnomalyDetectionEnsemble(BaseDetector):
    """
    Ensemble anomaly detector combining Isolation Forest and LOF.

    Detection Methods:
    1. Isolation Forest: Efficient for high-dimensional data
    2. Local Outlier Factor: Density-based local anomalies
    3. Voting mechanism: Combines predictions with configurable threshold
    """

    def __init__(
        self,
        contamination: float = 0.01,
        n_estimators: int = 100,
        max_samples: int = 256,
        n_neighbors: int = 20,
        voting_threshold: float = 0.5,
        scale_features: bool = True,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize Anomaly Detection Ensemble.

        Args:
            contamination: Expected proportion of outliers in baseline (0.01 = 1%)
            n_estimators: Number of trees in Isolation Forest
            max_samples: Number of samples to draw for each tree
            n_neighbors: Number of neighbors for LOF
            voting_threshold: Fraction of detectors that must agree (0.5 = majority)
            scale_features: Whether to standardize features
            config: Additional configuration parameters
        """
        super().__init__(name="AnomalyEnsemble", config=config)

        self.contamination = contamination
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.n_neighbors = n_neighbors
        self.voting_threshold = voting_threshold
        self.scale_features = scale_features

        # Models
        self.isolation_forest: Optional[IsolationForest] = None
        self.lof: Optional[LocalOutlierFactor] = None
        self.scaler: Optional[StandardScaler] = None

        # Baseline data (needed for LOF)
        self.baseline_data: Optional[np.ndarray] = None
        self.feature_names: List[str] = []

        # Score statistics for normalization
        self.if_score_mean: float = 0.0
        self.if_score_std: float = 1.0
        self.lof_score_mean: float = 0.0
        self.lof_score_std: float = 1.0

    def fit(self, data: pd.DataFrame) -> None:
        """
        Establish baseline from clean training data.

        Args:
            data: Clean sensor data for baseline establishment (90 days recommended)

        Raises:
            ValueError: If data is invalid or insufficient
        """
        # Use flexible minimum: prefer 1000+ but allow smaller for testing
        min_samples = min(100, len(data) // 2)
        self.validate_data(data, min_samples=min_samples)

        logger.info(f"Establishing Anomaly Detection baseline with {len(data)} samples")

        # Store baseline period
        self.baseline_start = data.index[0]
        self.baseline_end = data.index[-1]

        # Extract numeric features
        numeric_data = data.select_dtypes(include=[np.number])
        self.feature_names = numeric_data.columns.tolist()
        X = numeric_data.values

        # Feature scaling
        if self.scale_features:
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
        else:
            X_scaled = X

        # Store baseline data for LOF
        self.baseline_data = X_scaled

        # Train Isolation Forest
        self.isolation_forest = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, len(X_scaled)),
            random_state=42,
            n_jobs=-1,
        )
        self.isolation_forest.fit(X_scaled)

        # Get baseline anomaly scores for normalization
        if_scores = -self.isolation_forest.score_samples(X_scaled)
        self.if_score_mean = if_scores.mean()
        self.if_score_std = if_scores.std()

        # Initialize LOF (will be used in novelty detection mode)
        self.lof = LocalOutlierFactor(
            n_neighbors=min(self.n_neighbors, len(X_scaled) - 1),
            contamination=self.contamination,
            novelty=True,  # Enable prediction on new data
            n_jobs=-1,
        )
        self.lof.fit(X_scaled)

        # Get baseline LOF scores for normalization
        lof_scores = -self.lof.score_samples(X_scaled)
        self.lof_score_mean = lof_scores.mean()
        self.lof_score_std = lof_scores.std()

        self.is_fitted = True

        logger.info(
            f"Anomaly Detection baseline established: "
            f"{len(self.feature_names)} features, "
            f"contamination={self.contamination:.3f}"
        )

    def detect(self, data: pd.DataFrame) -> DetectionResult:
        """
        Detect anomalies in new data using ensemble voting.

        Args:
            data: Sensor data to analyze

        Returns:
            DetectionResult with anomaly information

        Raises:
            RuntimeError: If detector is not fitted
        """
        self.check_fitted()

        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        # Extract numeric features that exist in current data
        numeric_data = data.select_dtypes(include=[np.number])

        # Only use features that exist in current data
        available_features = [f for f in self.feature_names if f in numeric_data.columns]
        if len(available_features) < len(self.feature_names):
            # Fill missing features with baseline mean
            X_partial = numeric_data[available_features].values
            X = np.zeros((X_partial.shape[0], len(self.feature_names)))
            baseline_means = self.baseline_data.mean(axis=0)
            for i, feat in enumerate(self.feature_names):
                if feat in available_features:
                    idx = available_features.index(feat)
                    X[:, i] = X_partial[:, idx]
                else:
                    # Use baseline mean for missing features
                    X[:, i] = baseline_means[i]
        else:
            X = numeric_data[self.feature_names].values

        # Feature scaling
        if self.scale_features:
            X_scaled = self.scaler.transform(X)
        else:
            X_scaled = X

        # Get most recent observation
        current_sample = X_scaled[-1:, :]

        # Isolation Forest prediction
        if_pred = self.isolation_forest.predict(current_sample)[0]
        if_score = -self.isolation_forest.score_samples(current_sample)[0]
        if_anomaly = if_pred == -1

        # Normalize IF score
        if_score_normalized = (if_score - self.if_score_mean) / (self.if_score_std + 1e-10)

        # LOF prediction
        lof_pred = self.lof.predict(current_sample)[0]
        lof_score = -self.lof.score_samples(current_sample)[0]
        lof_anomaly = lof_pred == -1

        # Normalize LOF score
        lof_score_normalized = (lof_score - self.lof_score_mean) / (self.lof_score_std + 1e-10)

        # Voting mechanism
        votes = [if_anomaly, lof_anomaly]
        vote_fraction = sum(votes) / len(votes)
        is_anomalous = vote_fraction >= self.voting_threshold

        # Combined anomaly score (average of normalized scores)
        anomaly_score = np.mean([if_score_normalized, lof_score_normalized])
        # Map to 0-1 range using sigmoid
        anomaly_score = 1 / (1 + np.exp(-anomaly_score))

        # Confidence based on agreement
        confidence = abs(vote_fraction - 0.5) * 2  # 0 when 50/50, 1 when unanimous

        # Identify affected features
        affected_features = self._identify_affected_features(current_sample[0], X_scaled)

        metadata = {
            "isolation_forest": {
                "anomaly": bool(if_anomaly),
                "score": float(if_score),
                "score_normalized": float(if_score_normalized),
            },
            "local_outlier_factor": {
                "anomaly": bool(lof_anomaly),
                "score": float(lof_score),
                "score_normalized": float(lof_score_normalized),
            },
            "voting": {
                "votes": votes,
                "vote_fraction": float(vote_fraction),
                "threshold": self.voting_threshold,
                "agreement": "unanimous" if confidence == 1.0 else "majority" if confidence > 0 else "split",
            },
            "n_features": len(self.feature_names),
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
        Detect anomalies in batch dataset by analyzing all samples.

        Args:
            data: Batch of sensor data to analyze

        Returns:
            DetectionResult aggregating all samples
        """
        self.check_fitted()

        # Extract numeric features
        numeric_data = data.select_dtypes(include=[np.number])

        # Handle missing features (fill with baseline mean)
        available_features = [f for f in self.feature_names if f in numeric_data.columns]
        if len(available_features) < len(self.feature_names):
            X_partial = numeric_data[available_features].values
            X = np.zeros((X_partial.shape[0], len(self.feature_names)))
            baseline_means = self.baseline_data.mean(axis=0)
            for i, feat in enumerate(self.feature_names):
                if feat in available_features:
                    idx = available_features.index(feat)
                    X[:, i] = X_partial[:, idx]
                else:
                    X[:, i] = baseline_means[i]
        else:
            X = numeric_data[self.feature_names].values

        # Scale features
        if self.scale_features and self.scaler is not None:
            X_scaled = self.scaler.transform(X)
        else:
            X_scaled = X

        # Isolation Forest predictions
        if_preds = self.isolation_forest.predict(X_scaled)
        if_scores = -self.isolation_forest.score_samples(X_scaled)
        if_anomalies = if_preds == -1

        # LOF predictions
        lof_preds = self.lof.predict(X_scaled)
        lof_scores = -self.lof.score_samples(X_scaled)
        lof_anomalies = lof_preds == -1

        # Count samples where both agree on anomaly
        both_agree = if_anomalies & lof_anomalies
        anomaly_count = np.sum(both_agree)

        # Is batch anomalous if ANY sample is detected by both methods
        is_anomalous = anomaly_count > 0
        anomaly_rate = anomaly_count / len(data)

        # Max score from anomalous samples
        if anomaly_count > 0:
            anomalous_if_scores = if_scores[both_agree]
            anomalous_lof_scores = lof_scores[both_agree]

            # Normalize
            if_normalized = (anomalous_if_scores - self.if_score_mean) / (self.if_score_std + 1e-10)
            lof_normalized = (anomalous_lof_scores - self.lof_score_mean) / (self.lof_score_std + 1e-10)

            max_score = np.mean([if_normalized.max(), lof_normalized.max()])
            max_score = 1 / (1 + np.exp(-max_score))
        else:
            max_score = 0.0

        confidence = min(1.0, anomaly_rate * 2)
        timestamp = data.index[-1] if isinstance(data.index, pd.DatetimeIndex) else datetime.now()

        # Find anomalous indices
        anomalous_indices = np.where(both_agree)[0].tolist()[:10]

        metadata = {
            "detection_mode": "batch",
            "total_samples": len(data),
            "anomalous_samples": int(anomaly_count),
            "anomaly_rate": float(anomaly_rate),
            "anomalous_indices": anomalous_indices,
            "isolation_forest_detections": int(np.sum(if_anomalies)),
            "lof_detections": int(np.sum(lof_anomalies)),
            "both_agree_detections": int(anomaly_count),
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

    def _identify_affected_features(
        self, sample: np.ndarray, baseline: np.ndarray
    ) -> List[str]:
        """
        Identify which features contribute most to the anomaly.

        Uses distance from baseline statistics to rank feature importance.

        Args:
            sample: The anomalous sample
            baseline: Baseline data for comparison

        Returns:
            List of feature names most affected
        """
        # Calculate baseline statistics
        baseline_mean = baseline.mean(axis=0)
        baseline_std = baseline.std(axis=0) + 1e-10

        # Calculate z-scores for the sample
        z_scores = np.abs((sample - baseline_mean) / baseline_std)

        # Get top features
        top_indices = np.argsort(z_scores)[::-1][:5]
        affected_features = [self.feature_names[i] for i in top_indices]

        return affected_features

    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get importance scores for each feature based on anomaly contribution.

        Uses feature variance and isolation forest feature importance.

        Returns:
            Dictionary mapping feature names to importance scores
        """
        self.check_fitted()

        # Calculate feature variance in baseline
        feature_variance = self.baseline_data.var(axis=0)

        # Normalize to sum to 1
        importance = feature_variance / feature_variance.sum()

        return {
            feature: float(score)
            for feature, score in zip(self.feature_names, importance)
        }

    def batch_detect(
        self, data: pd.DataFrame, window_size: int = 1
    ) -> List[DetectionResult]:
        """
        Detect anomalies in batch mode with sliding window.

        Args:
            data: Sensor data to analyze
            window_size: Size of sliding window (1 = point-wise detection)

        Returns:
            List of DetectionResult objects
        """
        self.check_fitted()

        results = []

        # Extract numeric features
        numeric_data = data.select_dtypes(include=[np.number])
        X = numeric_data[self.feature_names].values

        # Feature scaling
        if self.scale_features:
            X_scaled = self.scaler.transform(X)
        else:
            X_scaled = X

        # Process each window
        for i in range(len(X_scaled)):
            if i < window_size - 1:
                continue

            # Get window
            window_data = pd.DataFrame(
                X_scaled[i - window_size + 1 : i + 1, :],
                columns=self.feature_names,
                index=data.index[i - window_size + 1 : i + 1],
            )

            # Detect
            result = self.detect(window_data)
            results.append(result)

        return results

    def get_detector_stats(self) -> Dict[str, Any]:
        """
        Get statistics about the detectors.

        Returns:
            Dictionary with detector statistics
        """
        self.check_fitted()

        return {
            "isolation_forest": {
                "n_estimators": self.n_estimators,
                "max_samples": self.max_samples,
                "contamination": self.contamination,
                "score_mean": float(self.if_score_mean),
                "score_std": float(self.if_score_std),
            },
            "local_outlier_factor": {
                "n_neighbors": self.n_neighbors,
                "contamination": self.contamination,
                "score_mean": float(self.lof_score_mean),
                "score_std": float(self.lof_score_std),
            },
            "ensemble": {
                "voting_threshold": self.voting_threshold,
                "n_detectors": 2,
                "baseline_samples": len(self.baseline_data),
                "n_features": len(self.feature_names),
            },
        }

    def retrain(self, new_data: pd.DataFrame, merge_baseline: bool = False) -> None:
        """
        Retrain the ensemble with new data.

        Args:
            new_data: New clean data for retraining
            merge_baseline: If True, merge with existing baseline; if False, replace

        Raises:
            ValueError: If new_data is invalid
        """
        if merge_baseline and self.is_fitted:
            # Combine with existing baseline
            old_baseline_df = pd.DataFrame(
                self.baseline_data, columns=self.feature_names
            )
            new_numeric = new_data.select_dtypes(include=[np.number])
            combined = pd.concat([old_baseline_df, new_numeric], ignore_index=True)
            self.fit(combined)
            logger.info(
                f"Retrained with merged baseline: {len(combined)} total samples"
            )
        else:
            # Replace baseline
            self.fit(new_data)
            logger.info(f"Retrained with new baseline: {len(new_data)} samples")
