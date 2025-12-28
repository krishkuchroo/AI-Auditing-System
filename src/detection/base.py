"""
Base detector interface for all detection modules.

This module defines the abstract base class that all detection modules
must implement to ensure consistent interfaces and behavior.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Any
import pandas as pd
import numpy as np


@dataclass
class DetectionResult:
    """Result from a detection module."""

    detector_name: str
    timestamp: datetime
    is_anomalous: bool
    anomaly_score: float
    confidence: float
    affected_features: List[str]
    metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary for logging."""
        return {
            "detector_name": self.detector_name,
            "timestamp": self.timestamp.isoformat(),
            "is_anomalous": self.is_anomalous,
            "anomaly_score": self.anomaly_score,
            "confidence": self.confidence,
            "affected_features": self.affected_features,
            "metadata": self.metadata,
        }


class BaseDetector(ABC):
    """Abstract base class for all detection modules."""

    def __init__(self, name: str, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the detector.

        Args:
            name: Name of the detector
            config: Optional configuration parameters
        """
        self.name = name
        self.config = config or {}
        self.is_fitted = False
        self.baseline_start: Optional[datetime] = None
        self.baseline_end: Optional[datetime] = None

    @abstractmethod
    def fit(self, data: pd.DataFrame) -> None:
        """
        Establish baseline from clean training data.

        Args:
            data: Clean sensor data for baseline establishment

        Raises:
            ValueError: If data is invalid or insufficient
        """
        pass

    @abstractmethod
    def detect(self, data: pd.DataFrame) -> DetectionResult:
        """
        Detect anomalies in new data.

        Args:
            data: Sensor data to analyze

        Returns:
            DetectionResult containing anomaly information

        Raises:
            RuntimeError: If detector is not fitted
            ValueError: If data is invalid
        """
        pass

    @abstractmethod
    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get importance scores for each feature.

        Returns:
            Dictionary mapping feature names to importance scores
        """
        pass

    def validate_data(self, data: pd.DataFrame, min_samples: int = 100) -> None:
        """
        Validate input data format and quality.

        Args:
            data: DataFrame to validate
            min_samples: Minimum required number of samples

        Raises:
            ValueError: If data is invalid
        """
        if data is None or len(data) == 0:
            raise ValueError("Data cannot be empty")

        if len(data) < min_samples:
            raise ValueError(
                f"Insufficient data: {len(data)} samples, need at least {min_samples}"
            )

        if data.isnull().any().any():
            raise ValueError("Data contains missing values")

        if not isinstance(data.index, pd.DatetimeIndex):
            raise ValueError("Data must have DatetimeIndex")

    def check_fitted(self) -> None:
        """
        Check if detector has been fitted.

        Raises:
            RuntimeError: If detector is not fitted
        """
        if not self.is_fitted:
            raise RuntimeError(
                f"Detector '{self.name}' must be fitted before detection. "
                "Call fit() with baseline data first."
            )

    def get_baseline_info(self) -> Dict[str, Any]:
        """
        Get information about the baseline period.

        Returns:
            Dictionary with baseline metadata
        """
        return {
            "is_fitted": self.is_fitted,
            "baseline_start": self.baseline_start.isoformat() if self.baseline_start else None,
            "baseline_end": self.baseline_end.isoformat() if self.baseline_end else None,
            "baseline_duration_days": (
                (self.baseline_end - self.baseline_start).days
                if self.baseline_start and self.baseline_end
                else None
            ),
        }
