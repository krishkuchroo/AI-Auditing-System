"""
Detection modules for AI auditing system.

This package contains three detection modules:
1. Statistical Process Control (SPC)
2. Anomaly Detection Ensemble (Isolation Forest + LOF)
3. Physics-Based Validation
"""

from .base import BaseDetector, DetectionResult
from .statistical_process_control import StatisticalProcessControl
from .anomaly_detection import AnomalyDetectionEnsemble
from .physics_validation import PhysicsBasedValidation

__all__ = [
    "BaseDetector",
    "DetectionResult",
    "StatisticalProcessControl",
    "AnomalyDetectionEnsemble",
    "PhysicsBasedValidation",
]
