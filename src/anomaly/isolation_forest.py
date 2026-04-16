"""
Isolation Forest Detector
=========================
Wrapper around sklearn IsolationForest for log anomaly detection.
"""

import os
import pickle
from typing import Dict, Optional, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest as SklearnIF


class IsolationForestDetector:
    """Isolation Forest anomaly detector for security logs."""

    def __init__(self, n_estimators: int = 200,
                 contamination: float = 0.05,
                 random_state: int = 42,
                 models_dir: str = "models"):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.models_dir = models_dir
        os.makedirs(models_dir, exist_ok=True)

        self.model: Optional[SklearnIF] = None

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        """Fit the Isolation Forest on feature matrix."""
        self.model = SklearnIF(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
            warm_start=False,
        )
        self.model.fit(X)

        # Save model
        path = os.path.join(self.models_dir, "isolation_forest.pkl")
        with open(path, "wb") as f:
            pickle.dump(self.model, f)

        print(f"[IsolationForest] Fitted on {X.shape[0]} samples, "
              f"{X.shape[1]} features")
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Returns binary predictions: 1 = normal, -1 = anomaly."""
        self._ensure_loaded()
        return self.model.predict(X)

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly scores in [0, 1] range.
        Higher = more anomalous.
        """
        self._ensure_loaded()
        raw_scores = self.model.score_samples(X)
        # sklearn returns negative values; more negative = more anomalous
        # Normalize to [0, 1] where 1 = most anomalous
        normalized = 1 - (raw_scores - raw_scores.min()) / (
            raw_scores.max() - raw_scores.min() + 1e-10
        )
        return normalized

    def evaluate(self, X: np.ndarray, y_true: np.ndarray) -> Dict:
        """Evaluate on labeled data. y_true: 1=normal, -1=anomaly."""
        from sklearn.metrics import (
            precision_score, recall_score, f1_score, roc_auc_score,
            confusion_matrix,
        )

        y_pred = self.predict(X)
        scores = self.score_samples(X)

        # Convert labels: 1->0 (normal), -1->1 (anomaly) for metrics
        y_true_bin = (y_true == -1).astype(int)
        y_pred_bin = (y_pred == -1).astype(int)

        metrics = {
            "model": "IsolationForest",
            "precision": float(precision_score(y_true_bin, y_pred_bin, zero_division=0)),
            "recall": float(recall_score(y_true_bin, y_pred_bin, zero_division=0)),
            "f1_score": float(f1_score(y_true_bin, y_pred_bin, zero_division=0)),
            "confusion_matrix": confusion_matrix(y_true_bin, y_pred_bin).tolist(),
        }

        try:
            metrics["roc_auc"] = float(roc_auc_score(y_true_bin, scores))
        except ValueError:
            metrics["roc_auc"] = 0.0

        return metrics

    def _ensure_loaded(self):
        if self.model is None:
            path = os.path.join(self.models_dir, "isolation_forest.pkl")
            with open(path, "rb") as f:
                self.model = pickle.load(f)
