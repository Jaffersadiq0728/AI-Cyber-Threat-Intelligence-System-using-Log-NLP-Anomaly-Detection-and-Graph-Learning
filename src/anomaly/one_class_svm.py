"""
One-Class SVM Detector
======================
Wrapper around sklearn OneClassSVM for log anomaly detection.
"""

import os
import pickle
from typing import Dict, Optional

import numpy as np
from sklearn.svm import OneClassSVM as SklearnOCSVM
from sklearn.preprocessing import StandardScaler


class OneClassSVMDetector:
    """One-Class SVM anomaly detector for security logs."""

    def __init__(self, kernel: str = "rbf", nu: float = 0.05,
                 gamma: str = "auto", models_dir: str = "models"):
        self.kernel = kernel
        self.nu = nu
        self.gamma = gamma
        self.models_dir = models_dir
        os.makedirs(models_dir, exist_ok=True)

        self.model: Optional[SklearnOCSVM] = None
        self.scaler: Optional[StandardScaler] = None

    def fit(self, X: np.ndarray) -> "OneClassSVMDetector":
        """Fit One-Class SVM. Scales data internally."""
        # Scale data for SVM
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Subsample if dataset is very large (SVM scales poorly)
        max_samples = 5000
        if len(X_scaled) > max_samples:
            idx = np.random.RandomState(42).choice(len(X_scaled), max_samples, replace=False)
            X_fit = X_scaled[idx]
            print(f"[OneClassSVM] Subsampled {max_samples}/{len(X_scaled)} for fitting")
        else:
            X_fit = X_scaled

        self.model = SklearnOCSVM(
            kernel=self.kernel,
            nu=self.nu,
            gamma=self.gamma,
        )
        self.model.fit(X_fit)

        # Save
        with open(os.path.join(self.models_dir, "ocsvm.pkl"), "wb") as f:
            pickle.dump({"model": self.model, "scaler": self.scaler}, f)

        print(f"[OneClassSVM] Fitted on {X_fit.shape[0]} samples")
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Returns 1 for normal, -1 for anomaly."""
        self._ensure_loaded()
        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly scores in [0, 1] range.
        Higher = more anomalous.
        """
        self._ensure_loaded()
        X_scaled = self.scaler.transform(X)
        raw_scores = self.model.decision_function(X_scaled)
        # More negative = more anomalous → invert and normalize
        normalized = 1 - (raw_scores - raw_scores.min()) / (
            raw_scores.max() - raw_scores.min() + 1e-10
        )
        return normalized

    def evaluate(self, X: np.ndarray, y_true: np.ndarray) -> Dict:
        """Evaluate on labeled data."""
        from sklearn.metrics import (
            precision_score, recall_score, f1_score, roc_auc_score,
            confusion_matrix,
        )

        y_pred = self.predict(X)
        scores = self.score_samples(X)

        y_true_bin = (y_true == -1).astype(int)
        y_pred_bin = (y_pred == -1).astype(int)

        metrics = {
            "model": "OneClassSVM",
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
            path = os.path.join(self.models_dir, "ocsvm.pkl")
            with open(path, "rb") as f:
                data = pickle.load(f)
                self.model = data["model"]
                self.scaler = data["scaler"]
