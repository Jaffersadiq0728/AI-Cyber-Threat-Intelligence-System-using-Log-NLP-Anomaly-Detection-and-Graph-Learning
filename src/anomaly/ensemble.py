"""
Ensemble Anomaly Detector
=========================
Combines Isolation Forest, Autoencoder, and One-Class SVM
using weighted soft-voting for robust anomaly detection.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np

from src.anomaly.isolation_forest import IsolationForestDetector
from src.anomaly.autoencoder import AutoencoderDetector
from src.anomaly.one_class_svm import OneClassSVMDetector


class EnsembleDetector:
    """
    Weighted ensemble of anomaly detectors.
    Normalizes scores from all detectors into [0, 1] range
    and produces a unified anomaly confidence score.
    """

    def __init__(self, config: dict):
        ad_cfg = config["anomaly_detection"]
        models_dir = config["paths"]["models_dir"]

        # Initialize detectors
        iso_cfg = ad_cfg["isolation_forest"]
        self.iso_forest = IsolationForestDetector(
            n_estimators=iso_cfg["n_estimators"],
            contamination=iso_cfg["contamination"],
            random_state=iso_cfg["random_state"],
            models_dir=models_dir,
        )

        ae_cfg = ad_cfg["autoencoder"]
        self.autoencoder = AutoencoderDetector(
            encoding_dim=ae_cfg["encoding_dim"],
            epochs=ae_cfg["epochs"],
            batch_size=ae_cfg["batch_size"],
            learning_rate=ae_cfg["learning_rate"],
            threshold_percentile=ae_cfg["threshold_percentile"],
            models_dir=models_dir,
        )

        svm_cfg = ad_cfg["one_class_svm"]
        self.ocsvm = OneClassSVMDetector(
            kernel=svm_cfg["kernel"],
            nu=svm_cfg["nu"],
            gamma=svm_cfg["gamma"],
            models_dir=models_dir,
        )

        # Ensemble config
        ens_cfg = ad_cfg["ensemble"]
        self.voting = ens_cfg["voting"]  # "soft" or "hard"
        self.weights = np.array(ens_cfg["weights"])  # [IsoForest, AE, SVM]
        self.weights = self.weights / self.weights.sum()  # normalize

    def fit(self, X: np.ndarray) -> "EnsembleDetector":
        """Train all detectors on the feature matrix."""
        print("=" * 60)
        print("[Ensemble] Training Isolation Forest...")
        self.iso_forest.fit(X)

        print("[Ensemble] Training Autoencoder...")
        self.autoencoder.fit(X)

        print("[Ensemble] Training One-Class SVM...")
        self.ocsvm.fit(X)

        print("=" * 60)
        print("[Ensemble] All detectors trained successfully")
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Returns weighted ensemble anomaly scores in [0, 1].
        Higher = more anomalous.
        """
        scores_iso = self.iso_forest.score_samples(X)
        scores_ae = self.autoencoder.score_samples(X)
        scores_svm = self.ocsvm.score_samples(X)

        # Weighted average
        ensemble_scores = (
            self.weights[0] * scores_iso +
            self.weights[1] * scores_ae +
            self.weights[2] * scores_svm
        )
        return ensemble_scores

    def predict(self, X: np.ndarray, threshold: float = 0.5) -> np.ndarray:
        """
        Predict anomalies using ensemble scores.
        Returns 1 for normal, -1 for anomaly.
        """
        if self.voting == "soft":
            scores = self.score_samples(X)
            return np.where(scores >= threshold, -1, 1)
        else:
            # Hard voting
            pred_iso = self.iso_forest.predict(X)
            pred_ae = self.autoencoder.predict(X)
            pred_svm = self.ocsvm.predict(X)

            votes = np.stack([pred_iso, pred_ae, pred_svm], axis=1)
            # Majority vote: if >=2 say anomaly (-1), it's anomaly
            majority = np.sum(votes == -1, axis=1) >= 2
            return np.where(majority, -1, 1)

    def evaluate(self, X: np.ndarray, y_true: np.ndarray) -> Dict:
        """Comprehensive evaluation of all detectors + ensemble."""
        from sklearn.metrics import (
            precision_score, recall_score, f1_score, roc_auc_score,
            confusion_matrix,
        )

        results = {
            "individual": {
                "isolation_forest": self.iso_forest.evaluate(X, y_true),
                "autoencoder": self.autoencoder.evaluate(X, y_true),
                "one_class_svm": self.ocsvm.evaluate(X, y_true),
            }
        }

        # Ensemble metrics
        scores = self.score_samples(X)
        y_pred = self.predict(X)

        y_true_bin = (y_true == -1).astype(int)
        y_pred_bin = (y_pred == -1).astype(int)

        ensemble_metrics = {
            "model": "Ensemble",
            "voting": self.voting,
            "weights": self.weights.tolist(),
            "precision": float(precision_score(y_true_bin, y_pred_bin, zero_division=0)),
            "recall": float(recall_score(y_true_bin, y_pred_bin, zero_division=0)),
            "f1_score": float(f1_score(y_true_bin, y_pred_bin, zero_division=0)),
            "confusion_matrix": confusion_matrix(y_true_bin, y_pred_bin).tolist(),
        }

        try:
            ensemble_metrics["roc_auc"] = float(roc_auc_score(y_true_bin, scores))
        except ValueError:
            ensemble_metrics["roc_auc"] = 0.0

        # False positive rate
        cm = ensemble_metrics["confusion_matrix"]
        tn, fp = cm[0][0], cm[0][1]
        ensemble_metrics["false_positive_rate"] = float(fp / (fp + tn + 1e-10))

        results["ensemble"] = ensemble_metrics
        return results

    def get_anomaly_details(self, X: np.ndarray) -> Dict:
        """Get per-detector scores for detailed analysis."""
        return {
            "isolation_forest_scores": self.iso_forest.score_samples(X).tolist(),
            "autoencoder_scores": self.autoencoder.score_samples(X).tolist(),
            "one_class_svm_scores": self.ocsvm.score_samples(X).tolist(),
            "ensemble_scores": self.score_samples(X).tolist(),
        }
