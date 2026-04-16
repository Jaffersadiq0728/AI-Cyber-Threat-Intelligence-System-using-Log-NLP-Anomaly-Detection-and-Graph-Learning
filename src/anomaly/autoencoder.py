"""
Autoencoder Detector
====================
PyTorch-based Autoencoder for anomaly detection via reconstruction error.
High reconstruction error indicates anomalous log entries.
"""

import os
from typing import Dict, Optional

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset


class AutoencoderNetwork(nn.Module):
    """Symmetric autoencoder network."""

    def __init__(self, input_dim: int, encoding_dim: int = 32):
        super().__init__()
        mid = (input_dim + encoding_dim) // 2

        self.encoder = nn.Sequential(
            nn.Linear(input_dim, mid),
            nn.BatchNorm1d(mid),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(mid, encoding_dim),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(encoding_dim, mid),
            nn.BatchNorm1d(mid),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(mid, input_dim),
        )

    def forward(self, x):
        z = self.encoder(x)
        x_hat = self.decoder(z)
        return x_hat

    def encode(self, x):
        return self.encoder(x)


class AutoencoderDetector:
    """Autoencoder-based anomaly detector using reconstruction error."""

    def __init__(self, encoding_dim: int = 32, epochs: int = 50,
                 batch_size: int = 256, learning_rate: float = 0.001,
                 threshold_percentile: float = 95,
                 models_dir: str = "models"):
        self.encoding_dim = encoding_dim
        self.epochs = epochs
        self.batch_size = batch_size
        self.lr = learning_rate
        self.threshold_percentile = threshold_percentile
        self.models_dir = models_dir
        os.makedirs(models_dir, exist_ok=True)

        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model: Optional[AutoencoderNetwork] = None
        self.threshold: float = 0.0
        self._input_dim: int = 0

    def fit(self, X: np.ndarray) -> "AutoencoderDetector":
        """Train autoencoder on normal data."""
        self._input_dim = X.shape[1]
        self.model = AutoencoderNetwork(self._input_dim, self.encoding_dim).to(self.device)

        dataset = TensorDataset(torch.FloatTensor(X))
        loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True)

        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr)
        criterion = nn.MSELoss()

        self.model.train()
        for epoch in range(self.epochs):
            total_loss = 0
            for (batch,) in loader:
                batch = batch.to(self.device)
                x_hat = self.model(batch)
                loss = criterion(x_hat, batch)
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()
                total_loss += loss.item()

            if (epoch + 1) % 10 == 0:
                avg_loss = total_loss / len(loader)
                print(f"[Autoencoder] Epoch {epoch+1}/{self.epochs} - Loss: {avg_loss:.6f}")

        # Compute threshold on training data
        errors = self._compute_errors(X)
        self.threshold = float(np.percentile(errors, self.threshold_percentile))
        print(f"[Autoencoder] Threshold (p{self.threshold_percentile}): {self.threshold:.6f}")

        # Save
        torch.save({
            "model_state": self.model.state_dict(),
            "input_dim": self._input_dim,
            "encoding_dim": self.encoding_dim,
            "threshold": self.threshold,
        }, os.path.join(self.models_dir, "autoencoder.pt"))

        return self

    def _compute_errors(self, X: np.ndarray) -> np.ndarray:
        """Compute per-sample reconstruction errors."""
        self.model.eval()
        with torch.no_grad():
            x_tensor = torch.FloatTensor(X).to(self.device)
            x_hat = self.model(x_tensor)
            errors = torch.mean((x_tensor - x_hat) ** 2, dim=1).cpu().numpy()
        return errors

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly scores in [0, 1] range.
        Higher = more anomalous.
        """
        self._ensure_loaded()
        errors = self._compute_errors(X)
        # Normalize using threshold as reference
        normalized = errors / (2 * self.threshold + 1e-10)
        return np.clip(normalized, 0, 1)

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Returns 1 for normal, -1 for anomaly."""
        self._ensure_loaded()
        errors = self._compute_errors(X)
        predictions = np.where(errors > self.threshold, -1, 1)
        return predictions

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
            "model": "Autoencoder",
            "precision": float(precision_score(y_true_bin, y_pred_bin, zero_division=0)),
            "recall": float(recall_score(y_true_bin, y_pred_bin, zero_division=0)),
            "f1_score": float(f1_score(y_true_bin, y_pred_bin, zero_division=0)),
            "threshold": self.threshold,
            "confusion_matrix": confusion_matrix(y_true_bin, y_pred_bin).tolist(),
        }

        try:
            metrics["roc_auc"] = float(roc_auc_score(y_true_bin, scores))
        except ValueError:
            metrics["roc_auc"] = 0.0

        return metrics

    def _ensure_loaded(self):
        if self.model is None:
            path = os.path.join(self.models_dir, "autoencoder.pt")
            checkpoint = torch.load(path, map_location=self.device, weights_only=False)
            self._input_dim = checkpoint["input_dim"]
            self.encoding_dim = checkpoint["encoding_dim"]
            self.threshold = checkpoint["threshold"]
            self.model = AutoencoderNetwork(self._input_dim, self.encoding_dim).to(self.device)
            self.model.load_state_dict(checkpoint["model_state"])
            self.model.eval()
