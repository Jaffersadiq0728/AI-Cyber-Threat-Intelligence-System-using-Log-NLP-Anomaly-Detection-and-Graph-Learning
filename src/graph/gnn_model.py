"""
Graph Neural Network Models
============================
Implements GraphSAGE, GCN, and GAT architectures using PyTorch Geometric
for node classification on security interaction graphs.

Node labels: normal / suspicious / attacker / victim
"""

import os
from typing import Dict, Optional

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    from torch_geometric.data import Data
    from torch_geometric.nn import SAGEConv, GCNConv, GATConv
    HAS_PYG = True
except ImportError:
    HAS_PYG = False
    print("[GNN] Warning: torch_geometric not installed. GNN features disabled.")


# ------------------------------------------------------------------
# Model Definitions
# ------------------------------------------------------------------
if HAS_PYG:
    class GraphSAGEModel(nn.Module):
        """GraphSAGE for node classification."""
        def __init__(self, in_channels: int, hidden_channels: int,
                     out_channels: int, num_layers: int = 3, dropout: float = 0.3):
            super().__init__()
            self.convs = nn.ModuleList()
            self.bns = nn.ModuleList()
            self.convs.append(SAGEConv(in_channels, hidden_channels))
            self.bns.append(nn.BatchNorm1d(hidden_channels))
            for _ in range(num_layers - 2):
                self.convs.append(SAGEConv(hidden_channels, hidden_channels))
                self.bns.append(nn.BatchNorm1d(hidden_channels))
            self.convs.append(SAGEConv(hidden_channels, out_channels))
            self.dropout = dropout

        def forward(self, x, edge_index):
            for i, conv in enumerate(self.convs[:-1]):
                x = conv(x, edge_index)
                x = self.bns[i](x)
                x = F.relu(x)
                x = F.dropout(x, p=self.dropout, training=self.training)
            x = self.convs[-1](x, edge_index)
            return x


    class GCNModel(nn.Module):
        """Graph Convolutional Network."""
        def __init__(self, in_channels: int, hidden_channels: int,
                     out_channels: int, num_layers: int = 3, dropout: float = 0.3):
            super().__init__()
            self.convs = nn.ModuleList()
            self.convs.append(GCNConv(in_channels, hidden_channels))
            for _ in range(num_layers - 2):
                self.convs.append(GCNConv(hidden_channels, hidden_channels))
            self.convs.append(GCNConv(hidden_channels, out_channels))
            self.dropout = dropout

        def forward(self, x, edge_index):
            for conv in self.convs[:-1]:
                x = conv(x, edge_index)
                x = F.relu(x)
                x = F.dropout(x, p=self.dropout, training=self.training)
            x = self.convs[-1](x, edge_index)
            return x


    class GATModel(nn.Module):
        """Graph Attention Network."""
        def __init__(self, in_channels: int, hidden_channels: int,
                     out_channels: int, num_layers: int = 3, dropout: float = 0.3,
                     heads: int = 4):
            super().__init__()
            self.convs = nn.ModuleList()
            self.convs.append(GATConv(in_channels, hidden_channels, heads=heads, concat=True))
            for _ in range(num_layers - 2):
                self.convs.append(GATConv(hidden_channels * heads, hidden_channels,
                                          heads=heads, concat=True))
            self.convs.append(GATConv(hidden_channels * heads, out_channels,
                                       heads=1, concat=False))
            self.dropout = dropout

        def forward(self, x, edge_index):
            for conv in self.convs[:-1]:
                x = conv(x, edge_index)
                x = F.elu(x)
                x = F.dropout(x, p=self.dropout, training=self.training)
            x = self.convs[-1](x, edge_index)
            return x


class GNNClassifier:
    """
    Wrapper for GNN training, evaluation, and inference.
    Supports GraphSAGE, GCN, and GAT models.
    """

    LABEL_MAP = {"normal": 0, "suspicious": 1, "attacker": 2, "victim": 3}
    LABEL_NAMES = {v: k for k, v in LABEL_MAP.items()}

    def __init__(self, config: dict):
        gnn_cfg = config["gnn"]
        self.hidden_channels = gnn_cfg["hidden_channels"]
        self.num_layers = gnn_cfg["num_layers"]
        self.dropout = gnn_cfg["dropout"]
        self.lr = gnn_cfg["learning_rate"]
        self.epochs = gnn_cfg["epochs"]
        self.model_type = gnn_cfg["model_type"]
        self.models_dir = config["paths"]["models_dir"]
        os.makedirs(self.models_dir, exist_ok=True)

        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model = None
        self.num_classes = len(self.LABEL_MAP)

    def _create_model(self, in_channels: int) -> nn.Module:
        """Create GNN model based on config."""
        if not HAS_PYG:
            raise RuntimeError("torch_geometric is required for GNN models")

        if self.model_type == "GraphSAGE":
            return GraphSAGEModel(in_channels, self.hidden_channels,
                                   self.num_classes, self.num_layers, self.dropout)
        elif self.model_type == "GCN":
            return GCNModel(in_channels, self.hidden_channels,
                             self.num_classes, self.num_layers, self.dropout)
        elif self.model_type == "GAT":
            return GATModel(in_channels, self.hidden_channels,
                             self.num_classes, self.num_layers, self.dropout)
        else:
            raise ValueError(f"Unknown GNN model type: {self.model_type}")

    def prepare_data(self, node_features: np.ndarray,
                     edge_index: np.ndarray,
                     labels: list) -> "Data":
        """Create PyTorch Geometric Data object."""
        if not HAS_PYG:
            raise RuntimeError("torch_geometric is required")

        x = torch.FloatTensor(node_features)
        ei = torch.LongTensor(edge_index)
        y = torch.LongTensor([self.LABEL_MAP.get(l, 0) for l in labels])

        data = Data(x=x, edge_index=ei, y=y)
        data.num_classes = self.num_classes

        # Train/val/test split (70/15/15)
        n = len(labels)
        perm = torch.randperm(n)
        train_end = int(0.7 * n)
        val_end = int(0.85 * n)

        data.train_mask = torch.zeros(n, dtype=torch.bool)
        data.val_mask = torch.zeros(n, dtype=torch.bool)
        data.test_mask = torch.zeros(n, dtype=torch.bool)

        data.train_mask[perm[:train_end]] = True
        data.val_mask[perm[train_end:val_end]] = True
        data.test_mask[perm[val_end:]] = True

        return data

    def train(self, data) -> Dict:
        """Train the GNN model."""
        if not HAS_PYG:
            print("[GNN] Skipping training - torch_geometric not installed")
            return {"status": "skipped", "reason": "torch_geometric not installed"}

        data = data.to(self.device)
        self.model = self._create_model(data.x.shape[1]).to(self.device)

        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr, weight_decay=5e-4)
        criterion = nn.CrossEntropyLoss()

        best_val_acc = 0
        history = []

        for epoch in range(self.epochs):
            self.model.train()
            optimizer.zero_grad()

            out = self.model(data.x, data.edge_index)
            loss = criterion(out[data.train_mask], data.y[data.train_mask])
            loss.backward()
            optimizer.step()

            # Validation
            self.model.eval()
            with torch.no_grad():
                pred = out.argmax(dim=1)
                val_correct = int((pred[data.val_mask] == data.y[data.val_mask]).sum())
                val_total = int(data.val_mask.sum())
                val_acc = val_correct / val_total if val_total > 0 else 0

                train_correct = int((pred[data.train_mask] == data.y[data.train_mask]).sum())
                train_total = int(data.train_mask.sum())
                train_acc = train_correct / train_total if train_total > 0 else 0

            if val_acc > best_val_acc:
                best_val_acc = val_acc
                torch.save(self.model.state_dict(),
                           os.path.join(self.models_dir, "gnn_model.pt"))

            if (epoch + 1) % 20 == 0:
                print(f"[GNN] Epoch {epoch+1}/{self.epochs} - "
                      f"Loss: {loss.item():.4f}, "
                      f"Train Acc: {train_acc:.4f}, Val Acc: {val_acc:.4f}")

            history.append({
                "epoch": epoch + 1,
                "loss": float(loss.item()),
                "train_acc": train_acc,
                "val_acc": val_acc,
            })

        print(f"[GNN] Best validation accuracy: {best_val_acc:.4f}")
        return {"history": history, "best_val_acc": best_val_acc}

    def predict(self, data) -> np.ndarray:
        """Predict node labels."""
        if self.model is None or not HAS_PYG:
            # Return default predictions
            return np.zeros(data.x.shape[0] if HAS_PYG else 0, dtype=int)

        self.model.eval()
        data = data.to(self.device)
        with torch.no_grad():
            out = self.model(data.x, data.edge_index)
            pred = out.argmax(dim=1).cpu().numpy()
        return pred

    def get_node_scores(self, data) -> np.ndarray:
        """Get suspicion probability for each node."""
        if self.model is None or not HAS_PYG:
            return np.zeros(data.x.shape[0] if HAS_PYG else 0)

        self.model.eval()
        data = data.to(self.device)
        with torch.no_grad():
            out = self.model(data.x, data.edge_index)
            probs = F.softmax(out, dim=1).cpu().numpy()
            # Sum of suspicious + attacker + victim probabilities
            suspicion_score = 1 - probs[:, 0]  # 1 - P(normal)
        return suspicion_score
