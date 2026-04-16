"""
Graph Builder
=============
Constructs a directed graph from log events using NetworkX.
Nodes represent IPs, users, processes, and ports.
Edges represent interactions (connections, authentication, data flow).
Exports to PyTorch Geometric Data objects.
"""

import json
import os
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

import networkx as nx
import numpy as np
import pandas as pd


class GraphBuilder:
    """Builds interaction graphs from security log data."""

    def __init__(self, config: dict):
        graph_cfg = config.get("graph", {})
        self.node_types = graph_cfg.get("node_types", ["ip", "user", "process", "port"])
        self.max_nodes = graph_cfg.get("max_nodes", 500)
        self.max_edges = graph_cfg.get("max_edges", 2000)
        self.graph: Optional[nx.DiGraph] = None
        self._node_id_map: Dict[str, int] = {}

    def build_from_dataframe(self, df: pd.DataFrame,
                             anomaly_scores: Optional[np.ndarray] = None) -> nx.DiGraph:
        """
        Build a directed graph from log records.

        Nodes: source_ip, dest_ip (and optionally user, process)
        Edges: weighted by interaction frequency, colored by anomaly score
        """
        self.graph = nx.DiGraph()
        edge_weights = Counter()
        edge_anomaly = defaultdict(list)

        for idx, row in df.iterrows():
            src_ip = str(row.get("source_ip", "unknown"))
            dst_ip = str(row.get("dest_ip", "unknown"))

            if src_ip == "unknown" or dst_ip == "unknown":
                continue

            # Add nodes with attributes
            if not self.graph.has_node(src_ip):
                self.graph.add_node(src_ip, node_type="ip", role="source",
                                    events=0, label="normal")
            if not self.graph.has_node(dst_ip):
                self.graph.add_node(dst_ip, node_type="ip", role="dest",
                                    events=0, label="normal")

            # Increment event counts
            self.graph.nodes[src_ip]["events"] = self.graph.nodes[src_ip].get("events", 0) + 1
            self.graph.nodes[dst_ip]["events"] = self.graph.nodes[dst_ip].get("events", 0) + 1

            # Edge key
            edge_key = (src_ip, dst_ip)
            edge_weights[edge_key] += 1

            # Track anomaly scores per edge
            if anomaly_scores is not None and idx < len(anomaly_scores):
                edge_anomaly[edge_key].append(float(anomaly_scores[idx]))

            # Mark nodes associated with attacks
            label = str(row.get("label", "normal"))
            if label == "attack":
                self.graph.nodes[src_ip]["label"] = "suspicious"
                attack_type = str(row.get("attack_type", "unknown"))
                self.graph.nodes[src_ip]["attack_type"] = attack_type

            # Add user and process nodes if available
            username = str(row.get("username", "-"))
            if username not in ("-", "nan", "unknown", ""):
                if not self.graph.has_node(f"user:{username}"):
                    self.graph.add_node(f"user:{username}", node_type="user",
                                        events=0, label="normal")
                self.graph.add_edge(f"user:{username}", src_ip,
                                     edge_type="authenticates", weight=1)

        # Add weighted edges
        for (src, dst), weight in edge_weights.items():
            avg_anomaly = 0.0
            if (src, dst) in edge_anomaly:
                avg_anomaly = float(np.mean(edge_anomaly[(src, dst)]))

            self.graph.add_edge(src, dst,
                                weight=weight,
                                anomaly_score=avg_anomaly,
                                edge_type="connects_to")

        # Prune to max sizes
        self._prune_graph()

        print(f"[GraphBuilder] Built graph: {self.graph.number_of_nodes()} nodes, "
              f"{self.graph.number_of_edges()} edges")
        return self.graph

    def _prune_graph(self):
        """Prune graph to configured limits, keeping most active nodes."""
        if self.graph.number_of_nodes() > self.max_nodes:
            # Keep nodes with most events
            node_events = {n: d.get("events", 0) for n, d in self.graph.nodes(data=True)}
            top_nodes = sorted(node_events, key=node_events.get, reverse=True)[:self.max_nodes]
            self.graph = self.graph.subgraph(top_nodes).copy()

    def get_node_features(self) -> Tuple[np.ndarray, Dict[str, int], List[str]]:
        """
        Extract node feature matrix for GNN.

        Returns:
            features: (num_nodes, feature_dim) array
            node_map: {node_name: index}
            node_labels: list of labels per node
        """
        node_list = list(self.graph.nodes())
        self._node_id_map = {n: i for i, n in enumerate(node_list)}

        features = []
        labels = []

        type_map = {"ip": 0, "user": 1, "process": 2, "port": 3}
        role_map = {"source": 0, "dest": 1, "both": 2}

        for node in node_list:
            data = self.graph.nodes[node]
            feat = [
                type_map.get(data.get("node_type", "ip"), 0),
                role_map.get(data.get("role", "source"), 0),
                data.get("events", 0),
                self.graph.degree(node),
                self.graph.in_degree(node),
                self.graph.out_degree(node),
            ]
            features.append(feat)
            labels.append(data.get("label", "normal"))

        return np.array(features, dtype=np.float32), self._node_id_map, labels

    def get_edge_index(self) -> np.ndarray:
        """Return edge index in COO format (2, num_edges) for PyG."""
        edges_src = []
        edges_dst = []
        for u, v in self.graph.edges():
            if u in self._node_id_map and v in self._node_id_map:
                edges_src.append(self._node_id_map[u])
                edges_dst.append(self._node_id_map[v])
        return np.array([edges_src, edges_dst], dtype=np.int64)

    def to_json(self) -> dict:
        """Export graph to D3.js compatible JSON format."""
        nodes = []
        for n, data in self.graph.nodes(data=True):
            nodes.append({
                "id": n,
                "type": data.get("node_type", "ip"),
                "label": data.get("label", "normal"),
                "events": data.get("events", 0),
                "attack_type": data.get("attack_type", "none"),
                "degree": self.graph.degree(n),
            })

        links = []
        for u, v, data in self.graph.edges(data=True):
            links.append({
                "source": u,
                "target": v,
                "weight": data.get("weight", 1),
                "anomaly_score": round(data.get("anomaly_score", 0), 4),
                "edge_type": data.get("edge_type", "connects_to"),
            })

        return {"nodes": nodes, "links": links}

    def save_json(self, path: str):
        """Save graph JSON to file."""
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_json(), f, indent=2)
        print(f"[GraphBuilder] Graph JSON saved to {path}")
