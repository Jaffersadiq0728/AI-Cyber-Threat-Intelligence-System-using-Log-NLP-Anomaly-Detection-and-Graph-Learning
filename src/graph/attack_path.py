"""
Attack Path Analyzer
====================
Traverses the interaction graph to identify attack paths,
lateral movement chains, and high-risk corridors.
"""

import json
from typing import Dict, List, Optional, Tuple

import networkx as nx
import numpy as np


class AttackPathAnalyzer:
    """Identifies and visualizes attack paths in the interaction graph."""

    def __init__(self, graph: nx.DiGraph):
        self.graph = graph

    def find_suspicious_subgraph(self, min_anomaly: float = 0.3) -> nx.DiGraph:
        """Extract subgraph containing only suspicious nodes and their neighbors."""
        suspicious_nodes = set()

        for node, data in self.graph.nodes(data=True):
            if data.get("label", "normal") != "normal":
                suspicious_nodes.add(node)

        # Add their direct neighbors for context
        neighbor_nodes = set()
        for node in suspicious_nodes:
            neighbor_nodes.update(self.graph.predecessors(node))
            neighbor_nodes.update(self.graph.successors(node))

        all_nodes = suspicious_nodes | neighbor_nodes
        subgraph = self.graph.subgraph(all_nodes).copy()

        # Also filter by edge anomaly score
        for u, v, data in list(subgraph.edges(data=True)):
            if data.get("anomaly_score", 0) < min_anomaly:
                # Keep edge but mark as context
                subgraph.edges[u, v]["is_context"] = True

        return subgraph

    def find_attack_paths(self, top_k: int = 5) -> List[Dict]:
        """
        Find top-K most likely attack paths using weighted shortest paths.
        Edge weights are inverted anomaly scores (higher anomaly = shorter path).
        """
        # Create weighted copy: edge weight = 1 / (anomaly_score + 0.01)
        # So high anomaly edges have low weight (preferred in shortest path)
        weighted = self.graph.copy()
        for u, v, data in weighted.edges(data=True):
            anomaly = data.get("anomaly_score", 0)
            weighted.edges[u, v]["attack_weight"] = 1.0 / (anomaly + 0.01)

        # Find suspicious source and destination nodes
        sources = [n for n, d in self.graph.nodes(data=True)
                    if d.get("label") in ("suspicious", "attacker")]
        targets = [n for n, d in self.graph.nodes(data=True)
                   if d.get("label") != "normal" or d.get("events", 0) > 10]

        paths = []
        seen_paths = set()

        for src in sources:
            for tgt in targets:
                if src == tgt:
                    continue
                try:
                    path = nx.shortest_path(weighted, src, tgt, weight="attack_weight")
                    path_key = "->".join(path)
                    if path_key in seen_paths:
                        continue
                    seen_paths.add(path_key)

                    # Calculate path risk score
                    path_risk = self._calculate_path_risk(path)
                    paths.append({
                        "path": path,
                        "risk_score": path_risk,
                        "length": len(path),
                        "source": src,
                        "target": tgt,
                        "edges": self._get_path_edges(path),
                    })
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    continue

        # Sort by risk and return top-K
        paths.sort(key=lambda x: x["risk_score"], reverse=True)
        return paths[:top_k]

    def _calculate_path_risk(self, path: List[str]) -> float:
        """Calculate cumulative risk score for an attack path."""
        if len(path) < 2:
            return 0.0

        total_risk = 0.0
        for i in range(len(path) - 1):
            u, v = path[i], path[i + 1]
            if self.graph.has_edge(u, v):
                edge_data = self.graph.edges[u, v]
                total_risk += edge_data.get("anomaly_score", 0) * edge_data.get("weight", 1)

        # Normalize by path length
        avg_risk = total_risk / (len(path) - 1)
        return round(min(avg_risk, 1.0), 4)

    def _get_path_edges(self, path: List[str]) -> List[Dict]:
        """Get detailed edge information along a path."""
        edges = []
        for i in range(len(path) - 1):
            u, v = path[i], path[i + 1]
            if self.graph.has_edge(u, v):
                data = dict(self.graph.edges[u, v])
                data["source"] = u
                data["target"] = v
                edges.append(data)
        return edges

    def find_lateral_movement(self) -> List[Dict]:
        """Detect potential lateral movement chains (internal → internal hops)."""
        internal_prefixes = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                             "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                             "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                             "172.29.", "172.30.", "172.31.")

        chains = []
        suspicious = [n for n, d in self.graph.nodes(data=True)
                      if d.get("label") != "normal"]

        for start_node in suspicious:
            if not str(start_node).startswith(internal_prefixes):
                continue

            # BFS for internal hops
            chain = [start_node]
            visited = {start_node}
            queue = [start_node]

            while queue:
                current = queue.pop(0)
                for neighbor in self.graph.successors(current):
                    if (neighbor not in visited and
                            str(neighbor).startswith(internal_prefixes)):
                        visited.add(neighbor)
                        chain.append(neighbor)
                        queue.append(neighbor)

            if len(chain) >= 3:  # Minimum chain length
                chains.append({
                    "start": start_node,
                    "chain": chain,
                    "hops": len(chain) - 1,
                    "risk": self._calculate_path_risk(chain),
                })

        chains.sort(key=lambda x: x["hops"], reverse=True)
        return chains

    def get_centrality_analysis(self) -> Dict:
        """Identify key nodes using centrality metrics."""
        if self.graph.number_of_nodes() == 0:
            return {}

        degree_cent = nx.degree_centrality(self.graph)
        betweenness = nx.betweenness_centrality(self.graph, weight="weight")

        try:
            pagerank = nx.pagerank(self.graph, weight="weight")
        except nx.PowerIterationFailedConvergence:
            pagerank = {n: 0 for n in self.graph.nodes()}

        # Combine scores
        combined = {}
        for node in self.graph.nodes():
            combined[node] = {
                "degree_centrality": round(degree_cent.get(node, 0), 4),
                "betweenness": round(betweenness.get(node, 0), 4),
                "pagerank": round(pagerank.get(node, 0), 4),
                "combined_score": round(
                    0.3 * degree_cent.get(node, 0) +
                    0.4 * betweenness.get(node, 0) +
                    0.3 * pagerank.get(node, 0), 4
                ),
                "label": self.graph.nodes[node].get("label", "normal"),
            }

        # Top critical nodes
        top_nodes = sorted(combined.items(),
                           key=lambda x: x[1]["combined_score"], reverse=True)[:10]

        return {
            "top_critical_nodes": dict(top_nodes),
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
        }

    def to_visualization_json(self, attack_paths: Optional[List[Dict]] = None) -> dict:
        """Export analysis results as D3-compatible JSON."""
        nodes = []
        for n, data in self.graph.nodes(data=True):
            nodes.append({
                "id": n,
                "type": data.get("node_type", "ip"),
                "label": data.get("label", "normal"),
                "events": data.get("events", 0),
                "attack_type": data.get("attack_type", "none"),
            })

        links = []
        for u, v, data in self.graph.edges(data=True):
            links.append({
                "source": u,
                "target": v,
                "weight": data.get("weight", 1),
                "anomaly_score": round(data.get("anomaly_score", 0), 4),
            })

        result = {"nodes": nodes, "links": links}
        if attack_paths:
            result["attack_paths"] = attack_paths

        return result
