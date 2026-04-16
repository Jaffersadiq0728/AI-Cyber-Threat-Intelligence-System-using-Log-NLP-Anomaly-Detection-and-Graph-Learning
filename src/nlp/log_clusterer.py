"""
Log Clusterer
=============
Clusters log messages using DBSCAN (density-based) and KMeans.
Produces cluster labels and representative log templates.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np
from sklearn.cluster import DBSCAN, KMeans
from sklearn.metrics import silhouette_score


class LogClusterer:
    """Cluster log embeddings to discover patterns and templates."""

    def __init__(self, eps: float = 0.5, min_samples: int = 5):
        self.eps = eps
        self.min_samples = min_samples
        self._dbscan: Optional[DBSCAN] = None
        self._kmeans: Optional[KMeans] = None

    def cluster_dbscan(self, embeddings: np.ndarray) -> Tuple[np.ndarray, Dict]:
        """
        Density-based clustering. Good for discovering arbitrary-shaped clusters
        and noise points (potential anomalies).
        """
        self._dbscan = DBSCAN(
            eps=self.eps,
            min_samples=self.min_samples,
            metric="cosine",
            n_jobs=-1,
        )
        labels = self._dbscan.fit_predict(embeddings)

        n_clusters = len(set(labels)) - (1 if -1 in labels else 0)
        n_noise = int(np.sum(labels == -1))

        stats = {
            "method": "DBSCAN",
            "n_clusters": n_clusters,
            "n_noise_points": n_noise,
            "noise_ratio": n_noise / len(labels) if len(labels) > 0 else 0,
        }

        # Silhouette score (only if >1 cluster and not all noise)
        if n_clusters > 1 and n_noise < len(labels):
            mask = labels != -1
            if np.sum(mask) > 1:
                stats["silhouette_score"] = float(
                    silhouette_score(embeddings[mask], labels[mask], metric="cosine")
                )

        print(f"[Clusterer] DBSCAN: {n_clusters} clusters, {n_noise} noise points")
        return labels, stats

    def cluster_kmeans(self, embeddings: np.ndarray,
                       n_clusters: int = 10) -> Tuple[np.ndarray, Dict]:
        """KMeans clustering with silhouette evaluation."""
        self._kmeans = KMeans(
            n_clusters=n_clusters,
            random_state=42,
            n_init=10,
            max_iter=300,
        )
        labels = self._kmeans.fit_predict(embeddings)

        stats = {
            "method": "KMeans",
            "n_clusters": n_clusters,
            "inertia": float(self._kmeans.inertia_),
        }

        if n_clusters > 1:
            stats["silhouette_score"] = float(
                silhouette_score(embeddings, labels, metric="cosine",
                                sample_size=min(5000, len(embeddings)))
            )

        print(f"[Clusterer] KMeans: {n_clusters} clusters, "
              f"silhouette={stats.get('silhouette_score', 'N/A')}")
        return labels, stats

    def find_optimal_k(self, embeddings: np.ndarray,
                       k_range: range = range(3, 20)) -> int:
        """Find optimal K for KMeans using silhouette analysis."""
        best_k = k_range.start
        best_score = -1
        sample_size = min(3000, len(embeddings))

        for k in k_range:
            km = KMeans(n_clusters=k, random_state=42, n_init=5)
            labels = km.fit_predict(embeddings)
            score = silhouette_score(
                embeddings, labels,
                metric="cosine", sample_size=sample_size,
            )
            if score > best_score:
                best_score = score
                best_k = k

        print(f"[Clusterer] Optimal K = {best_k} (silhouette = {best_score:.4f})")
        return best_k

    def get_cluster_representatives(self, embeddings: np.ndarray,
                                     labels: np.ndarray,
                                     texts: List[str],
                                     top_n: int = 3) -> Dict[int, List[str]]:
        """Return top-N representative log messages per cluster."""
        representatives = {}
        for cluster_id in sorted(set(labels)):
            mask = labels == cluster_id
            cluster_embeds = embeddings[mask]
            cluster_texts = [t for t, m in zip(texts, mask) if m]

            if len(cluster_embeds) == 0:
                continue

            # Find centroid and closest samples
            centroid = cluster_embeds.mean(axis=0)
            dists = np.linalg.norm(cluster_embeds - centroid, axis=1)
            top_idx = np.argsort(dists)[:top_n]
            representatives[int(cluster_id)] = [cluster_texts[i] for i in top_idx]

        return representatives
