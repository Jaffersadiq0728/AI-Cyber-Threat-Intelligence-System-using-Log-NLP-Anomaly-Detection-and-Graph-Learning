"""
Threat Scorer
=============
Combines anomaly detection scores, GNN node scores, and MITRE severity
into a unified threat score with severity classification.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np

from src.threat_intel.mitre_mapper import MitreMapper


class ThreatScorer:
    """Calculates unified threat scores from multiple signal sources."""

    def __init__(self, config: dict):
        thresholds = config["threat_intel"]["severity_thresholds"]
        self.thresholds = {
            "critical": thresholds["critical"],
            "high": thresholds["high"],
            "medium": thresholds["medium"],
            "low": thresholds["low"],
        }
        self.mitre = MitreMapper()

    def score(self, anomaly_score: float,
              gnn_score: float = 0.0,
              attack_type: str = "none",
              additional_signals: Optional[Dict] = None) -> Dict:
        """
        Calculate unified threat score.

        Args:
            anomaly_score: Ensemble anomaly score [0, 1]
            gnn_score: GNN suspicion score [0, 1]
            attack_type: Detected attack type string
            additional_signals: Optional dict of extra scoring signals

        Returns:
            Dict with threat_score, severity, explanation, mitre info
        """
        # Base weights
        w_anomaly = 0.45
        w_gnn = 0.25
        w_mitre = 0.20
        w_context = 0.10

        # MITRE severity contribution
        mitre_info = self.mitre.map_attack(attack_type)
        mitre_severity = mitre_info["severity_base"] if mitre_info else 0.0

        # Context score from additional signals
        context_score = 0.0
        if additional_signals:
            # Failed auth ratio boosts score
            context_score += additional_signals.get("fail_ratio", 0) * 0.3
            # High event count from single IP
            events = additional_signals.get("events_per_source", 0)
            if events > 100:
                context_score += 0.3
            # Off-hours activity
            if not additional_signals.get("is_business_hours", True):
                context_score += 0.2
            # Multiple unique destinations
            unique_dests = additional_signals.get("unique_dest_ips", 0)
            if unique_dests > 10:
                context_score += 0.2
            context_score = min(context_score, 1.0)

        # Weighted combination
        threat_score = (
            w_anomaly * anomaly_score +
            w_gnn * gnn_score +
            w_mitre * mitre_severity +
            w_context * context_score
        )
        threat_score = round(min(max(threat_score, 0), 1), 4)

        # Determine severity level
        severity = self._classify_severity(threat_score)

        # Build explanation
        explanation = self._build_explanation(
            anomaly_score, gnn_score, mitre_severity,
            context_score, attack_type, severity
        )

        result = {
            "threat_score": threat_score,
            "severity": severity,
            "explanation": explanation,
            "components": {
                "anomaly_score": round(anomaly_score, 4),
                "gnn_score": round(gnn_score, 4),
                "mitre_severity": round(mitre_severity, 4),
                "context_score": round(context_score, 4),
            },
        }

        if mitre_info:
            result["mitre"] = {
                "technique_id": mitre_info["technique_id"],
                "technique_name": mitre_info["technique_name"],
                "tactic": mitre_info["tactic"],
            }

        return result

    def _classify_severity(self, score: float) -> str:
        """Classify threat score into severity level."""
        if score >= self.thresholds["critical"]:
            return "critical"
        elif score >= self.thresholds["high"]:
            return "high"
        elif score >= self.thresholds["medium"]:
            return "medium"
        elif score >= self.thresholds["low"]:
            return "low"
        return "info"

    def _build_explanation(self, anomaly: float, gnn: float, mitre: float,
                           context: float, attack_type: str, severity: str) -> str:
        """Generate human-readable explanation of threat assessment."""
        parts = []

        if severity == "critical":
            parts.append("[CRITICAL] CRITICAL THREAT DETECTED.")
        elif severity == "high":
            parts.append("[HIGH] High-severity threat detected.")
        elif severity == "medium":
            parts.append("[MEDIUM] Medium-severity anomaly detected.")
        else:
            parts.append("[INFO] Low-severity activity flagged.")

        if attack_type != "none":
            mitre_info = self.mitre.map_attack(attack_type)
            if mitre_info:
                parts.append(
                    f"Attack type: {attack_type.replace('_', ' ').title()} "
                    f"(MITRE {mitre_info['technique_id']}: {mitre_info['technique_name']}). "
                    f"Tactic: {mitre_info['tactic']}."
                )

        if anomaly > 0.7:
            parts.append(f"Very high anomaly score ({anomaly:.2f}) — behavior deviates significantly from baseline.")
        elif anomaly > 0.5:
            parts.append(f"Elevated anomaly score ({anomaly:.2f}) — unusual behavior pattern detected.")

        if gnn > 0.5:
            parts.append(f"Graph analysis indicates suspicious network relationships (GNN score: {gnn:.2f}).")

        if context > 0.3:
            parts.append("Additional contextual risk factors present (off-hours, high frequency, multiple targets).")

        return " ".join(parts)

    def score_batch(self, anomaly_scores: np.ndarray,
                    gnn_scores: Optional[np.ndarray] = None,
                    attack_types: Optional[List[str]] = None) -> List[Dict]:
        """Score a batch of events."""
        n = len(anomaly_scores)
        if gnn_scores is None:
            gnn_scores = np.zeros(n)
        if attack_types is None:
            attack_types = ["none"] * n

        results = []
        for i in range(n):
            results.append(self.score(
                anomaly_score=float(anomaly_scores[i]),
                gnn_score=float(gnn_scores[i]),
                attack_type=attack_types[i],
            ))
        return results
