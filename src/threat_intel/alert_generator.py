"""
Alert Generator
===============
Produces structured, actionable threat alerts with full context:
  - Alert ID, timestamp, severity
  - Source/destination IPs
  - MITRE ATT&CK mapping
  - Anomaly score breakdown
  - Human-readable explanation
  - Attack path (if available)
"""

import uuid
from datetime import datetime
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from src.threat_intel.threat_scorer import ThreatScorer


class AlertGenerator:
    """Generates structured threat intelligence alerts."""

    def __init__(self, config: dict):
        self.scorer = ThreatScorer(config)
        self.cooldown = config["threat_intel"].get("alert_cooldown_seconds", 30)
        self._recent_alerts: Dict[str, datetime] = {}  # IP → last alert time
        self.alerts: List[Dict] = []

    def generate_alerts(self, df: pd.DataFrame,
                        anomaly_scores: np.ndarray,
                        gnn_scores: Optional[np.ndarray] = None,
                        attack_paths: Optional[List[Dict]] = None,
                        threshold: float = 0.3) -> List[Dict]:
        """
        Generate alerts for all entries above the threshold.

        Args:
            df: Log DataFrame with metadata columns
            anomaly_scores: Ensemble anomaly scores [0, 1]
            gnn_scores: Optional GNN suspicion scores
            attack_paths: Optional list of detected attack paths
            threshold: Minimum anomaly score to generate alert

        Returns:
            List of structured alert dictionaries
        """
        alerts = []

        if gnn_scores is None:
            gnn_scores = np.zeros(len(df))

        for idx in range(len(df)):
            score = float(anomaly_scores[idx])
            if score < threshold:
                continue

            row = df.iloc[idx]
            source_ip = str(row.get("source_ip", "unknown"))

            # Cooldown check
            if self._is_cooldown(source_ip):
                continue

            # Get attack type
            attack_type = str(row.get("attack_type", "none"))
            if attack_type == "none" and score > 0.7:
                attack_type = self._infer_attack_type(row, score)

            # Build context signals
            context = {
                "fail_ratio": float(row.get("fail_ratio", 0)),
                "events_per_source": float(row.get("events_per_source", 0)),
                "is_business_hours": bool(row.get("is_business_hours", True)),
                "unique_dest_ips": float(row.get("unique_dest_ips", 0)),
            }

            # Score the threat
            threat = self.scorer.score(
                anomaly_score=score,
                gnn_score=float(gnn_scores[idx]) if idx < len(gnn_scores) else 0,
                attack_type=attack_type,
                additional_signals=context,
            )

            # Skip info-level alerts
            if threat["severity"] == "info":
                continue

            # Find related attack path
            related_path = self._find_related_path(source_ip, attack_paths)

            alert = {
                "id": str(uuid.uuid4())[:12],
                "timestamp": str(row.get("timestamp", datetime.utcnow().isoformat())),
                "severity": threat["severity"],
                "threat_score": threat["threat_score"],
                "source_ip": source_ip,
                "dest_ip": str(row.get("dest_ip", "unknown")),
                "source_port": int(row.get("source_port", 0)),
                "dest_port": int(row.get("dest_port", 0)),
                "protocol": str(row.get("protocol", "TCP")),
                "username": str(row.get("username", "-")),
                "attack_type": attack_type,
                "log_message": str(row.get("message", ""))[:500],
                "explanation": threat["explanation"],
                "score_components": threat["components"],
                "mitre": threat.get("mitre"),
                "attack_path": related_path,
            }

            alerts.append(alert)
            self._recent_alerts[source_ip] = datetime.utcnow()

        # Sort by severity and score
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        alerts.sort(key=lambda a: (severity_order.get(a["severity"], 4), -a["threat_score"]))

        self.alerts = alerts
        print(f"[AlertGenerator] Generated {len(alerts)} alerts "
              f"(Critical: {sum(1 for a in alerts if a['severity']=='critical')}, "
              f"High: {sum(1 for a in alerts if a['severity']=='high')}, "
              f"Medium: {sum(1 for a in alerts if a['severity']=='medium')}, "
              f"Low: {sum(1 for a in alerts if a['severity']=='low')})")

        return alerts

    def _is_cooldown(self, ip: str) -> bool:
        """Check if an IP is in cooldown period."""
        if ip in self._recent_alerts:
            elapsed = (datetime.utcnow() - self._recent_alerts[ip]).total_seconds()
            if elapsed < self.cooldown:
                return True
        return False

    def _infer_attack_type(self, row: pd.Series, score: float) -> str:
        """Infer attack type from log features when not explicitly labeled."""
        msg = str(row.get("message", "")).lower()
        action = str(row.get("action", "")).lower()

        if "failed password" in msg or "fail" in action:
            return "brute_force"
        if "sql" in msg or "union" in msg or "select" in msg:
            return "sql_injection"
        if "<script" in msg or "onerror" in msg:
            return "xss"
        if "dropped" in msg or "syn" in msg.lower():
            return "port_scan"
        if "beacon" in msg or "evil-domain" in msg:
            return "malware_c2"
        if row.get("unique_dest_ips", 0) > 10:
            return "port_scan"
        if row.get("unique_dest_ports", 0) > 20:
            return "port_scan"

        return "unknown"

    def _find_related_path(self, ip: str,
                           attack_paths: Optional[List[Dict]]) -> Optional[List[str]]:
        """Find attack path that includes this IP."""
        if not attack_paths:
            return None
        for path_info in attack_paths:
            if ip in path_info.get("path", []):
                return path_info["path"]
        return None

    def get_summary(self) -> Dict:
        """Return alert summary statistics."""
        if not self.alerts:
            return {"total": 0}

        return {
            "total": len(self.alerts),
            "by_severity": {
                "critical": sum(1 for a in self.alerts if a["severity"] == "critical"),
                "high": sum(1 for a in self.alerts if a["severity"] == "high"),
                "medium": sum(1 for a in self.alerts if a["severity"] == "medium"),
                "low": sum(1 for a in self.alerts if a["severity"] == "low"),
            },
            "by_attack_type": {},
            "top_source_ips": self._get_top_sources(),
            "avg_threat_score": round(
                np.mean([a["threat_score"] for a in self.alerts]), 4
            ),
        }

    def _get_top_sources(self, n: int = 5) -> List[Dict]:
        """Get top N source IPs by alert count."""
        from collections import Counter
        ip_counts = Counter(a["source_ip"] for a in self.alerts)
        return [{"ip": ip, "count": count} for ip, count in ip_counts.most_common(n)]
