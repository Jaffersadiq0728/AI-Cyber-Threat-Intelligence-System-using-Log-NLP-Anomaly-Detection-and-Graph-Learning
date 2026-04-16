"""
Feature Engineer
================
Extracts time-based, behavioral, and sequence-based features
from structured log data for anomaly detection models.
"""

from typing import Dict, List

import numpy as np
import pandas as pd


class FeatureEngineer:
    """Derives security-relevant features from structured log DataFrames."""

    def __init__(self, time_window: int = 60):
        """
        Args:
            time_window: Sliding window size in seconds for aggregation.
        """
        self.time_window = time_window

    def engineer_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Run the full feature engineering pipeline."""
        df = df.copy()

        # Ensure timestamp is datetime
        if "timestamp" in df.columns:
            df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
            df = df.dropna(subset=["timestamp"])
            df = df.sort_values("timestamp").reset_index(drop=True)
            df = self._add_time_features(df)

        # Behavioral features per source IP
        if "source_ip" in df.columns:
            df = self._add_ip_behavior_features(df)

        # Port features
        if "dest_port" in df.columns:
            df = self._add_port_features(df)

        # Message length features
        if "message" in df.columns:
            df["msg_length"] = df["message"].astype(str).str.len()
            df["msg_word_count"] = df["message"].astype(str).str.split().str.len()
            df["msg_has_error"] = df["message"].astype(str).str.contains(
                r"error|fail|denied|reject|invalid|attack|malicious",
                case=False, regex=True
            ).astype(int)

        # Encode categorical columns
        df = self._encode_categoricals(df)

        print(f"[FeatureEngineer] Engineered {len(df.columns)} features for {len(df)} records")
        return df

    def _add_time_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract time-based features."""
        df["hour"] = df["timestamp"].dt.hour
        df["day_of_week"] = df["timestamp"].dt.dayofweek
        df["is_weekend"] = (df["day_of_week"] >= 5).astype(int)
        df["is_business_hours"] = (
            (df["hour"] >= 8) & (df["hour"] <= 18) & (df["is_weekend"] == 0)
        ).astype(int)

        # Inter-arrival time (seconds between consecutive logs)
        df["inter_arrival"] = df["timestamp"].diff().dt.total_seconds().fillna(0)

        # Rolling count of events in time window
        df["ts_epoch"] = df["timestamp"].astype(np.int64) // 10**9
        df["events_in_window"] = df["ts_epoch"].rolling(
            window=self.time_window, min_periods=1
        ).count()

        return df

    def _add_ip_behavior_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Behavioral features per source IP."""
        # Unique destination IPs contacted by each source
        ip_dest_counts = df.groupby("source_ip")["dest_ip"].transform("nunique")
        df["unique_dest_ips"] = ip_dest_counts

        # Unique destination ports per source IP
        if "dest_port" in df.columns:
            ip_port_counts = df.groupby("source_ip")["dest_port"].transform("nunique")
            df["unique_dest_ports"] = ip_port_counts
        else:
            df["unique_dest_ports"] = 0

        # Total events per source IP
        df["events_per_source"] = df.groupby("source_ip")["source_ip"].transform("count")

        # Failed action ratio per source IP
        if "action" in df.columns:
            fail_mask = df["action"].astype(str).str.contains(
                "fail|denied|rejected|blocked|dropped", case=False, regex=True
            )
            df["is_failed"] = fail_mask.astype(int)
            df["fail_ratio"] = df.groupby("source_ip")["is_failed"].transform("mean")
        else:
            df["fail_ratio"] = 0.0

        return df

    def _add_port_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Port-related features."""
        df["is_well_known_port"] = (df["dest_port"] <= 1024).astype(int)
        df["is_high_port"] = (df["dest_port"] > 49152).astype(int)

        # Common service ports
        common_ports = {22, 80, 443, 3306, 5432, 8080, 3389, 445, 53, 25}
        df["is_common_port"] = df["dest_port"].isin(common_ports).astype(int)

        return df

    def _encode_categoricals(self, df: pd.DataFrame) -> pd.DataFrame:
        """Label-encode categorical columns for model input."""
        cat_cols = ["protocol", "action", "log_source", "process"]
        for col in cat_cols:
            if col in df.columns:
                df[f"{col}_encoded"] = df[col].astype("category").cat.codes

        return df

    def get_feature_columns(self, df: pd.DataFrame) -> List[str]:
        """Return list of numeric feature columns suitable for ML models."""
        exclude = {
            "log_id", "timestamp", "source_ip", "dest_ip", "username",
            "message", "label", "attack_type", "process", "action",
            "log_source", "protocol", "ts_epoch",
        }
        feature_cols = [
            c for c in df.columns
            if c not in exclude and df[c].dtype in [np.float64, np.int64, np.int32, np.float32]
        ]
        return feature_cols
