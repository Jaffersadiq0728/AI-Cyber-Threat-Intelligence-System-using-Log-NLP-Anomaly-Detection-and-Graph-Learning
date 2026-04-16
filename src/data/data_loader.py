"""
Data Loader
============
Unified interface for loading raw text logs, CSV datasets,
and triggering synthetic generation.
"""

import os
from typing import List, Optional

import pandas as pd
import yaml


class DataLoader:
    """Loads log data from various sources into a unified DataFrame."""

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, "r") as f:
            self.cfg = yaml.safe_load(f)

    def load_csv(self, path: str) -> pd.DataFrame:
        """Load a CSV log file."""
        df = pd.read_csv(path)
        print(f"[DataLoader] Loaded {len(df)} records from {path}")
        return df

    def load_raw_text(self, path: str) -> List[str]:
        """Load raw text log file as list of lines."""
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        print(f"[DataLoader] Loaded {len(lines)} lines from {path}")
        return lines

    def load_synthetic(self) -> pd.DataFrame:
        """Load pre-generated synthetic logs."""
        syn_path = os.path.join(
            self.cfg["paths"]["data_synthetic"], "synthetic_logs.csv"
        )
        if not os.path.exists(syn_path):
            raise FileNotFoundError(
                f"Synthetic data not found at {syn_path}. "
                "Run `python main.py generate` first."
            )
        return self.load_csv(syn_path)

    def load_processed(self) -> pd.DataFrame:
        """Load pre-processed feature matrix."""
        proc_path = os.path.join(
            self.cfg["paths"]["data_processed"], "processed_logs.csv"
        )
        if not os.path.exists(proc_path):
            raise FileNotFoundError(
                f"Processed data not found at {proc_path}. "
                "Run `python main.py preprocess` first."
            )
        return self.load_csv(proc_path)

    def get_data_stats(self, df: pd.DataFrame) -> dict:
        """Return summary stats for a log DataFrame."""
        stats = {
            "total_records": len(df),
            "columns": list(df.columns),
        }
        if "label" in df.columns:
            stats["label_distribution"] = df["label"].value_counts().to_dict()
        if "attack_type" in df.columns:
            stats["attack_distribution"] = df["attack_type"].value_counts().to_dict()
        if "log_source" in df.columns:
            stats["source_distribution"] = df["log_source"].value_counts().to_dict()
        return stats
