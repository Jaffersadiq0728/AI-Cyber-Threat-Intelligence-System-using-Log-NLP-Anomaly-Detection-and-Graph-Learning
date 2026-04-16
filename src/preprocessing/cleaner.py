"""
Log Cleaner
============
Cleans raw log data: removes noise, normalizes timestamps,
strips control characters, and filters invalid entries.
"""

import re
from datetime import datetime
from typing import List, Optional

import pandas as pd


class LogCleaner:
    """Cleans and normalizes raw log entries."""

    CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
    MULTI_SPACE = re.compile(r"\s{2,}")
    ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")

    TIMESTAMP_FORMATS = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %d %H:%M:%S",
    ]

    def __init__(self, min_length: int = 10):
        self.min_length = min_length

    def clean_text(self, text: str) -> str:
        """Remove control characters, ANSI codes, and extra whitespace."""
        text = self.ANSI_ESCAPE.sub("", text)
        text = self.CONTROL_CHARS.sub("", text)
        text = self.MULTI_SPACE.sub(" ", text)
        return text.strip()

    def normalize_timestamp(self, ts_str: str) -> Optional[str]:
        """Parse timestamp and convert to ISO-8601 UTC format."""
        if not ts_str or ts_str == "-":
            return None
        for fmt in self.TIMESTAMP_FORMATS:
            try:
                dt = datetime.strptime(str(ts_str).strip(), fmt)
                return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            except (ValueError, TypeError):
                continue
        # Already in ISO format
        if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", str(ts_str)):
            return str(ts_str)
        return str(ts_str)

    def clean_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Clean a log DataFrame in place."""
        original_len = len(df)

        # Drop complete duplicates
        df = df.drop_duplicates()

        # Clean message text
        if "message" in df.columns:
            df["message"] = df["message"].astype(str).apply(self.clean_text)
            # Filter too-short messages
            df = df[df["message"].str.len() >= self.min_length]

        # Normalize timestamps
        if "timestamp" in df.columns:
            df["timestamp"] = df["timestamp"].astype(str).apply(self.normalize_timestamp)
            df = df.dropna(subset=["timestamp"])

        # Normalize IP addresses – strip whitespace
        for col in ["source_ip", "dest_ip"]:
            if col in df.columns:
                df[col] = df[col].astype(str).str.strip()

        # Normalize ports to int
        for col in ["source_port", "dest_port"]:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)

        # Normalize protocol to uppercase
        if "protocol" in df.columns:
            df["protocol"] = df["protocol"].astype(str).str.upper()

        df = df.reset_index(drop=True)
        removed = original_len - len(df)
        if removed > 0:
            print(f"[Cleaner] Removed {removed} invalid entries ({original_len} → {len(df)})")
        else:
            print(f"[Cleaner] {len(df)} entries cleaned (no rows removed)")

        return df
