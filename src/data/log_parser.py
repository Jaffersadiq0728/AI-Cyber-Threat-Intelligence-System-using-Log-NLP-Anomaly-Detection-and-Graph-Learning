"""
Log Parser
==========
Parses raw log lines into structured records using regex patterns.
Supports syslog, Apache/Nginx combined log, netflow, and generic patterns.
"""

import re
from datetime import datetime
from typing import Dict, List, Optional


class LogParser:
    """Multi-format log parser with regex-based extraction."""

    # ---------- compiled patterns ----------
    PATTERNS = {
        "syslog": re.compile(
            r"(?P<timestamp>\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\s+"
            r"(?P<hostname>\S+)?\s*"
            r"(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+"
            r"(?P<message>.*)"
        ),
        "apache_combined": re.compile(
            r"(?P<source_ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+"
            r"\[(?P<timestamp>[^\]]+)\]\s+"
            r'"(?P<method>\w+)\s+(?P<path>\S+)\s+\S+"\s+'
            r"(?P<status>\d+)\s+(?P<size>\d+)"
        ),
        "netflow": re.compile(
            r"(?P<timestamp>\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\s+"
            r"NETFLOW:\s+(?P<source_ip>\d+\.\d+\.\d+\.\d+):(?P<source_port>\d+)\s+->\s+"
            r"(?P<dest_ip>\d+\.\d+\.\d+\.\d+):(?P<dest_port>\d+)\s+"
            r"proto=(?P<protocol>\w+)\s+bytes=(?P<bytes>\d+)\s+"
            r"pkts=(?P<packets>\d+)\s+dur=(?P<duration>\S+)s"
        ),
        "generic_ts": re.compile(
            r"(?P<timestamp>\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\s+(?P<message>.*)"
        ),
    }

    IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

    def parse_line(self, line: str) -> Optional[Dict]:
        """Try all patterns in priority order and return first match."""
        line = line.strip()
        if not line:
            return None

        for name, pattern in self.PATTERNS.items():
            m = pattern.match(line)
            if m:
                record = m.groupdict()
                record["_parser"] = name
                return record

        # fallback: raw
        return {"message": line, "_parser": "raw"}

    def parse_lines(self, lines: List[str]) -> List[Dict]:
        """Parse a list of raw log lines."""
        results = []
        for line in lines:
            parsed = self.parse_line(line)
            if parsed:
                results.append(parsed)
        return results

    def extract_ips(self, text: str) -> List[str]:
        """Extract all IP addresses from a text string."""
        return self.IP_RE.findall(text)

    def parse_timestamp(self, ts_str: str) -> Optional[datetime]:
        """Parse common timestamp formats."""
        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
            "%Y-%m-%d %H:%M:%S",
        ]
        for fmt in formats:
            try:
                return datetime.strptime(ts_str, fmt)
            except ValueError:
                continue
        return None
