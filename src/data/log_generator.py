"""
Synthetic Log Generator
=======================
Generates realistic system, network, and web server logs for both
normal behavior and 8 attack types:
  port_scan, brute_force, sql_injection, xss, dos,
  lateral_movement, data_exfiltration, malware_c2

Logs mimic CICIDS / UNSW-NB15 structure and are output as CSV + raw text.
"""

import csv
import os
import random
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Tuple

import yaml


class SyntheticLogGenerator:
    """Generates realistic synthetic security logs."""

    # ---------- network topology ----------
    INTERNAL_SUBNETS = ["10.0.1.", "10.0.2.", "192.168.1.", "172.16.0."]
    EXTERNAL_IPS = [
        "45.33.32.156", "185.220.101.1", "91.219.236.222",
        "23.129.64.100", "104.244.76.13", "198.51.100.77",
        "203.0.113.42", "78.46.224.50", "162.247.74.7",
        "77.247.181.163", "31.13.24.13", "209.141.33.134",
    ]
    USERNAMES = [
        "admin", "root", "jdoe", "ssmith", "mjones",
        "backup_svc", "webserver", "dbadmin", "monitoring",
        "deploy_bot", "analyst1", "networkadmin",
    ]
    PROCESSES = [
        "sshd", "httpd", "nginx", "mysqld", "postgres",
        "python3", "java", "node", "bash", "powershell.exe",
        "cmd.exe", "cron", "systemd", "rsyslog", "auditd",
    ]
    COMMON_PORTS = [22, 80, 443, 3306, 5432, 8080, 8443, 3389, 445, 53, 25, 110]

    WEB_PATHS = [
        "/index.html", "/login", "/api/users", "/dashboard",
        "/api/data", "/admin", "/search", "/profile",
        "/api/config", "/static/js/app.js", "/health",
    ]
    HTTP_METHODS = ["GET", "POST", "PUT", "DELETE"]
    HTTP_CODES_NORMAL = [200, 200, 200, 200, 301, 304, 200, 200]
    HTTP_CODES_ERROR = [400, 401, 403, 404, 500, 502, 503]

    SQL_PAYLOADS = [
        "' OR '1'='1'--", "'; DROP TABLE users;--",
        "' UNION SELECT * FROM credentials--",
        "1; EXEC xp_cmdshell('whoami')--",
        "' OR 1=1; WAITFOR DELAY '0:0:5'--",
        "admin'--", "' OR ''='", "1' ORDER BY 10--",
    ]
    XSS_PAYLOADS = [
        "<script>alert('xss')</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert('XSS')>",
        "javascript:alert(document.cookie)",
        "<body onload=alert('XSS')>",
    ]

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, "r") as f:
            self.cfg = yaml.safe_load(f)
        syn_cfg = self.cfg["data_collection"]["synthetic_logs"]
        self.num_normal = syn_cfg["num_normal"]
        self.num_attack = syn_cfg["num_attack"]
        self.attack_types: List[str] = syn_cfg["attack_types"]
        self.base_time = datetime.utcnow() - timedelta(hours=24)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def _rand_internal_ip(self) -> str:
        subnet = random.choice(self.INTERNAL_SUBNETS)
        return subnet + str(random.randint(2, 254))

    def _rand_external_ip(self) -> str:
        return random.choice(self.EXTERNAL_IPS)

    def _rand_ts(self, offset_range: int = 86400) -> datetime:
        return self.base_time + timedelta(seconds=random.randint(0, offset_range))

    def _fmt_ts(self, ts: datetime) -> str:
        return ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # ------------------------------------------------------------------
    # normal log generators
    # ------------------------------------------------------------------
    def _gen_normal_syslog(self, ts: datetime) -> Dict:
        user = random.choice(self.USERNAMES)
        proc = random.choice(self.PROCESSES)
        messages = [
            f"{proc}[{random.randint(1000,65000)}]: Session opened for user {user}",
            f"{proc}[{random.randint(1000,65000)}]: Accepted publickey for {user} from {self._rand_internal_ip()} port {random.choice(self.COMMON_PORTS)}",
            f"systemd[1]: Started {proc}.service",
            f"CRON[{random.randint(1000,65000)}]: ({user}) CMD (/usr/bin/check_health)",
            f"kernel: [  {random.uniform(100,99999):.6f}] TCP connection established {self._rand_internal_ip()}:{random.choice(self.COMMON_PORTS)}",
            f"{proc}[{random.randint(1000,65000)}]: Connection from {self._rand_internal_ip()} port {random.choice(self.COMMON_PORTS)}",
            f"auditd[{random.randint(1000,65000)}]: USER_AUTH pid={random.randint(1000,65000)} uid=0 SUCCESS for {user}",
        ]
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": self._rand_internal_ip(),
            "dest_ip": self._rand_internal_ip(),
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice(self.COMMON_PORTS),
            "protocol": random.choice(["TCP", "UDP"]),
            "username": user,
            "process": proc,
            "action": "normal_activity",
            "message": random.choice(messages),
            "log_source": "syslog",
            "label": "normal",
            "attack_type": "none",
            "severity": 0,
        }

    def _gen_normal_netflow(self, ts: datetime) -> Dict:
        src = self._rand_internal_ip()
        dst = random.choice([self._rand_internal_ip(), self._rand_external_ip()])
        proto = random.choice(["TCP", "UDP", "ICMP"])
        dp = random.choice(self.COMMON_PORTS)
        bytes_sent = random.randint(64, 15000)
        packets = random.randint(1, 50)
        duration = round(random.uniform(0.01, 30.0), 3)
        msg = f"NETFLOW: {src}:{random.randint(1024,65535)} -> {dst}:{dp} proto={proto} bytes={bytes_sent} pkts={packets} dur={duration}s flags=AS"
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": src,
            "dest_ip": dst,
            "source_port": random.randint(1024, 65535),
            "dest_port": dp,
            "protocol": proto,
            "username": "-",
            "process": "netflow_collector",
            "action": "network_flow",
            "message": msg,
            "log_source": "netflow",
            "label": "normal",
            "attack_type": "none",
            "severity": 0,
        }

    def _gen_normal_weblog(self, ts: datetime) -> Dict:
        ip = self._rand_internal_ip()
        method = random.choice(self.HTTP_METHODS[:2])  # mostly GET/POST
        path = random.choice(self.WEB_PATHS)
        code = random.choice(self.HTTP_CODES_NORMAL)
        size = random.randint(200, 50000)
        msg = f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {code} {size}'
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": ip,
            "dest_ip": self._rand_internal_ip(),
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([80, 443, 8080]),
            "protocol": "TCP",
            "username": "-",
            "process": random.choice(["nginx", "httpd"]),
            "action": "http_request",
            "message": msg,
            "log_source": "webserver",
            "label": "normal",
            "attack_type": "none",
            "severity": 0,
        }

    # ------------------------------------------------------------------
    # attack log generators
    # ------------------------------------------------------------------
    def _gen_port_scan(self, ts: datetime) -> Dict:
        attacker = self._rand_external_ip()
        target = self._rand_internal_ip()
        port = random.randint(1, 65535)
        msg = f"iptables: DROPPED IN=eth0 SRC={attacker} DST={target} PROTO=TCP DPT={port} FLAGS=SYN"
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": attacker,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": port,
            "protocol": "TCP",
            "username": "-",
            "process": "iptables",
            "action": "port_scan",
            "message": msg,
            "log_source": "firewall",
            "label": "attack",
            "attack_type": "port_scan",
            "severity": random.uniform(0.5, 0.8),
        }

    def _gen_brute_force(self, ts: datetime) -> Dict:
        attacker = self._rand_external_ip()
        target = self._rand_internal_ip()
        user = random.choice(["admin", "root", "user", "test", "oracle"])
        msg = f"sshd[{random.randint(1000,65000)}]: Failed password for {user} from {attacker} port {random.randint(1024,65535)} ssh2"
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": attacker,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": 22,
            "protocol": "TCP",
            "username": user,
            "process": "sshd",
            "action": "failed_login",
            "message": msg,
            "log_source": "auth",
            "label": "attack",
            "attack_type": "brute_force",
            "severity": random.uniform(0.6, 0.9),
        }

    def _gen_sql_injection(self, ts: datetime) -> Dict:
        attacker = self._rand_external_ip()
        target = self._rand_internal_ip()
        payload = random.choice(self.SQL_PAYLOADS)
        path = f"/api/users?id={payload}"
        msg = f'{attacker} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" 500 0'
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": attacker,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([80, 443, 8080]),
            "protocol": "TCP",
            "username": "-",
            "process": "httpd",
            "action": "sql_injection_attempt",
            "message": msg,
            "log_source": "webserver",
            "label": "attack",
            "attack_type": "sql_injection",
            "severity": random.uniform(0.7, 1.0),
        }

    def _gen_xss(self, ts: datetime) -> Dict:
        attacker = self._rand_external_ip()
        target = self._rand_internal_ip()
        payload = random.choice(self.XSS_PAYLOADS)
        path = f"/search?q={payload}"
        msg = f'{attacker} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" 200 4521'
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": attacker,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([80, 443]),
            "protocol": "TCP",
            "username": "-",
            "process": "nginx",
            "action": "xss_attempt",
            "message": msg,
            "log_source": "webserver",
            "label": "attack",
            "attack_type": "xss",
            "severity": random.uniform(0.5, 0.85),
        }

    def _gen_dos(self, ts: datetime) -> Dict:
        attacker = self._rand_external_ip()
        target = self._rand_internal_ip()
        bytes_sent = random.randint(50000, 500000)
        packets = random.randint(500, 10000)
        msg = (
            f"NETFLOW: {attacker}:{random.randint(1024,65535)} -> {target}:80 "
            f"proto=TCP bytes={bytes_sent} pkts={packets} dur=1.0s flags=S"
        )
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": attacker,
            "dest_ip": target,
            "source_port": random.randint(1024, 65535),
            "dest_port": 80,
            "protocol": "TCP",
            "username": "-",
            "process": "netflow_collector",
            "action": "dos_flood",
            "message": msg,
            "log_source": "netflow",
            "label": "attack",
            "attack_type": "dos",
            "severity": random.uniform(0.7, 0.95),
        }

    def _gen_lateral_movement(self, ts: datetime) -> Dict:
        src = self._rand_internal_ip()
        dst = self._rand_internal_ip()
        user = random.choice(self.USERNAMES[:3])
        actions = [
            f"sshd[{random.randint(1000,65000)}]: Accepted password for {user} from {src} port {random.randint(1024,65535)} - UNUSUAL_HOUR",
            f"winlogon: Logon Type 3 (Network) from {src} to {dst} user={user} - NEW_LATERAL",
            f"psexec: Remote execution from {src} on {dst} cmd=cmd.exe /c whoami",
        ]
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": src,
            "dest_ip": dst,
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([22, 3389, 445, 5985]),
            "protocol": "TCP",
            "username": user,
            "process": random.choice(["sshd", "winlogon", "psexec"]),
            "action": "lateral_movement",
            "message": random.choice(actions),
            "log_source": "auth",
            "label": "attack",
            "attack_type": "lateral_movement",
            "severity": random.uniform(0.75, 1.0),
        }

    def _gen_data_exfiltration(self, ts: datetime) -> Dict:
        src = self._rand_internal_ip()
        dst = self._rand_external_ip()
        bytes_out = random.randint(100000, 10000000)
        msg = (
            f"NETFLOW: {src}:{random.randint(1024,65535)} -> {dst}:{random.choice([443,53,8443])} "
            f"proto=TCP bytes={bytes_out} pkts={random.randint(100,5000)} dur={random.uniform(10,300):.1f}s flags=AP"
        )
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": src,
            "dest_ip": dst,
            "source_port": random.randint(1024, 65535),
            "dest_port": random.choice([443, 53, 8443]),
            "protocol": "TCP",
            "username": random.choice(self.USERNAMES[:4]),
            "process": "data_transfer",
            "action": "large_outbound_transfer",
            "message": msg,
            "log_source": "netflow",
            "label": "attack",
            "attack_type": "data_exfiltration",
            "severity": random.uniform(0.8, 1.0),
        }

    def _gen_malware_c2(self, ts: datetime) -> Dict:
        src = self._rand_internal_ip()
        dst = self._rand_external_ip()
        beacon_interval = random.choice([30, 60, 120, 300])
        msg = (
            f"DNS: {src} -> {dst} query=a{random.randint(1000,9999)}.evil-domain.xyz type=A "
            f"| BEACON interval={beacon_interval}s payload_size={random.randint(50,500)}b"
        )
        return {
            "timestamp": self._fmt_ts(ts),
            "log_id": str(uuid.uuid4()),
            "source_ip": src,
            "dest_ip": dst,
            "source_port": random.randint(1024, 65535),
            "dest_port": 53,
            "protocol": "UDP",
            "username": "-",
            "process": "dns_resolver",
            "action": "dns_beacon",
            "message": msg,
            "log_source": "dns",
            "label": "attack",
            "attack_type": "malware_c2",
            "severity": random.uniform(0.85, 1.0),
        }

    # ------------------------------------------------------------------
    # orchestrator
    # ------------------------------------------------------------------
    def _attack_generator(self, attack_type: str):
        mapping = {
            "port_scan": self._gen_port_scan,
            "brute_force": self._gen_brute_force,
            "sql_injection": self._gen_sql_injection,
            "xss": self._gen_xss,
            "dos": self._gen_dos,
            "lateral_movement": self._gen_lateral_movement,
            "data_exfiltration": self._gen_data_exfiltration,
            "malware_c2": self._gen_malware_c2,
        }
        return mapping[attack_type]

    def generate(self) -> Tuple[List[Dict], str]:
        """Generate all logs and save to disk. Returns (logs_list, csv_path)."""
        logs: List[Dict] = []

        # --- normal logs ---
        normal_generators = [
            self._gen_normal_syslog,
            self._gen_normal_netflow,
            self._gen_normal_weblog,
        ]
        for _ in range(self.num_normal):
            ts = self._rand_ts()
            gen = random.choice(normal_generators)
            logs.append(gen(ts))

        # --- attack logs ---
        per_attack = max(1, self.num_attack // len(self.attack_types))
        for atype in self.attack_types:
            gen_fn = self._attack_generator(atype)
            for _ in range(per_attack):
                ts = self._rand_ts()
                logs.append(gen_fn(ts))

        # sort by timestamp
        logs.sort(key=lambda x: x["timestamp"])

        # --- persist ---
        syn_dir = self.cfg["paths"]["data_synthetic"]
        os.makedirs(syn_dir, exist_ok=True)

        csv_path = os.path.join(syn_dir, "synthetic_logs.csv")
        fieldnames = list(logs[0].keys())
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(logs)

        raw_path = os.path.join(syn_dir, "synthetic_logs.txt")
        with open(raw_path, "w", encoding="utf-8") as f:
            for entry in logs:
                f.write(f'{entry["timestamp"]} {entry["message"]}\n')

        print(f"[LogGenerator] Generated {len(logs)} logs "
              f"({self.num_normal} normal, {len(logs)-self.num_normal} attack)")
        print(f"[LogGenerator] CSV  -> {csv_path}")
        print(f"[LogGenerator] Raw  -> {raw_path}")
        return logs, csv_path
