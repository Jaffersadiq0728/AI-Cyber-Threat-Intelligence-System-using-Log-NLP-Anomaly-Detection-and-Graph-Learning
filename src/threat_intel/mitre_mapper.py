"""
MITRE ATT&CK Mapper
====================
Maps detected attack patterns to MITRE ATT&CK techniques,
providing standardized threat classification.
"""

from typing import Dict, List, Optional


class MitreMapper:
    """Maps attack types to MITRE ATT&CK framework techniques."""

    # Comprehensive mapping of attack patterns to MITRE ATT&CK
    ATTACK_MAPPING = {
        "port_scan": {
            "technique_id": "T1046",
            "technique_name": "Network Service Scanning",
            "tactic": "Discovery",
            "description": "Adversary scans network services to identify running services and potential vulnerabilities.",
            "severity_base": 0.5,
            "references": ["https://attack.mitre.org/techniques/T1046/"],
        },
        "brute_force": {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access",
            "description": "Adversary attempts to gain access by systematically guessing passwords or credentials.",
            "severity_base": 0.7,
            "sub_techniques": [
                {"id": "T1110.001", "name": "Password Guessing"},
                {"id": "T1110.002", "name": "Password Cracking"},
                {"id": "T1110.003", "name": "Password Spraying"},
            ],
            "references": ["https://attack.mitre.org/techniques/T1110/"],
        },
        "sql_injection": {
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
            "description": "Adversary exploits SQL injection vulnerability in web application to gain unauthorized access.",
            "severity_base": 0.85,
            "references": ["https://attack.mitre.org/techniques/T1190/"],
        },
        "xss": {
            "technique_id": "T1189",
            "technique_name": "Drive-by Compromise",
            "tactic": "Initial Access",
            "description": "Cross-site scripting attack to execute malicious scripts in user browsers.",
            "severity_base": 0.6,
            "references": ["https://attack.mitre.org/techniques/T1189/"],
        },
        "dos": {
            "technique_id": "T1498",
            "technique_name": "Network Denial of Service",
            "tactic": "Impact",
            "description": "Adversary floods target with traffic to degrade or block availability.",
            "severity_base": 0.75,
            "sub_techniques": [
                {"id": "T1498.001", "name": "Direct Network Flood"},
                {"id": "T1498.002", "name": "Reflection Amplification"},
            ],
            "references": ["https://attack.mitre.org/techniques/T1498/"],
        },
        "lateral_movement": {
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "tactic": "Lateral Movement",
            "description": "Adversary uses valid credentials to move laterally within the network.",
            "severity_base": 0.9,
            "sub_techniques": [
                {"id": "T1021.001", "name": "Remote Desktop Protocol"},
                {"id": "T1021.002", "name": "SMB/Windows Admin Shares"},
                {"id": "T1021.004", "name": "SSH"},
            ],
            "references": ["https://attack.mitre.org/techniques/T1021/"],
        },
        "data_exfiltration": {
            "technique_id": "T1041",
            "technique_name": "Exfiltration Over C2 Channel",
            "tactic": "Exfiltration",
            "description": "Adversary exfiltrates stolen data over the command-and-control channel.",
            "severity_base": 0.95,
            "sub_techniques": [
                {"id": "T1048.001", "name": "Exfiltration Over Symmetric Encrypted Non-C2"},
                {"id": "T1048.003", "name": "Exfiltration Over Unencrypted Non-C2"},
            ],
            "references": ["https://attack.mitre.org/techniques/T1041/"],
        },
        "malware_c2": {
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "tactic": "Command and Control",
            "description": "Malware communicates with C2 server using application layer protocols (DNS, HTTP).",
            "severity_base": 0.9,
            "sub_techniques": [
                {"id": "T1071.001", "name": "Web Protocols"},
                {"id": "T1071.004", "name": "DNS"},
                {"id": "T1573.001", "name": "Symmetric Cryptography"},
            ],
            "references": ["https://attack.mitre.org/techniques/T1071/"],
        },
    }

    # Kill chain stage mapping
    KILL_CHAIN = {
        "Initial Access": 1,
        "Discovery": 2,
        "Credential Access": 3,
        "Lateral Movement": 4,
        "Command and Control": 5,
        "Exfiltration": 6,
        "Impact": 7,
    }

    def map_attack(self, attack_type: str) -> Optional[Dict]:
        """Map an attack type to MITRE ATT&CK technique."""
        return self.ATTACK_MAPPING.get(attack_type)

    def map_multiple(self, attack_types: List[str]) -> List[Dict]:
        """Map multiple attack types to their MITRE techniques."""
        results = []
        for atype in attack_types:
            mapping = self.map_attack(atype)
            if mapping:
                result = mapping.copy()
                result["detected_attack"] = atype
                results.append(result)
        return results

    def get_kill_chain_stage(self, attack_type: str) -> Optional[int]:
        """Get kill chain stage number for an attack type."""
        mapping = self.map_attack(attack_type)
        if mapping:
            return self.KILL_CHAIN.get(mapping["tactic"], 0)
        return None

    def get_tactic_summary(self, attack_types: List[str]) -> Dict:
        """Summarize detected tactics across all attack types."""
        tactics = {}
        for atype in attack_types:
            mapping = self.map_attack(atype)
            if mapping:
                tactic = mapping["tactic"]
                if tactic not in tactics:
                    tactics[tactic] = {
                        "count": 0,
                        "techniques": [],
                        "kill_chain_stage": self.KILL_CHAIN.get(tactic, 0),
                    }
                tactics[tactic]["count"] += 1
                tactics[tactic]["techniques"].append({
                    "id": mapping["technique_id"],
                    "name": mapping["technique_name"],
                    "attack_type": atype,
                })
        return tactics

    def get_attack_matrix(self) -> Dict:
        """Return full MITRE ATT&CK matrix of supported techniques."""
        matrix = {}
        for attack_type, mapping in self.ATTACK_MAPPING.items():
            tactic = mapping["tactic"]
            if tactic not in matrix:
                matrix[tactic] = []
            matrix[tactic].append({
                "technique_id": mapping["technique_id"],
                "technique_name": mapping["technique_name"],
                "attack_type": attack_type,
                "severity_base": mapping["severity_base"],
            })
        return matrix
