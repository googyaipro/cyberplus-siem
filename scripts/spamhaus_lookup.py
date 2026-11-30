#!/usr/bin/env python3
"""
Spamhaus DQS (Data Query Service) Threat Intelligence Module
Performs high-speed DNSBL lookups against Spamhaus ZEN zone.
Includes automatic RFC1918 / loopback / link-local IP filtering.
"""

import ipaddress
import socket
import sys
from config import get_env, is_flag_enabled

# Mapping of Spamhaus ZEN return codes (127.0.0.X)
SPAMHAUS_RETURN_CODES = {
    "127.0.0.2": {"zone": "SBL", "category": "Spam & Malware Source", "severity": "HIGH", "score": 85},
    "127.0.0.3": {"zone": "CSS", "category": "Suspicious Sender (Snowshoe)", "severity": "MEDIUM", "score": 60},
    "127.0.0.4": {"zone": "XBL", "category": "Active Botnet Drone / Exploit / Trojan", "severity": "CRITICAL", "score": 95},
    "127.0.0.5": {"zone": "XBL", "category": "Compromised Host", "severity": "CRITICAL", "score": 90},
    "127.0.0.6": {"zone": "XBL", "category": "Malicious Proxy", "severity": "HIGH", "score": 85},
    "127.0.0.7": {"zone": "XBL", "category": "Botnet Controller", "severity": "CRITICAL", "score": 100},
    "127.0.0.9": {"zone": "DROP", "category": "Don't Route Or Peer (Hijacked Net)", "severity": "CRITICAL", "score": 100},
    "127.0.0.10": {"zone": "PBL", "category": "ISP Dynamic IP Pool (Policy)", "severity": "LOW", "score": 30},
    "127.0.0.11": {"zone": "PBL", "category": "ISP Dynamic IP Pool (Policy)", "severity": "LOW", "score": 30},
}


def is_spamhaus_enabled() -> bool:
    """Check SPAMHAUS_ENABLED feature flag from environment or .env file."""
    return is_flag_enabled("SPAMHAUS_ENABLED", default=True)


def load_env_dqs_key() -> str:
    """Read SPAMHAUS_DQS_KEY from environment or .env file."""
    val = get_env("SPAMHAUS_DQS_KEY", "")
    if val and not val.startswith("your_"):
        return val
    return ""


def lookup_spamhaus_zen(ip: str, dqs_key: str = None) -> dict:
    """
    Perform a Spamhaus DQS DNS query for a target IPv4.
    Private/RFC1918/loopback/link-local IPs are skipped before any external query.
    """
    clean_ip = ip.strip().split("/")[0]
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if ip_obj.version != 4:
            return {
                "ip": clean_ip,
                "status": "INVALID_IP",
                "is_malicious": False,
                "risk_score": 0,
                "verdict": "Invalid IPv4 format",
                "codes": [],
                "zones": [],
                "source": "Spamhaus DQS"
            }
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return {
                "ip": clean_ip,
                "status": "PRIVATE_IP",
                "is_malicious": False,
                "risk_score": 0,
                "verdict": "Private Network (RFC1918)",
                "codes": [],
                "zones": [],
                "source": "Spamhaus DQS (Internal Skipped)"
            }
    except ValueError:
        return {
            "ip": clean_ip,
            "status": "INVALID_IP",
            "is_malicious": False,
            "risk_score": 0,
            "verdict": "Invalid IPv4 format",
            "codes": [],
            "zones": [],
            "source": "Spamhaus DQS"
        }

    if not is_spamhaus_enabled():
        return {
            "ip": clean_ip,
            "status": "DISABLED",
            "is_malicious": False,
            "risk_score": 0,
            "verdict": "Spamhaus DQS feed disabled (SPAMHAUS_ENABLED=false)",
            "codes": [],
            "zones": [],
            "source": "Spamhaus DQS (Disabled)"
        }

    key = dqs_key or load_env_dqs_key()
    if not key or key.startswith("your_"):
        return {
            "ip": clean_ip,
            "status": "NO_KEY",
            "is_malicious": False,
            "risk_score": 0,
            "verdict": "Spamhaus DQS: Key not configured",
            "codes": [],
            "zones": [],
            "source": "Spamhaus DQS (Unconfigured)"
        }

    octets = clean_ip.split(".")
    reversed_ip = ".".join(reversed(octets))
    query_fqdn = f"{reversed_ip}.{key}.zen.dq.spamhaus.net"

    try:
        results = socket.getaddrinfo(query_fqdn, 0, socket.AF_INET)
        resolved_ips = sorted(list(set(r[4][0] for r in results)))

        zones = []
        max_score = 0
        descriptions = []

        for code in resolved_ips:
            if code in SPAMHAUS_RETURN_CODES:
                info = SPAMHAUS_RETURN_CODES[code]
                zones.append(info["zone"])
                descriptions.append(info["category"])
                max_score = max(max_score, info["score"])

        verdict_str = ", ".join(f"{z} ({d})" for z, d in zip(zones, descriptions)) if zones else "LISTED"

        return {
            "ip": clean_ip,
            "status": "LISTED" if resolved_ips else "CLEAN",
            "is_malicious": max_score >= 60,
            "risk_score": max_score,
            "verdict": verdict_str,
            "codes": resolved_ips,
            "zones": list(set(zones)),
            "source": "Spamhaus DQS (Live)"
        }

    except socket.gaierror:
        return {
            "ip": clean_ip,
            "status": "CLEAN",
            "is_malicious": False,
            "risk_score": 0,
            "verdict": "Clean (Not listed in Spamhaus ZEN)",
            "codes": [],
            "zones": [],
            "source": "Spamhaus DQS (Live)"
        }
    except Exception as e:
        return {
            "ip": clean_ip,
            "status": "ERROR",
            "is_malicious": False,
            "risk_score": 0,
            "verdict": f"Lookup error: {str(e)}",
            "codes": [],
            "zones": [],
            "source": "Error"
        }


if __name__ == "__main__":
    test_ip = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.2"
    print(f"Checking Spamhaus for IP: {test_ip}")
    res = lookup_spamhaus_zen(test_ip)
    print("Result:", res)
