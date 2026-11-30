#!/usr/bin/env python3
"""
CyberPulse SIEM: AbuseIPDB v2 Threat Intelligence Resolver
Queries AbuseIPDB API v2 to retrieve Abuse Confidence Score, total reports,
geolocation country code, ISP, and usage type for targeted public IPv4 addresses.
Includes automatic RFC1918 private IP filtering to preserve API quota.
"""

import ipaddress
import json
import sys
import urllib.error
import urllib.request
from config import get_env, is_flag_enabled


def is_abuseipdb_enabled() -> bool:
    """Check ABUSEIPDB_ENABLED feature flag from environment or .env file."""
    return is_flag_enabled("ABUSEIPDB_ENABLED", default=True)


def load_env_abuseipdb_key() -> str:
    """Read ABUSEIPDB_API_KEY from environment or .env file."""
    val = get_env("ABUSEIPDB_API_KEY", "")
    if val and not val.startswith("your_"):
        return val
    return ""


def lookup_abuseipdb(ip: str, api_key: str = None) -> dict:
    """
    Perform an AbuseIPDB v2 check for an IPv4 address.
    Returns structured threat intelligence dictionary.
    """
    clean_ip = ip.split("/")[0].strip()

    # 1. Skip private RFC1918 IPs to preserve quota and prevent data leakage
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return {
                "ip": clean_ip,
                "status": "PRIVATE_IP",
                "score": 0,
                "total_reports": 0,
                "distinct_users": 0,
                "country": "LOCAL",
                "isp": "RFC1918 Private Network",
                "usage_type": "Internal",
                "verdict": "Private Network (RFC1918)",
                "is_malicious": False,
                "source": "AbuseIPDB (Internal Skipped)"
            }
    except ValueError:
        return {
            "ip": clean_ip,
            "status": "INVALID_IP",
            "score": 0,
            "total_reports": 0,
            "distinct_users": 0,
            "country": "ERR",
            "isp": "Malformed IP",
            "usage_type": "",
            "verdict": "Invalid IPv4 format",
            "is_malicious": False,
            "source": "AbuseIPDB"
        }

    if not is_abuseipdb_enabled():
        return {
            "ip": clean_ip,
            "status": "DISABLED",
            "score": 0,
            "total_reports": 0,
            "distinct_users": 0,
            "country": "DISABLED",
            "isp": "Feed Disabled",
            "usage_type": "Unknown",
            "verdict": "AbuseIPDB feed disabled (ABUSEIPDB_ENABLED=false)",
            "is_malicious": False,
            "source": "AbuseIPDB (Disabled)"
        }

    key = api_key or load_env_abuseipdb_key()
    if not key or key.startswith("your_"):
        return {
            "ip": clean_ip,
            "status": "NO_API_KEY",
            "score": 0,
            "total_reports": 0,
            "distinct_users": 0,
            "country": "UNK",
            "isp": "Not checked (No API Key)",
            "usage_type": "",
            "verdict": "AbuseIPDB: Key not configured",
            "is_malicious": False,
            "source": "AbuseIPDB (Unconfigured)"
        }

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={clean_ip}&maxAgeInDays=90&verbose"
    headers = {
        "Key": key,
        "Accept": "application/json",
        "User-Agent": "CyberPulse-SIEM/2.0"
    }

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8")).get("data", {})

        score = data.get("abuseConfidenceScore", 0)
        reports = data.get("totalReports", 0)
        distinct_users = data.get("numDistinctUsers", 0)
        country = data.get("countryCode") or "UNK"
        isp = data.get("isp") or "Unknown ISP"
        usage = data.get("usageType") or ""

        if score > 0:
            usage_str = f" | {usage}" if usage else ""
            verdict = f"AbuseScore: {score}% ({reports:,} reports | {country}{usage_str})"
        else:
            verdict = f"Clean (0% AbuseScore | {country})"

        is_malicious = score >= 50 or reports > 10

        return {
            "ip": clean_ip,
            "status": "MALICIOUS" if is_malicious else "CLEAN",
            "score": score,
            "total_reports": reports,
            "distinct_users": distinct_users,
            "country": country,
            "isp": isp,
            "usage_type": usage,
            "verdict": verdict,
            "is_malicious": is_malicious,
            "source": "AbuseIPDB v2"
        }
    except urllib.error.HTTPError as e:
        if e.code == 429:
            verdict = "AbuseIPDB: Daily rate limit exceeded (429)"
        elif e.code in (401, 403):
            verdict = "AbuseIPDB: Invalid API Key"
        else:
            verdict = f"AbuseIPDB HTTP {e.code}"
        return {
            "ip": clean_ip,
            "status": f"HTTP_{e.code}",
            "score": 0,
            "total_reports": 0,
            "distinct_users": 0,
            "country": "ERR",
            "isp": f"Error {e.code}",
            "usage_type": "",
            "verdict": verdict,
            "is_malicious": False,
            "source": "AbuseIPDB v2 (Error)"
        }
    except Exception as e:
        return {
            "ip": clean_ip,
            "status": "TIMEOUT",
            "score": 0,
            "total_reports": 0,
            "distinct_users": 0,
            "country": "ERR",
            "isp": "Connection Error",
            "usage_type": "",
            "verdict": f"AbuseIPDB Query Error: {e}",
            "is_malicious": False,
            "source": "AbuseIPDB v2 (Exception)"
        }


if __name__ == "__main__":
    test_ip = sys.argv[1] if len(sys.argv) > 1 else "185.220.101.5"
    print(f"Checking AbuseIPDB for IP: {test_ip}")
    res = lookup_abuseipdb(test_ip)
    print("Result:", json.dumps(res, indent=2, ensure_ascii=False))
