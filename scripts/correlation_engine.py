#!/usr/bin/env python3
"""
CyberPulse SIEM: Threat Intelligence & Attack Correlation Engine (SOC L2/L3)
Analyzes attacking candidate nodes across multiple dimensions:
1. Subnet clustering (/24 CIDR aggregation)
2. Multi-vector correlation (MITRE techniques & targeted services)
3. Threat Intelligence Triangulation (Spamhaus DQS + AbuseIPDB v2 + Blocklist.de Fail2ban)
4. Anomaly detection for Zero-Day VPS infrastructure without reputation history
"""

import re
from i18n import normalize_lang, t


def compute_siem_correlation(incidents: list, lang: str = "en") -> str:
    """
    Computes a concise, actionable correlation verdict from an array of security incidents.
    Returns a localized formatted string suitable for Telegram alerts and SOC consoles.
    """
    lang_code = normalize_lang(lang)
    if not incidents:
        return t(lang_code, "corr_empty")

    normalized = []
    for inc in incidents:
        ip = inc.get("attacker_ip") or inc.get("ip") or ""
        attempts = inc.get("total_flow_attempts") or inc.get("attempts") or 0
        service = inc.get("target_service") or ""
        itype = inc.get("incident_type") or ""
        spamhaus = inc.get("spamhaus_verdict") or ""
        abuse = inc.get("abuseipdb_verdict") or ""
        blocklist = inc.get("blocklist_verdict") or ""
        country = inc.get("country_code") or ""
        normalized.append({
            "ip": ip,
            "attempts": attempts,
            "service": service,
            "incident_type": itype,
            "spamhaus": spamhaus,
            "abuse": abuse,
            "blocklist": blocklist,
            "country": country,
        })

    # 1. Subnet clustering (/24)
    subnets: dict[str, int] = {}
    for item in normalized:
        octets = item["ip"].split(".")
        if len(octets) == 4:
            s_net = ".".join(octets[:3]) + ".0/24"
            subnets[s_net] = subnets.get(s_net, 0) + 1

    shared_subnets = [s for s, count in subnets.items() if count > 1]

    # 2. Vector & Service analysis
    services = sorted(list(set(item["service"] for item in normalized if item["service"])))
    attack_types = sorted(list(set(item["incident_type"] for item in normalized if item["incident_type"])))
    is_multi_vector = len(services) > 1 or len(attack_types) > 1

    # 3. Multi-feed intelligence triangulation
    has_botnet = any("XBL" in item["spamhaus"] or "SBL" in item["spamhaus"] for item in normalized)
    has_pbl = any("PBL" in item["spamhaus"] for item in normalized)
    has_high_abuse = any(
        "AbuseScore: 100%" in item["abuse"] or bool(re.search(r"AbuseScore:\s*[89]\d%", item["abuse"]))
        for item in normalized
    )
    has_f2b = any("attacks" in item["blocklist"] for item in normalized)

    clean_vps_ips = [
        item["ip"] for item in normalized
        if ("Clean" in item["spamhaus"] or not item["spamhaus"])
        and ("0%" in item["abuse"] or "None" in item["abuse"] or "not configured" in item["abuse"])
        and ("None" in item["blocklist"] or not item["blocklist"])
        and item["attempts"] >= 500
    ]

    # 4. Synthesize correlation vector description
    if shared_subnets and is_multi_vector:
        vector_desc = t(lang_code, "corr_cluster_multi", subnet=shared_subnets[0], services=" + ".join(services))
    elif shared_subnets:
        vector_desc = t(lang_code, "corr_cluster_single", subnet=shared_subnets[0])
    elif any("DoS" in at for at in attack_types) or any("Slowloris" in at for at in attack_types):
        vector_desc = t(lang_code, "corr_dos", services=", ".join(services) if services else "HTTP")
    elif is_multi_vector:
        vector_desc = t(lang_code, "corr_multi_vector", services=" + ".join(services))
    elif "SSH" in services or any("SSH" in at for at in attack_types):
        vector_desc = t(lang_code, "corr_ssh")
    elif attack_types:
        vector_desc = t(lang_code, "corr_campaign", attack_type=attack_types[0])
    else:
        vector_desc = t(lang_code, "corr_default")

    # 5. Synthesize supporting evidence
    evidence = []
    if has_botnet and has_high_abuse:
        evidence.append(t(lang_code, "corr_ev_botnet_abuse"))
    elif has_botnet:
        evidence.append(t(lang_code, "corr_ev_botnet"))
    elif has_high_abuse:
        evidence.append(t(lang_code, "corr_ev_abuse"))

    if has_pbl and has_f2b:
        evidence.append(t(lang_code, "corr_ev_pbl_f2b"))
    elif has_f2b:
        evidence.append(t(lang_code, "corr_ev_f2b"))
    elif has_pbl:
        evidence.append(t(lang_code, "corr_ev_pbl"))

    if clean_vps_ips:
        clean_str = ", ".join(clean_vps_ips[:2])
        evidence.append(t(lang_code, "corr_ev_zeroday", ips=clean_str))

    if evidence:
        return t(lang_code, "corr_prefix", desc=vector_desc, evidence="; ".join(evidence))
    return t(lang_code, "corr_prefix_plain", desc=vector_desc)


if __name__ == "__main__":
    demo = [
        {"ip": "185.220.101.5", "target_service": "SSH", "incident_type": "SSH-Patator", "spamhaus_verdict": "XBL", "abuseipdb_verdict": "AbuseScore: 100%", "attempts": 1400},
        {"ip": "185.220.101.7", "target_service": "HTTP/HTTPS", "incident_type": "Web Attack", "spamhaus_verdict": "XBL", "abuseipdb_verdict": "AbuseScore: 100%", "attempts": 1100},
    ]
    for code in ("en", "fi", "ru", "ka"):
        print(code, "->", compute_siem_correlation(demo, lang=code))
