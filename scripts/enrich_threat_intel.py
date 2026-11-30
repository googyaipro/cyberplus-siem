#!/usr/bin/env python3
"""
CyberPulse SIEM: Multi-Feed Threat Intelligence Enrichment Worker
Correlates three complementary enterprise feeds:
1. Spamhaus DQS (Infrastructure / Botnet / Exploit Drone Status via DNSBL)
2. AbuseIPDB v2 (Crowdsourced Abuse Confidence Score & Geolocation via REST API)
3. Blocklist.de (Live Fail2ban Network / SSH Brute-Force Reports via REST API)
"""

import ipaddress
import json
import subprocess
import time
import urllib.request
from abuseipdb_lookup import lookup_abuseipdb
from db_helper import get_psql_cmd, sql_b64
from spamhaus_lookup import load_env_dqs_key, lookup_spamhaus_zen


def get_high_risk_candidates(limit: int = 15):
    """
    Retrieve top attacking candidate IPs from clean_security_events for current batch,
    joining threat_intel_cache to determine if a fresh external lookup is needed.
    """
    sql = f"""
    SELECT json_agg(t) FROM (
        SELECT host(e.source_ip) AS ip,
               e.destination_port AS port,
               e.threat_category,
               COUNT(*) AS attempts,
               c.spamhaus_status,
               c.spamhaus_codes,
               c.risk_score,
               c.is_malicious,
               c.blocklist_attacks,
               c.blocklist_reports,
               c.abuseipdb_score,
               c.abuseipdb_reports,
               c.abuseipdb_country,
               c.abuseipdb_isp,
               c.abuseipdb_verdict,
               (c.ip_address IS NULL OR c.last_checked_at < NOW() - INTERVAL '24 hours' OR c.abuseipdb_verdict IS NULL OR c.abuseipdb_verdict = '' OR c.abuseipdb_verdict = 'None') AS needs_lookup
        FROM clean_security_events e
        LEFT JOIN threat_intel_cache c ON e.source_ip = c.ip_address
        WHERE e.threat_category != 'BENIGN'
        GROUP BY e.source_ip, e.destination_port, e.threat_category,
                 c.ip_address, c.spamhaus_status, c.spamhaus_codes, c.risk_score,
                 c.is_malicious, c.blocklist_attacks, c.blocklist_reports,
                 c.abuseipdb_score, c.abuseipdb_reports, c.abuseipdb_country,
                 c.abuseipdb_isp, c.abuseipdb_verdict, c.last_checked_at
        ORDER BY attempts DESC
        LIMIT {int(limit)}
    ) t;
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    raw = res.stdout.strip()
    if not raw or raw == "null":
        return []
    return json.loads(raw)


def lookup_blocklist_de(ip: str) -> dict:
    """Query Blocklist.de (global Fail2ban brute force reporting network)."""
    clean_ip = ip.strip().split("/")[0]
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return {"attacks": 0, "reports": 0, "verdict": "Private Network (RFC1918)"}
    except ValueError:
        return {"attacks": 0, "reports": 0, "verdict": "Invalid IPv4 format"}

    url = f"https://api.blocklist.de/api.php?ip={clean_ip}&format=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CyberPulse-SIEM/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            attacks = int(data.get("attacks", 0))
            reports = int(data.get("reports", 0))
            verdict = f"Fail2ban: {attacks} attacks ({reports} servers reporting)" if attacks > 0 else "No Fail2ban reports"
            return {"attacks": attacks, "reports": reports, "verdict": verdict}
    except Exception as e:
        return {"attacks": 0, "reports": 0, "verdict": f"Blocklist check skipped ({e})"}


def enrich_and_save():
    dqs_key = load_env_dqs_key()
    print("[*] Multi-Feed Threat Intel Enrichment started (Spamhaus DQS + AbuseIPDB + Fail2ban)...")

    candidates = get_high_risk_candidates(limit=15)
    if not candidates:
        print("[!] No attack flows found in clean_security_events.")
        return

    # Archive previous batch so current batch has fresh NEW incidents
    archive_sql = "UPDATE security_incidents SET status = 'ARCHIVED', alert_sent_telegram = TRUE WHERE status = 'NEW';"
    subprocess.run(get_psql_cmd(["-c", archive_sql]), check=True)

    print(f"[*] Correlating {len(candidates)} high-risk candidate IPs for current batch...")

    mitre_map = {
        "SSH-Patator": {"tactic": "TA0001: Initial Access", "technique": "T1110.001: Password Guessing", "service": "SSH"},
        "Web Attack – Sql Injection": {"tactic": "TA0001: Initial Access", "technique": "T1190: Exploit Public-Facing Application", "service": "HTTP/HTTPS"},
        "Web Attack – XSS": {"tactic": "TA0001: Initial Access", "technique": "T1189: Drive-by Compromise", "service": "HTTP"},
        "PortScan": {"tactic": "TA0043: Reconnaissance", "technique": "T1046: Network Service Discovery", "service": "Multi-Port"},
        "DoS Slowloris": {"tactic": "TA0040: Impact", "technique": "T1499.003: Application Exhaustion", "service": "HTTP"}
    }

    results = []

    for item in candidates:
        ip = str(item["ip"]).strip()
        port = int(item["port"])
        category = str(item["threat_category"])
        attempts = int(item["attempts"])
        needs_lookup = item.get("needs_lookup", True)

        if needs_lookup:
            # Feed 1: Spamhaus DQS DNSBL
            t0 = time.time()
            spamhaus_res = lookup_spamhaus_zen(ip, dqs_key)
            latency_ms = round((time.time() - t0) * 1000, 2)

            # Feed 2: Blocklist.de Fail2ban Brute Force Feed
            blocklist_res = lookup_blocklist_de(ip)

            # Feed 3: AbuseIPDB v2 REST API (Confidence Score, Country, ISP)
            abuse_res = lookup_abuseipdb(ip)

            status = spamhaus_res.get("status", "CLEAN")
            codes_str = ", ".join(spamhaus_res.get("codes", []))
            risk_score = int(spamhaus_res.get("risk_score", 0))

            abuse_score = int(abuse_res.get("score", 0))
            abuse_reports = int(abuse_res.get("total_reports", 0))
            abuse_country = str(abuse_res.get("country", ""))[:8]
            abuse_isp = str(abuse_res.get("isp", ""))
            abuse_verdict = str(abuse_res.get("verdict", "None"))

            risk_score = max(risk_score, abuse_score)
            if blocklist_res["attacks"] > 0:
                risk_score = max(risk_score, min(70 + blocklist_res["attacks"] * 2, 100))

            is_mal = bool(
                spamhaus_res.get("is_malicious", False)
                or blocklist_res["attacks"] > 0
                or abuse_res.get("is_malicious", False)
            )
            spam_verdict = str(spamhaus_res.get("verdict", "Clean"))
            bl_verdict = str(blocklist_res["verdict"])

            cache_sql = f"""
            INSERT INTO threat_intel_cache (
                ip_address, spamhaus_status, spamhaus_codes, risk_score,
                is_malicious, blocklist_attacks, blocklist_reports,
                abuseipdb_score, abuseipdb_reports, abuseipdb_country, abuseipdb_isp, abuseipdb_verdict,
                query_latency_ms
            ) VALUES (
                {sql_b64(ip)}::INET, {sql_b64(status)}, {sql_b64(codes_str)}, {risk_score},
                {str(is_mal).upper()}, {int(blocklist_res["attacks"])}, {int(blocklist_res["reports"])},
                {abuse_score}, {abuse_reports}, {sql_b64(abuse_country)}, {sql_b64(abuse_isp)}, {sql_b64(abuse_verdict)},
                {latency_ms}
            )
            ON CONFLICT (ip_address) DO UPDATE SET
                spamhaus_status = EXCLUDED.spamhaus_status,
                spamhaus_codes = EXCLUDED.spamhaus_codes,
                risk_score = EXCLUDED.risk_score,
                is_malicious = EXCLUDED.is_malicious,
                blocklist_attacks = EXCLUDED.blocklist_attacks,
                blocklist_reports = EXCLUDED.blocklist_reports,
                abuseipdb_score = EXCLUDED.abuseipdb_score,
                abuseipdb_reports = EXCLUDED.abuseipdb_reports,
                abuseipdb_country = EXCLUDED.abuseipdb_country,
                abuseipdb_isp = EXCLUDED.abuseipdb_isp,
                abuseipdb_verdict = EXCLUDED.abuseipdb_verdict,
                query_latency_ms = EXCLUDED.query_latency_ms,
                last_checked_at = NOW();
            """
            subprocess.run(get_psql_cmd(["-c", cache_sql]), check=True)
        else:
            status = item.get("spamhaus_status") or "CLEAN"
            risk_score = int(item.get("risk_score") or 0)
            f2b_attacks = int(item.get("blocklist_attacks") or 0)
            f2b_reports = int(item.get("blocklist_reports") or 0)
            abuse_score = int(item.get("abuseipdb_score") or 0)
            abuse_country = str(item.get("abuseipdb_country") or "")[:8]
            spam_verdict = "XBL / SBL listed" if "XBL" in status else ("Clean" if status == "CLEAN" else status)
            bl_verdict = f"Fail2ban: {f2b_attacks} attacks ({f2b_reports} servers)" if f2b_attacks > 0 else "None"
            abuse_verdict = str(item.get("abuseipdb_verdict") or "None")

        # Severity Assessment (Tri-Feed Correlation)
        if risk_score >= 80 or attempts > 1000 or (status == "LISTED" or "XBL" in status) or abuse_score >= 80:
            severity = "CRITICAL"
        elif risk_score >= 50 or attempts > 500 or abuse_score >= 25:
            severity = "HIGH"
        elif risk_score >= 25 or abuse_score >= 10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        mitre_info = mitre_map.get(category, {"tactic": "TA0001: Initial Access", "technique": "T1110: Unknown", "service": "TCP"})
        masked_ip = f"{ip[:7]}***"

        inc_sql = f"""
        INSERT INTO security_incidents (
            attacker_ip, attacker_ip_masked, target_port, target_service,
            incident_type, mitre_tactic, mitre_technique, severity,
            spamhaus_verdict, blocklist_verdict, abuseipdb_verdict, country_code,
            total_flow_attempts, status, alert_sent_telegram, incident_time
        ) VALUES (
            {sql_b64(ip)}::INET, {sql_b64(masked_ip)}, {port}, {sql_b64(mitre_info["service"])},
            {sql_b64(category)}, {sql_b64(mitre_info["tactic"])}, {sql_b64(mitre_info["technique"])}, {sql_b64(severity)},
            {sql_b64(spam_verdict)}, {sql_b64(bl_verdict)}, {sql_b64(abuse_verdict)}, {sql_b64(abuse_country)},
            {attempts}, 'NEW', FALSE, NOW()
        );
        """
        subprocess.run(get_psql_cmd(["-c", inc_sql]), check=True)

        results.append({
            "ip": ip,
            "category": category,
            "port": port,
            "attempts": attempts,
            "spamhaus": status,
            "abuse_score": abuse_score,
            "severity": severity
        })
        cache_indicator = "[Cache]" if not needs_lookup else "[Lookup]"
        print(f"  {cache_indicator} Tri-Feed: {ip:15} | Attempts: {attempts:4} | Spamhaus: {status:10} | AbuseIPDB: {abuse_score:3}% | Sev: {severity}")

    print(f"\n[+] Successfully correlated {len(results)} IPs across Spamhaus DQS, AbuseIPDB & Blocklist.de feeds!")


if __name__ == "__main__":
    enrich_and_save()
