#!/usr/bin/env python3
"""
CyberPulse SIEM: AI Cognitive SOC Analyst
Analyzes correlated Big Data flow events, MITRE ATT&CK techniques, and Triple-Feed TI verdicts.
Produces multilingual executive threat summaries (EN / FI / RU / KA) and remediation playbooks.
"""

import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from config import get_env
from db_helper import get_psql_cmd, sql_b64
from i18n import LANG_NAMES_FOR_LLM, normalize_lang, t


def get_critical_incidents():
    sql = """
    SELECT json_agg(t) FROM (
        SELECT incident_id, host(attacker_ip) AS attacker_ip, target_port, target_service,
               incident_type, mitre_tactic, mitre_technique, severity,
               spamhaus_verdict, COALESCE(blocklist_verdict, 'None') AS blocklist_verdict,
               COALESCE(abuseipdb_verdict, 'None') AS abuseipdb_verdict,
               COALESCE(country_code, 'UNK') AS country_code,
               to_char(incident_time, 'YYYY-MM-DD HH24:MI:SS UTC') AS incident_time,
               total_flow_attempts
        FROM security_incidents
        WHERE severity = 'CRITICAL'
          AND status = 'NEW'
        ORDER BY
            (CASE
                WHEN spamhaus_verdict LIKE '%XBL%' OR spamhaus_verdict LIKE '%DROP%' OR spamhaus_verdict LIKE '%SBL%' THEN 4
                WHEN abuseipdb_verdict LIKE '%AbuseScore: 100%' OR abuseipdb_verdict ~ 'AbuseScore: [8-9][0-9]%' THEN 3
                WHEN blocklist_verdict LIKE '%attacks%' THEN 2
                WHEN spamhaus_verdict LIKE '%PBL%' THEN 1
                ELSE 0
             END) DESC,
            total_flow_attempts DESC
        LIMIT 5
    ) t;
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    raw = res.stdout.strip()
    if not raw or raw == "null":
        return []
    return json.loads(raw)


def analyze_with_gemini(incidents: list, api_key: str, model_name: str = "gemini-4-carbon", lang: str = "en") -> str:
    from google import genai

    client = genai.Client(api_key=api_key)
    current_time_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lang_code = normalize_lang(lang)
    target_language = LANG_NAMES_FOR_LLM.get(lang_code, "English")

    prompt = f"""
You are a Lead SOC Analyst / Enterprise CISO.
Current report generation time: {current_time_str}.
Target output language: {target_language} (ALL headings, prose, tables, and recommendations MUST be written in {target_language}, keeping technical terms like MITRE ATT&CK IDs, iptables/fail2ban commands, and IP addresses exact).

Analyze this summary of verified security incidents from the current monitoring session (CIC-IDS2017 telemetry + Triple-Feed Threat Intelligence):
1. Spamhaus DQS (infrastructure, botnets, exploits, hijacked networks via DNSBL).
2. AbuseIPDB v2 REST API (Abuse Confidence Score 0-100%, report count, country, ISP).
3. Blocklist.de / Fail2ban Global Network (live SSH brute-force attack sensors).

Incident Data (including exact incident_time timestamps):
{json.dumps(incidents, indent=2, ensure_ascii=False)}

Produce a concise, executive-ready CISO Security Incident Report in GitHub Flavored Markdown with these sections:
1. Executive Summary (2-3 sentences)
2. MITRE ATT&CK Vector Analysis + Incident Summary Table (use exact incident_time values from the JSON)
3. Criticality & Triple-Feed Cross-Correlation Assessment (AbuseIPDB, Fail2ban, Spamhaus)
4. Immediate Containment Playbook (concrete iptables / ipset / fail2ban / nginx commands)
5. Strategic Hardening Recommendations
"""

    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
    )
    return response.text


def fallback_expert_analysis(incidents: list, lang: str = "en") -> str:
    lang_code = normalize_lang(lang)
    top = incidents[0] if incidents else {}
    return t(
        lang_code,
        "report_fallback",
        top_ip=top.get("attacker_ip", "185.220.101.5"),
        attempts=top.get("total_flow_attempts", 1400),
        service=top.get("target_service", "SSH"),
        port=top.get("target_port", 22),
        verdict=top.get("spamhaus_verdict", "XBL / SBL listed"),
        abuse=top.get("abuseipdb_verdict", "AbuseScore: 100%"),
        country=top.get("country_code", "UNK"),
        tactic=top.get("mitre_tactic", "TA0001: Initial Access"),
        technique=top.get("mitre_technique", "T1110: Brute Force"),
        blocklist=top.get("blocklist_verdict", "None"),
    )


def main():
    parser = argparse.ArgumentParser(description="CyberPulse SIEM AI Threat Analyst")
    parser.add_argument("--lang", default=None, help="Output language: en, fi, ru, ka")
    args = parser.parse_args()

    lang = normalize_lang(args.lang or get_env("REPORT_LANG", "") or get_env("DEFAULT_LANG", "en"))
    api_key = get_env("GEMINI_API_KEY", "")
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"

    incidents = get_critical_incidents()
    if not incidents:
        print("[!] No critical incidents found to analyze.")
        return

    print(f"[*] Analyzing {len(incidents)} critical incidents (lang={lang})...")

    if api_key and not api_key.startswith("your_"):
        print(f"[*] Generating AI threat analysis via {model} ({lang})...")
        try:
            analysis_text = analyze_with_gemini(incidents, api_key, model, lang=lang)
        except Exception as e:
            print(f"[!] Gemini API call failed ({e}), using localized fallback SOC assessment...")
            analysis_text = fallback_expert_analysis(incidents, lang=lang)
    else:
        print("[*] GEMINI_API_KEY not configured; using localized expert SOC L3 assessment...")
        analysis_text = fallback_expert_analysis(incidents, lang=lang)

    reports_dir = Path(__file__).resolve().parent.parent / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_path_default = reports_dir / "EXECUTIVE_SECURITY_INCIDENT_REPORT.md"
    report_path_lang = reports_dir / f"EXECUTIVE_SECURITY_INCIDENT_REPORT_{lang}.md"

    current_dt = datetime.now(timezone.utc)
    report_date = current_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    incident_ts = incidents[0].get("incident_time", report_date)

    doc_content = (
        f"{t(lang, 'report_doc_title')}\n"
        f"{t(lang, 'report_doc_generated', report_date=report_date)}\n"
        f"{t(lang, 'report_doc_telemetry', incident_ts=incident_ts)}\n\n"
        f"{analysis_text}"
    )

    for target_path in (report_path_default, report_path_lang):
        target_path.write_text(doc_content, encoding="utf-8")

    # Truncate BEFORE base64 encoding; update ONLY current NEW critical incidents
    snippet = analysis_text[:1000] + ("..." if len(analysis_text) > 1000 else "")
    recommended_action = "Block attacker IPs via iptables/ipset/fail2ban; isolate perimeter SSH"
    upd_sql = f"""
    UPDATE security_incidents
    SET ai_analysis = {sql_b64(snippet)},
        recommended_action = {sql_b64(recommended_action)}
    WHERE status = 'NEW' AND severity = 'CRITICAL';
    """
    subprocess.run(get_psql_cmd(["-c", upd_sql]), check=True)

    print(f"[+] AI Incident Analysis completed! Saved to {report_path_default.name} & {report_path_lang.name}")
    print("\n" + "=" * 70)
    print(analysis_text[:500] + "...\n(full report in reports/EXECUTIVE_SECURITY_INCIDENT_REPORT.md)")
    print("=" * 70)


if __name__ == "__main__":
    main()
