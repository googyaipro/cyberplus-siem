#!/usr/bin/env python3
"""
CyberPulse SIEM: Telegram SOC L3 Alert Dispatcher
Sends localized security incident alerts with threat distribution chart to Telegram.
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from config import get_env
from correlation_engine import compute_siem_correlation
from db_helper import get_psql_cmd
from i18n import normalize_lang, t


def get_top_critical_incidents(limit: int = 3):
    sql = f"""
    SELECT json_agg(t) FROM (
        SELECT host(attacker_ip) AS attacker_ip,
               MAX(target_port) AS target_port,
               MAX(target_service) AS target_service,
               MAX(incident_type) AS incident_type,
               MAX(mitre_technique) AS mitre_technique,
               MAX(severity) AS severity,
               MAX(spamhaus_verdict) AS spamhaus_verdict,
               COALESCE(MAX(blocklist_verdict), 'None') AS blocklist_verdict,
               COALESCE(MAX(abuseipdb_verdict), 'None') AS abuseipdb_verdict,
               COALESCE(MAX(country_code), 'UNK') AS country_code,
               SUM(total_flow_attempts) AS total_flow_attempts,
               json_agg(incident_id) AS incident_ids
        FROM security_incidents
        WHERE severity = 'CRITICAL' AND alert_sent_telegram = FALSE
        GROUP BY host(attacker_ip)
        ORDER BY
            (CASE
                WHEN MAX(spamhaus_verdict) LIKE '%XBL%' OR MAX(spamhaus_verdict) LIKE '%DROP%' OR MAX(spamhaus_verdict) LIKE '%SBL%' THEN 4
                WHEN MAX(abuseipdb_verdict) LIKE '%AbuseScore: 100%' OR MAX(abuseipdb_verdict) ~ 'AbuseScore: [8-9][0-9]%' THEN 3
                WHEN MAX(blocklist_verdict) LIKE '%attacks%' THEN 2
                WHEN MAX(spamhaus_verdict) LIKE '%PBL%' THEN 1
                ELSE 0
             END) DESC,
            SUM(total_flow_attempts) DESC
        LIMIT {int(limit)}
    ) t;
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    raw = res.stdout.strip()
    if not raw or raw == "null":
        return []
    return json.loads(raw)


def _strip_html(text: str) -> str:
    return (
        text.replace("<b>", "")
        .replace("</b>", "")
        .replace("<code>", "")
        .replace("</code>", "")
        .replace("<i>", "")
        .replace("</i>", "")
    )


def send_telegram_text(token: str, chat_id: str, text: str) -> dict:
    """Fallback dispatcher: sends clean text alert via sendMessage API."""
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML"
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8")
        if "can't parse entities" in err:
            payload_plain = json.dumps({"chat_id": chat_id, "text": _strip_html(text)}).encode("utf-8")
            req_plain = urllib.request.Request(url, data=payload_plain, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req_plain, timeout=10) as resp_p:
                return json.loads(resp_p.read().decode())
        raise


def send_telegram_photo(token: str, chat_id: str, photo_path: str, caption: str, lang: str = "en"):
    url = f"https://api.telegram.org/bot{token}/sendPhoto"

    with open(photo_path, "rb") as f:
        photo_bytes = f.read()

    boundary = "----WebKitFormBoundaryCyberPulse7MA4YWxkTrZu0gW"
    body = bytearray()

    body.extend(f"--{boundary}\r\n".encode())
    body.extend(f'Content-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'.encode())

    body.extend(f"--{boundary}\r\n".encode())
    body.extend(b'Content-Disposition: form-data; name="parse_mode"\r\n\r\nHTML\r\n')

    needs_split = len(caption) > 1020
    photo_cap = caption if not needs_split else t(lang, "tg_alert_split_caption")

    body.extend(f"--{boundary}\r\n".encode())
    body.extend(f'Content-Disposition: form-data; name="caption"\r\n\r\n{photo_cap}\r\n'.encode())

    body.extend(f"--{boundary}\r\n".encode())
    body.extend(b'Content-Disposition: form-data; name="photo"; filename="attack_chart.png"\r\n')
    body.extend(b"Content-Type: image/png\r\n\r\n")
    body.extend(photo_bytes)
    body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode())

    req = urllib.request.Request(url, data=body)
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")

    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            res_json = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        err_msg = e.read().decode("utf-8")
        print(f"[!] Telegram API HTTPError ({e.code}): {err_msg}", file=sys.stderr)
        if "can't parse entities" in err_msg:
            plain_cap = _strip_html(photo_cap)
            plain_body = bytearray()
            plain_body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'.encode())
            plain_body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="caption"\r\n\r\n{plain_cap}\r\n'.encode())
            plain_body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="attack_chart.png"\r\nContent-Type: image/png\r\n\r\n'.encode())
            plain_body.extend(photo_bytes)
            plain_body.extend(f"\r\n--{boundary}--\r\n".encode())
            req_fb = urllib.request.Request(url, data=plain_body)
            req_fb.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
            with urllib.request.urlopen(req_fb, timeout=12) as fb_resp:
                res_json = json.loads(fb_resp.read().decode())
        else:
            raise

    if needs_split and res_json.get("ok"):
        try:
            send_telegram_text(token, chat_id, caption)
        except Exception as e:
            print(f"[!] Follow-up sendMessage warning: {e}", file=sys.stderr)

    return res_json


def build_alert_caption(incidents: list, lang: str = "en") -> str:
    lang_code = normalize_lang(lang)
    top = incidents[0]
    total_attacks = sum(inc["total_flow_attempts"] for inc in incidents)

    caption = (
        f"{t(lang_code, 'tg_alert_title')}\n"
        f"{t(lang_code, 'tg_alert_meta', technique=top['mitre_technique'], service=top['target_service'], port=top['target_port'], total_attacks=total_attacks)}\n"
        f"━━━━━━━━━━━━━━━━━━━\n"
        f"{t(lang_code, 'tg_alert_top3')}\n"
    )

    for i, inc in enumerate(incidents, 1):
        sh = inc["spamhaus_verdict"]
        if "XBL" in sh:
            sh_short = "⚠️ XBL/SBL Botnet Drone"
        elif "PBL" in sh:
            sh_short = "⚠️ PBL ISP Dynamic Pool"
        elif "Clean" in sh:
            sh_short = "🛡️ Clean (ZEN)"
        else:
            sh_short = sh[:30]

        ab = inc.get("abuseipdb_verdict", "None")
        if "AbuseScore:" in ab:
            score_m = re.search(r"AbuseScore:\s*(\d+%)", ab)
            rep_m = re.search(r"\((\d+[\d,]*\s*reports)", ab)
            s_val = score_m.group(1) if score_m else "100%"
            r_val = rep_m.group(1) if rep_m else ""
            ab_icon = "🚨" if s_val != "0%" else "🟢"
            ab_short = f"{ab_icon} {s_val} ({r_val})" if r_val else f"{ab_icon} {s_val}"
        elif "Clean" in ab:
            ab_short = "🟢 0% Clean"
        elif "Private" in ab:
            ab_short = "🛡️ Private RFC1918"
        else:
            ab_short = "⚪ " + ab[:25]

        f2b = inc.get("blocklist_verdict", "None")
        f2b_short = ("🛡️ " + f2b) if "attacks" in f2b else ("⚪ " + f2b)
        country = f" [{inc['country_code']}]" if inc.get("country_code") and inc["country_code"] not in ("UNK", "LOCAL", "ERR", "") else ""

        caption += (
            f"{t(lang_code, 'tg_alert_host', idx=i, ip=inc['attacker_ip'], country=country, attempts=inc['total_flow_attempts'])}\n"
            f"   • Spamhaus: {sh_short}\n"
            f"   • AbuseIPDB: {ab_short}\n"
            f"   • Fail2ban: {f2b_short}\n"
        )

    ips_str = " ".join([inc["attacker_ip"] for inc in incidents])
    correlation_verdict = compute_siem_correlation(incidents, lang=lang_code)

    caption += (
        f"━━━━━━━━━━━━━━━━━━━\n"
        f"{t(lang_code, 'tg_alert_ban', ips=ips_str)}\n"
        f"━━━━━━━━━━━━━━━━━━━\n"
        f"🤖 <i>{correlation_verdict}</i>"
    )
    return caption


def main():
    parser = argparse.ArgumentParser(description="CyberPulse SIEM Telegram Alert Dispatcher")
    parser.add_argument("--lang", default=None, help="Alert language: en, fi, ru, ka")
    args = parser.parse_args()

    lang = normalize_lang(args.lang or get_env("REPORT_LANG", "") or get_env("DEFAULT_LANG", "en"))
    token = get_env("TELEGRAM_BOT_TOKEN", "")
    target_chats = []
    group_chat = get_env("TELEGRAM_GROUP_CHAT_ID", "")
    admin_chat = get_env("TELEGRAM_ADMIN_CHAT_ID", "")
    if group_chat:
        target_chats.append(group_chat)
    for cid in [c.strip() for c in admin_chat.split(",") if c.strip()]:
        if cid not in target_chats:
            target_chats.append(cid)

    incidents = get_top_critical_incidents(limit=3)
    if not incidents:
        print("[*] No pending critical incidents requiring Telegram notification.")
        return

    caption = build_alert_caption(incidents, lang=lang)
    chart_path = Path(__file__).resolve().parent.parent / "reports" / "sample_attack_chart.png"

    if token and target_chats and not token.startswith("your_"):
        sent_any = False
        for chat_id in target_chats:
            print(f"[*] Sending critical alert to Telegram chat {chat_id} (lang={lang})...")
            try:
                if chart_path.exists():
                    res = send_telegram_photo(token, chat_id, str(chart_path), caption, lang=lang)
                else:
                    print(f"[*] Chart {chart_path.name} not found, dispatching structured text alert fallback...")
                    res = send_telegram_text(token, chat_id, caption)

                if res.get("ok"):
                    print(f"[+] Telegram alert sent successfully to {chat_id}!")
                    sent_any = True
                else:
                    print(f"[!] Telegram API error for {chat_id}: {res}")
            except Exception as e:
                print(f"[!] Failed to send Telegram alert to {chat_id}: {e}")

        if sent_any:
            all_ids = []
            for inc in incidents:
                ids = inc.get("incident_ids", [])
                if isinstance(ids, list):
                    all_ids.extend([str(int(x)) for x in ids])
                elif "incident_id" in inc:
                    all_ids.append(str(int(inc["incident_id"])))
            if all_ids:
                ids_str = ",".join(all_ids)
                upd_sql = f"UPDATE security_incidents SET alert_sent_telegram = TRUE WHERE incident_id IN ({ids_str});"
                subprocess.run(get_psql_cmd(["-c", upd_sql]), check=True)
    else:
        print("[i] Telegram credentials not configured in .env yet. Alert payload generated successfully:")
        print("-" * 50)
        print(_strip_html(caption))
        print("-" * 50)


if __name__ == "__main__":
    main()
