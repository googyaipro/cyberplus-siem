#!/usr/bin/env python3
"""
CyberPulse SIEM: Compact Threat Chart Generator
Generates a modern, compact dark-mode horizontal bar chart via QuickChart API
based on real-time SQL data in PostgreSQL (v_attack_distribution).
"""

import os
import sys
import json
import urllib.parse
import urllib.request
import subprocess
from pathlib import Path

# Add scripts directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import get_env
from db_helper import get_psql_cmd

def load_quickchart_base_url() -> str:
    """Read QUICKCHART_BASE_URL from environment or .env file."""
    return get_env("QUICKCHART_BASE_URL", "https://quickchart.io/chart") or "https://quickchart.io/chart"

def fetch_attack_distribution():
    """Retrieve attack categories and counts from PostgreSQL view."""
    sql = """
    SELECT json_agg(t) FROM (
        SELECT threat_category, flow_count, percentage
        FROM v_attack_distribution
        WHERE threat_category != 'BENIGN'
        ORDER BY flow_count DESC
    ) t;
    """
    try:
        cmd = get_psql_cmd(["-t", "-A", "-c", sql])
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        raw = res.stdout.strip()
        if raw and raw != "null":
            return json.loads(raw)
    except Exception as e:
        print(f"[!] Warning: Failed to query PostgreSQL ({e})", file=sys.stderr)
    return []

def generate_compact_chart(output_path: Path = None):
    if output_path is None:
        output_path = Path(__file__).resolve().parent.parent / "reports" / "sample_attack_chart.png"

    data = fetch_attack_distribution()
    if not data:
        print("[!] No attack distribution data available in PostgreSQL. Skipping chart generation.")
        return

    # Clean category names for compact display
    clean_labels = []
    counts = []
    for item in data:
        cat = item["threat_category"]
        cat = cat.replace("Web Attack – ", "").replace("DoS ", "")
        clean_labels.append(cat)
        counts.append(item["flow_count"])

    # High-contrast cybersecurity palette
    palette = ["#EF4444", "#F59E0B", "#8B5CF6", "#EC4899", "#3B82F6", "#06B6D4"]

    chart_config = {
        "type": "horizontalBar",
        "data": {
            "labels": clean_labels,
            "datasets": [{
                "data": counts,
                "backgroundColor": palette[:len(counts)],
                "borderWidth": 0
            }]
        },
        "options": {
            "legend": {"display": False},
            "title": {
                "display": True,
                "text": "CyberPulse SOC • Attack Vectors (CIC-IDS2017)",
                "fontColor": "#f8fafc",
                "fontSize": 13,
                "padding": 12
            },
            "scales": {
                "xAxes": [{
                    "ticks": {
                        "fontColor": "#94a3b8",
                        "beginAtZero": True,
                        "fontSize": 10
                    },
                    "gridLines": {"color": "#1e293b"}
                }],
                "yAxes": [{
                    "ticks": {
                        "fontColor": "#f1f5f9",
                        "fontSize": 11,
                        "fontStyle": "bold"
                    },
                    "gridLines": {"display": False}
                }]
            },
            "plugins": {
                "datalabels": {
                    "color": "#ffffff",
                    "font": {"weight": "bold", "size": 10},
                    "anchor": "end",
                    "align": "start"
                }
            }
        }
    }

    base_url = load_quickchart_base_url()
    encoded = urllib.parse.quote(json.dumps(chart_config))
    # 550x230: Ultra compact height, perfect for mobile Telegram
    url = f"{base_url}?w=550&h=230&bkg=%230f172a&c={encoded}"

    print(f"[*] Requesting compact horizontal chart from QuickChart API...")
    req = urllib.request.Request(url, headers={"User-Agent": "CyberPulse-SIEM/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            img_bytes = resp.read()

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(img_bytes)
        print(f"[+] Compact threat chart saved to {output_path} ({len(img_bytes):,} bytes)")
        return output_path
    except Exception as e:
        print(f"[!] Warning: QuickChart rendering failed ({e}). Proceeding gracefully without chart image.", file=sys.stderr)
        return None

if __name__ == "__main__":
    generate_compact_chart()
