#!/usr/bin/env python3
"""
CyberPulse SIEM: pfSense / Remote Syslog Real-Time Collector
Listens on UDP (default port 5140) for incoming pfSense filterlog events,
extracts firewall drops/blocks, normalizes them, and streams batches
into PostgreSQL staging_security_logs.

Author: Igor Kramarenko (googyaipro / Ingvar Kraemer)
"""

import os
import sys
import time
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

# Add scripts directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from db_helper import get_psql_cmd

LISTEN_HOST = os.getenv("SYSLOG_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("PFSENSE_UDP_PORT", "5140"))
BATCH_SIZE = int(os.getenv("SYSLOG_BATCH_SIZE", "500"))
FLUSH_INTERVAL = float(os.getenv("SYSLOG_FLUSH_INTERVAL", "3.0"))

def parse_filterlog_line(raw_line: str) -> dict | None:
    """
    Parses a single pfSense filterlog CSV line.
    Format:
    ... filterlog[PID]: rule,subrule,anchor,tracker,iface,reason,action,dir,ip_ver,...
    """
    try:
        if "filterlog" not in raw_line:
            return None

        # Extract CSV part after filterlog[...]:
        csv_part = raw_line.split("filterlog", 1)[1].split(":", 1)[1].strip()
        parts = [p.strip() for p in csv_part.split(",")]

        if len(parts) < 22:
            return None

        action = parts[6].lower()     # pass / block
        direction = parts[7].lower()  # in / out
        ip_ver = parts[8]             # 4 / 6

        # Focus on inbound blocked traffic on perimeter interfaces
        if ip_ver != "4" or action != "block" or direction != "in":
            return None

        proto = parts[16].upper()
        src_ip = parts[18]
        dst_ip = parts[19]
        src_port = int(parts[20]) if parts[20].isdigit() else 0
        dst_port = int(parts[21]) if parts[21].isdigit() else 0

        # Classify attack profile from target port
        if dst_port in (22, 2222):
            label = "SSH-Patator"
        elif dst_port in (80, 443, 8080, 8443):
            label = "Web Attack – Sql Injection"
        elif dst_port in (21, 23, 3389, 445):
            label = "SSH-Patator"
        else:
            label = "PortScan"

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        flow_id = f"pfsense-{src_ip}-{dst_port}-{int(time.time() * 1000)}"

        return {
            "flow_id": flow_id,
            "source_ip": src_ip,
            "source_port": src_port,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": proto,
            "timestamp_raw": now_str,
            "attack_label": label
        }
    except Exception:
        return None

def flush_batch(batch: list):
    """Bulk loads parsed events into staging_security_logs via psql COPY."""
    if not batch:
        return

    tsv_lines = []
    for b in batch:
        # Match staging_security_logs schema
        line = (
            f"{b['flow_id']}\t{b['source_ip']}\t{b['source_port']}\t"
            f"{b['destination_ip']}\t{b['destination_port']}\t{b['protocol']}\t"
            f"{b['timestamp_raw']}\t1000\t5\t5\t500\t500\t100.0\t10.0\t{b['attack_label']}"
        )
        tsv_lines.append(line)

    payload = "\n".join(tsv_lines) + "\n"
    copy_sql = """
    COPY staging_security_logs (
        flow_id, source_ip, source_port, destination_ip, destination_port,
        protocol, timestamp_raw, flow_duration, total_fwd_packets,
        total_bwd_packets, total_fwd_bytes, total_bwd_bytes,
        flow_bytes_per_s, flow_packets_per_s, attack_label
    ) FROM STDIN WITH (FORMAT text);
    """
    cmd = get_psql_cmd(["-c", copy_sql])
    subprocess.run(cmd, input=payload, text=True, check=True)
    print(f"[+] Ingested {len(batch)} real-time pfSense events into staging_security_logs")

def start_collector(host: str = LISTEN_HOST, port: int = LISTEN_PORT):
    """Runs high-speed UDP Syslog listening loop."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.settimeout(1.0)
    print(f"[*] CyberPulse pfSense Collector active on UDP {host}:{port}...")

    batch = []
    last_flush = time.time()

    try:
        while True:
            try:
                data, _ = sock.recvfrom(8192)
                raw = data.decode("utf-8", errors="ignore")
                event = parse_filterlog_line(raw)
                if event:
                    batch.append(event)
            except socket.timeout:
                pass

            if len(batch) >= BATCH_SIZE or (batch and time.time() - last_flush >= FLUSH_INTERVAL):
                flush_batch(batch)
                batch.clear()
                last_flush = time.time()
    except KeyboardInterrupt:
        print("\n[*] Shutting down pfSense collector...")
        flush_batch(batch)

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        # Self-test parser on synthetic sample
        sample = (
            "<134>Nov 15 19:40:00 pfsense filterlog[41951]: 4,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,185.220.101.5,192.168.1.1,54321,22,0,S,123456789,,65535,,mss;sackOK"
        )
        res = parse_filterlog_line(sample)
        print("[*] Self-test parse result:", res)
        assert res is not None, "Parser failed to parse valid pfSense sample!"
        assert res["source_ip"] == "185.220.101.5"
        assert res["destination_port"] == 22
        assert res["attack_label"] == "SSH-Patator"
        print("[+] pfSense collector self-test passed!")
    else:
        start_collector()
