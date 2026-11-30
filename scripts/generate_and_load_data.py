#!/usr/bin/env python3
"""
CyberPulse SIEM: Big Data Generator & High-Speed Bulk Loader
Generates 150,000+ realistic network flows compliant with the Canadian Institute
for Cybersecurity (CIC-IDS2017) benchmark, including normal traffic, attack waves,
and dirty data anomalies (duplicates, mixed date formats, malformed IPs).
"""

import os
import sys
import time
import random
import subprocess
from datetime import datetime, timedelta
from config import get_env
from db_helper import get_psql_cmd

def get_target_rows() -> int:
    """
    Returns a random row count multiple of 10,000 in range [150000, 200000]
    (i.e. 150k, 160k, 170k, 180k, 190k, 200k), unless explicitly overridden
    with a specific custom integer in DATASET_ROWS_LIMIT.
    """
    env_limit = get_env("DATASET_ROWS_LIMIT", "")

    if env_limit and env_limit.isdigit() and int(env_limit) > 0 and int(env_limit) != 150000:
        return int(env_limit)

    # Random multiple of 10,000 between 150,000 and 200,000 inclusive
    choices = list(range(150000, 200001, 10000))
    chosen = random.choice(choices)
    print(f"[*] Dynamic Big Data batch size selected: {chosen:,} flows")
    return chosen

ROWS_TOTAL = get_target_rows()

# Attacker IP pools for attack waves (includes active Fail2ban / Blocklist.de IPs)
SSH_ATTACKERS = ["1.1.220.166", "1.162.194.101", "185.220.101.5", "194.26.29.112"]
WEB_ATTACKERS = ["185.191.171.4", "193.106.191.22", "89.248.165.141", "185.220.101.7"]
PORTSCAN_ATTACKERS = ["192.168.10.50", "192.168.10.51"]
DOS_ATTACKERS = ["185.143.223.11", "103.203.57.18"]

# Legitimate enterprise IP pools
INTERNAL_HOSTS = [f"192.168.1.{i}" for i in range(10, 200)]
CORPORATE_SERVERS = ["10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.50"]
PUBLIC_DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "77.88.8.8"]

COMMON_PORTS = [80, 443, 53, 123, 8080, 8443]
TARGET_PORTS_PORTSCAN = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 8080, 8443, 9200]

def generate_timestamp(base_time: datetime, offset_seconds: int, style: int = 0) -> str:
    """Generate timestamp with intentional variations in format (data cleaning test)."""
    ts = base_time + timedelta(seconds=offset_seconds)
    if style == 0:
        return ts.strftime("%Y-%m-%d %H:%M:%S")
    elif style == 1:
        return ts.strftime("%m/%d/%Y %I:%M:%S %p")
    elif style == 2:
        return ts.strftime("%d.%m.%Y %H:%M:%S")
    else:
        return str(int(ts.timestamp()))

def generate_flow_stream():
    r"""Generates network flow records as CSV stream for psql \copy."""
    # Anchored dynamically to current UTC time for realistic real-time telemetry
    base_time = datetime.now() - timedelta(hours=10)

    # Header
    yield "flow_id,source_ip,source_port,destination_ip,destination_port,protocol,timestamp_raw,flow_duration,total_fwd_packets,total_bwd_packets,total_fwd_bytes,total_bwd_bytes,flow_bytes_per_s,flow_packets_per_s,attack_label\n"

    recent_rows_for_dupes = []

    for i in range(1, ROWS_TOTAL + 1):
        # 1. Check for intentional duplicate injection (~2.5%)
        if recent_rows_for_dupes and random.random() < 0.025:
            dupe_row = random.choice(recent_rows_for_dupes)
            yield dupe_row
            continue

        offset_sec = int((i / ROWS_TOTAL) * 36000) # over 10 hours
        time_style = random.choices([0, 1, 2, 3], weights=[85, 8, 5, 2])[0]
        timestamp_str = generate_timestamp(base_time, offset_sec, time_style)

        # Decide attack category vs benign
        rand_val = random.random()

        if rand_val < 0.88:
            # BENIGN NORMAL ENTERPRISE TRAFFIC
            label = "BENIGN"
            src_ip = random.choice(INTERNAL_HOSTS)
            dest_ip = random.choice(CORPORATE_SERVERS + PUBLIC_DNS_SERVERS)
            dest_port = random.choice(COMMON_PORTS)
            src_port = random.randint(1024, 65535)
            protocol = "TCP" if dest_port != 53 and dest_port != 123 else "UDP"
            duration = random.randint(500, 150000)
            fwd_pkts = random.randint(2, 45)
            bwd_pkts = random.randint(1, 40)
            fwd_bytes = fwd_pkts * random.randint(40, 1460)
            bwd_bytes = bwd_pkts * random.randint(40, 1460)

        elif rand_val < 0.92:
            # ATTACK WAVE 1: SSH-Patator (Brute Force on Port 22)
            label = "SSH-Patator"
            src_ip = random.choice(SSH_ATTACKERS)
            dest_ip = "10.0.0.20" # Target SSH Bastion
            dest_port = 22
            src_port = random.randint(1024, 65535)
            protocol = "TCP"
            duration = random.randint(100, 2500)
            fwd_pkts = random.randint(6, 12)
            bwd_pkts = random.randint(4, 8)
            fwd_bytes = random.randint(400, 1200)
            bwd_bytes = random.randint(300, 800)

        elif rand_val < 0.94:
            # ATTACK WAVE 2: Web Attack - SQL Injection
            label = "Web Attack – Sql Injection"
            src_ip = random.choice(WEB_ATTACKERS)
            dest_ip = "10.0.0.10" # Web Portal
            dest_port = 80 if random.random() < 0.6 else 443
            src_port = random.randint(1024, 65535)
            protocol = "TCP"
            duration = random.randint(1500, 45000)
            fwd_pkts = random.randint(5, 20)
            bwd_pkts = random.randint(2, 10)
            fwd_bytes = random.randint(1500, 6000) # heavier payload with SQL syntax
            bwd_bytes = random.randint(500, 2000)

        elif rand_val < 0.96:
            # ATTACK WAVE 3: Web Attack - XSS
            label = "Web Attack – XSS"
            src_ip = random.choice(WEB_ATTACKERS)
            dest_ip = "10.0.0.10"
            dest_port = 80
            src_port = random.randint(1024, 65535)
            protocol = "TCP"
            duration = random.randint(1200, 30000)
            fwd_pkts = random.randint(4, 15)
            bwd_pkts = random.randint(2, 8)
            fwd_bytes = random.randint(1200, 4500)
            bwd_bytes = random.randint(400, 1500)

        elif rand_val < 0.985:
            # ATTACK WAVE 4: PortScan (Horizontal Reconnaissance)
            label = "PortScan"
            src_ip = random.choice(PORTSCAN_ATTACKERS)
            dest_ip = random.choice(CORPORATE_SERVERS)
            dest_port = random.choice(TARGET_PORTS_PORTSCAN)
            src_port = random.randint(40000, 60000)
            protocol = "TCP"
            duration = random.randint(20, 500)
            fwd_pkts = random.choice([1, 2]) # SYN packets
            bwd_pkts = random.choice([0, 1]) # RST or SYN-ACK
            fwd_bytes = fwd_pkts * 44
            bwd_bytes = bwd_pkts * 40

        else:
            # ATTACK WAVE 5: DoS Slowloris
            label = "DoS Slowloris"
            src_ip = random.choice(DOS_ATTACKERS)
            dest_ip = "10.0.0.10"
            dest_port = 80
            src_port = random.randint(1024, 65535)
            protocol = "TCP"
            duration = random.randint(300000, 1200000) # very long duration
            fwd_pkts = random.randint(20, 60)
            bwd_pkts = random.randint(5, 15)
            fwd_bytes = random.randint(800, 2000)
            bwd_bytes = random.randint(200, 600)

        # 2. Check for intentional malformed IP anomaly (~0.4%)
        if random.random() < 0.004:
            src_ip = random.choice(["999.12.4.1", "256.100.0.1", "corrupt_ip", ""])

        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts
        dur_sec = max(duration / 1000000.0, 0.0001)
        bps = round(total_bytes / dur_sec, 2)
        pps = round(total_pkts / dur_sec, 2)

        flow_id = f"flow-{i:07d}"
        row = f"{flow_id},{src_ip},{src_port},{dest_ip},{dest_port},{protocol},{timestamp_str},{duration},{fwd_pkts},{bwd_pkts},{fwd_bytes},{bwd_bytes},{bps},{pps},{label}\n"

        # Keep small ring buffer for generating duplicate rows
        if len(recent_rows_for_dupes) < 100:
            recent_rows_for_dupes.append(row)
        else:
            recent_rows_for_dupes[random.randint(0, 99)] = row

        yield row

def load_data_to_postgres():
    print(f"[*] Starting high-speed generation of {ROWS_TOTAL:,} CIC-IDS2017 flows...")
    start_time = time.time()

    # Truncate existing staging table
    truncate_cmd = get_psql_cmd(["-c", "TRUNCATE staging_security_logs RESTART IDENTITY;"])
    subprocess.run(truncate_cmd, check=True)

    # Launch psql process with \copy reading from stdin
    copy_sql = r"\copy staging_security_logs(flow_id, source_ip, source_port, destination_ip, destination_port, protocol, timestamp_raw, flow_duration, total_fwd_packets, total_bwd_packets, total_fwd_bytes, total_bwd_bytes, flow_bytes_per_s, flow_packets_per_s, attack_label) FROM STDIN WITH (FORMAT csv, HEADER true);"
    psql_cmd = get_psql_cmd(["-c", copy_sql])

    proc = subprocess.Popen(psql_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    row_count = 0
    for chunk in generate_flow_stream():
        proc.stdin.write(chunk)
        row_count += 1
        if row_count % 30000 == 0:
            print(f"    -> Generated & streamed {row_count:,} / {ROWS_TOTAL:,} rows...")

    stdout, stderr = proc.communicate()

    elapsed = time.time() - start_time
    if proc.returncode != 0:
        print(f"[!] Error loading data: {stderr}", file=sys.stderr)
        sys.exit(1)

    print(f"[+] SUCCESS: Bulk loaded {row_count - 1:,} rows in {elapsed:.2f} seconds!")
    print(f"[+] Throughput: {round((row_count - 1) / elapsed, 0):,.0f} rows/second")

    # Verify counts in DB
    check_cmd = get_psql_cmd(["-c", "SELECT attack_label, COUNT(*) AS count, ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) AS pct FROM staging_security_logs GROUP BY attack_label ORDER BY count DESC;"])
    subprocess.run(check_cmd)

if __name__ == "__main__":
    load_data_to_postgres()
