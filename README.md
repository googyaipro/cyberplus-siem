**🇬🇧 English** | [🇫🇮 Suomi](README.fi.md) | [🇷🇺 Русский](README.ru.md) | [🇬🇪 ქართული](README.ka.md)

# CyberPulse SIEM: Cloud-Native Big Data Analytics & Autonomous Threat Intelligence Platform

> **Author:** Igor Kramarenko ([`googyaipro`](https://github.com/googyaipro) / Ingvar Kraemer)
> **Specialization:** Senior AI Systems Architect / Lead Automation Engineer / DevSecOps

[![CI](https://github.com/googyaipro/cyberplus-siem/actions/workflows/ci.yml/badge.svg)](https://github.com/googyaipro/cyberplus-siem/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791.svg)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/docker--compose-2496ED.svg)](https://www.docker.com/)
[![Security: Zero-Trust](https://img.shields.io/badge/Security-Zero--Trust-success.svg)](https://csrc.nist.gov/publications/detail/sp/800-207/final)

<p align="center">
  <img src="assets/cyberpulse_siem_banner.jpg" alt="CyberPulse SIEM Platform" width="100%">
</p>

---

## 1. Overview & Business Value

**CyberPulse SIEM** is a lightweight, self-contained **2-container** security analytics and autonomous threat intelligence platform designed for rapid VPS deployment with **zero exposed inbound ports**.

It solves the core bottlenecks of traditional SOC workflows:
* **Alert Fatigue:** Automatically ingests, deduplicates, and correlates **150,000–200,000+ network flows** directly inside PostgreSQL 16 using SQL Pushdown ELT.
* **Noisy & Dirty Telemetry:** Normalizes heterogeneous timestamps (ISO 8601, US AM/PM, RU `DD.MM.YYYY`, Unix Epoch), strips malformed IPs, deduplicates retransmissions via MD5 hashing, and masks internal RFC 1918 subnets.
* **Blind Spots in Threat Intel:** Triangulates suspicious IPs across **three independent feeds** — **Spamhaus DQS**, **AbuseIPDB v2**, and **Blocklist.de (Fail2ban)** — with 24-hour caching and strict RFC 1918 leak prevention.
* **Multilingual Executive Reporting:** Generates MITRE ATT&CK incident assessments and remediation playbooks via **Google Gemini (`google-genai`)** and delivers a full interactive SOC console in Telegram across **4 languages (`EN`, `FI`, `RU`, `KA`)** with **Read-Only Guest Demo Mode**.

---

## 2. Standalone 2-Container Architecture

```mermaid
flowchart TD
    subgraph INGEST ["1. Data Ingestion (150k–200k+ flows)"]
        A1["CIC-IDS2017 Telemetry Stream<br/>(or pfSense filterlog collector)"]
        A2["Triple-Feed Threat Intel<br/>(Spamhaus DQS + AbuseIPDB v2 + Blocklist.de)"]
    end

    subgraph DOCKER ["2. Isolated Docker Stack (siem-net, 0 exposed ports)"]
        subgraph PG ["postgres:16-alpine (cyberpulse_pg + pg_data volume)"]
            B1[("staging_security_logs")]
            B2[("clean_security_events")]
            B3[("threat_intel_cache")]
            B4[("security_incidents")]
            B5[("bot_user_prefs (EN/FI/RU/KA)")]
        end

        subgraph BOT ["soc_admin_bot (python:3.12-alpine, non-root)"]
            C1["psql COPY Streamer (~68k rows/s)"]
            C2["SQL ELT Cleaner & PII Masking"]
            C3["Correlation & TI Enrichment Worker"]
            C4["AI Threat Analyst (Gemini + Fallback)"]
            C5["Multilingual Telegram SOC Console (aiogram 3)"]
        end
    end

    subgraph OUT ["3. Executive & SOC Outputs"]
        D1["Telegram Long Polling<br/>(Admin + Guest Read-Only Demo)"]
        D2["QuickChart.io Dark-Mode PNG"]
        D3["Localized CISO Reports<br/>(reports/EXECUTIVE_SECURITY_INCIDENT_REPORT_*.md)"]
    end

    A1 -->|psql COPY| C1 --> B1
    B1 --> C2 --> B2
    B2 --> C3
    A2 <-->|RFC1918-filtered DNSBL / REST| C3
    C3 --> B3
    C3 --> B4
    B4 --> C4 --> D3
    B2 --> D2 --> D1
    B5 <--> C5 <--> D1
```

---

## 3. Key Capabilities

### High-Throughput In-DB SQL ELT
* **Streaming Bulk Load:** Loads 150k–200k network flows via `psql \copy` in ~2.8 seconds (~68,000 rows/sec).
* **In-Database Cleaning:** Deduplication (`MD5` event hash), IPv4/port validation, multi-format timestamp parsing, and RFC 1918 PII masking (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) execute inside PostgreSQL without loading 200k objects into Python RAM.

### Triple-Feed Threat Intelligence & Correlation
* **Spamhaus DQS (ZEN DNSBL):** Detects SBL, CSS, XBL (botnet drones/trojans), DROP (hijacked networks), and PBL pools.
* **AbuseIPDB v2 REST API:** Abuse Confidence Score (0–100%), report volume, geolocation country code, and ISP.
* **Blocklist.de (Fail2ban):** Live SSH brute-force attack sensors (works without an API key).
* **Smart Correlation Engine ([`correlation_engine.py`](scripts/correlation_engine.py)):** `/24` subnet clustering, multi-vector attack detection, and Zero-Day VPS anomaly flagging (high volume + clean reputation across all feeds).

### 4-Language UI & AI CISO Reports (`EN / FI / RU / KA`)
* **Instant Language Switching:** Use `/lang` or the `🌐 Language` inline button to switch between **English (`EN`)**, **Finnish (`FI`)**, **Russian (`RU`)**, and **Georgian (`KA`)**. Preferences are persisted per user/chat in `bot_user_prefs`.
* **Localized CISO Reports:** [`ai_threat_analyst.py`](scripts/ai_threat_analyst.py) generates MITRE ATT&CK assessments and `iptables`/`ipset`/`fail2ban` playbooks in the chosen language (and gracefully falls back to localized expert templates if `GEMINI_API_KEY` is absent or rate-limited).
* **Cross-Locale Charts:** [`generate_chart.py`](scripts/generate_chart.py) renders a crisp Dark-Mode PNG chart with an international title via QuickChart.io while Telegram captions stay fully localized.

### RBAC: Admin + Guest Read-Only Demo Mode
* **Fail-Closed Admin Check:** Only user IDs listed in `TELEGRAM_ADMIN_CHAT_ID` (comma-separated) can execute `/pipeline` and `/alert`. If unset, admin access is denied to everyone.
* **Guest Read-Only Mode (`DEMO_GUEST_MODE=true`):** Ideal for client demos and portfolio showcases — visitors can inspect metrics, attack charts, AI CISO reports, top threats, switch languages (`/lang`), and run live Triple-Feed IPv4 lookups without being able to trigger pipelines or alerts.

---

## 4. VPS Quick Start (2-Container Deploy)

### Minimal VPS Requirements
* **Compute:** 1 vCPU, **1–2 GB RAM**, 20 GB SSD (comfortable for 24/7 operation: 2 vCPU / 2 GB RAM).
* **OS & Software:** Linux (Ubuntu 22.04/24.04 or Debian 12) with Docker Engine + Docker Compose v2 + `make`.
* **Inbound Ports:** **0 open ports required** (Telegram bot uses outbound long polling).

### Deploy in 2 Steps

1. **Create and configure `.env`:**
   ```bash
   cp .env.example .env
   ```
   Minimum required variables for a working demo:
   * `POSTGRES_PASSWORD` — strong PostgreSQL password
   * `TELEGRAM_BOT_TOKEN` — bot token from `@BotFather`
   * `TELEGRAM_ADMIN_CHAT_ID` — your Telegram User ID (comma-separated for multiple admins)

   *(Optional keys: `GEMINI_API_KEY`, `SPAMHAUS_DQS_KEY`, `ABUSEIPDB_API_KEY` — without them, `Blocklist.de` and localized fallback CISO reports still work out of the box.)*

2. **Start containers and run the initial pipeline:**
   ```bash
   make up
   make run
   ```

---

## 5. Telegram SOC Console Commands

| Command | Access | Description |
| :--- | :---: | :--- |
| `/menu` | Admin & Guest | Interactive SOC control panel |
| `/lang` | Admin & Guest | Switch language (`EN`, `FI`, `RU`, `KA`) |
| `/metrics` | Admin & Guest | Big Data ingestion, cleaning & incident counters |
| `/chart` | Admin & Guest | Dark-Mode attack distribution chart + breakdown |
| `/report` | Admin & Guest | AI CISO report summary + downloadable `.md` file |
| `/threats` | Admin & Guest | Top-3 critical attacker nodes + `iptables` ban snippet |
| `<IPv4>` | Admin & Guest | Instant Triple-Feed Threat Intel check for any public IPv4 |
| `/id` | Any | Show current Chat ID and your Telegram User ID |
| `/pipeline` | **Admin only** | Run full end-to-end ingestion, ELT, TI & AI pipeline |
| `/alert` | **Admin only** | Dispatch emergency P1 shift alert to configured chats |

---

## 6. Security & Zero-Trust Design

* **Non-Root Container:** `soc_admin_bot` runs as unprivileged user `siem` (UID `1000`) on Alpine Linux (`python:3.12-alpine`).
* **Read-Only Code Mounts:** `./scripts`, `./sql`, and `./locales` are mounted `:ro` inside the bot container; only `./reports` is writable.
* **Internal Database Network:** PostgreSQL (`cyberpulse_pg`) is isolated on the internal bridge network `siem-net` with no host port exposure.
* **SQL Injection Immunity:** All dynamic strings written from external TI feeds or LLM output are passed via UTF-8 Base64 encoding (`convert_from(decode(..., 'base64'), 'UTF8')`) in [`db_helper.py`](scripts/db_helper.py).
* **Zero RFC 1918 Leakage:** Private, loopback, and link-local IPv4 addresses are blocked before any DNS or HTTP query in Spamhaus, AbuseIPDB, and Blocklist.de modules.
* **Non-Blocking Bot Loop:** Synchronous DB calls, subprocess runs, and HTTP/DNS lookups are offloaded via `asyncio.to_thread`.

---

## 7. Production Ingestion & Automated Tests

* **Live Firewall Ingestion:** [`scripts/pfsense_collector.py`](scripts/pfsense_collector.py) accepts pfSense/OPNsense `filterlog` events over UDP `5140`. For VPS deployments, tunnel syslog traffic over **WireGuard / Tailscale** or forward via **Vector / Fluent Bit over HTTPS** behind a **Cloudflare Tunnel**.
* **Automated Verification (`make test`):** Runs Python bytecode compilation, `unittest` suite ([`tests/test_core.py`](tests/test_core.py) covering 4-locale key parity, correlation, RFC 1918 isolation, SQL safety, pfSense parser, and RBAC), shell syntax checks, and `docker compose config --quiet`.
