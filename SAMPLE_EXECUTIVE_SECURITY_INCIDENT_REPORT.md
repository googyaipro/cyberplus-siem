# CyberPulse SIEM: Security Incident Investigation Report
> **Generated at:** 2026-11-30 17:21:10 UTC
> **Telemetry Window:** 2026-11-30 17:20:17 UTC

# Enterprise CISO Security Incident Report

**Report Generation Time:** `2026-11-30 17:20:18 UTC`
**Prepared By:** Lead SOC Analyst / Enterprise CISO Office
**Telemetry & Intelligence Sources:** CIC-IDS2017 Network Telemetry | Spamhaus DQS | AbuseIPDB v2 | Blocklist.de / Fail2ban
**Overall Risk Posture:** `CRITICAL`

---

## 1. Executive Summary

During the active monitoring session, SOC telemetry confirmed **5 CRITICAL security incidents** totaling **7,848 malicious flow attempts** targeting external SSH (TCP/22) and HTTP (TCP/80) infrastructure. Every offending source IP holds a **100% AbuseIPDB Abuse Confidence Score**, with **4 of 5 actors** additionally flagged by Spamhaus DQS and/or Blocklist.de live sensors, confirming coordinated credential brute-forcing, application-layer denial of service, and client-side web exploitation. Immediate edge blocking, web server timeout hardening, and SSH access restrictions are required to prevent unauthorized initial access and service degradation.

---

## 2. MITRE ATT&CK Vector Analysis & Incident Summary

### Attack Vector Breakdown
* **`TA0001: Initial Access` — `T1110.001: Password Guessing` (`SSH-Patator`):** Accounts for **70.4% of observed volume (5,525 flows)** across 3 distinct actors (`1.162.194.101`, `1.1.220.166`, `185.220.101.5`). High-velocity automated credential attacks indicate active opportunistic botnet/relay scanning against exposed port 22.
* **`TA0040: Impact` — `T1499.003: Application Exhaustion` (`DoS Slowloris`):** Accounts for **17.6% of volume (1,385 flows)** from `103.203.57.18` targeting HTTP/80. Slowloris holds partial HTTP connections open to exhaust web server worker pools without requiring high volumetric bandwidth.
* **`TA0001: Initial Access` — `T1189: Drive-by Compromise` (`Web Attack – XSS`):** Accounts for **12.0% of volume (938 flows)** from `185.191.171.4` targeting HTTP/80. Persistent Cross-Site Scripting probes aim to inject malicious client-side payloads to hijack user sessions or distribute malware via trusted web properties.

### Verified Incident Summary Table

| ID | Incident Time (UTC) | Attacker IP | Country | Service / Port | Incident Type | MITRE Tactic | MITRE Technique | Severity | Flow Attempts |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- | :-: | --: |
| **31** | `2026-11-30 17:20:17 UTC` | `1.162.194.101` | TW | SSH / 22 | SSH-Patator | `TA0001: Initial Access` | `T1110.001: Password Guessing` | **CRITICAL** | 1,855 |
| **32** | `2026-11-30 17:20:17 UTC` | `1.1.220.166` | TH | SSH / 22 | SSH-Patator | `TA0001: Initial Access` | `T1110.001: Password Guessing` | **CRITICAL** | 1,837 |
| **33** | `2026-11-30 17:20:17 UTC` | `185.220.101.5` | DE | SSH / 22 | SSH-Patator | `TA0001: Initial Access` | `T1110.001: Password Guessing` | **CRITICAL** | 1,833 |
| **35** | `2026-11-30 17:20:17 UTC` | `103.203.57.18` | US | HTTP / 80 | DoS Slowloris | `TA0040: Impact` | `T1499.003: Application Exhaustion` | **CRITICAL** | 1,385 |
| **37** | `2026-11-30 17:20:17 UTC` | `185.191.171.4` | US | HTTP / 80 | Web Attack – XSS | `TA0001: Initial Access` | `T1189: Drive-by Compromise` | **CRITICAL** | 938 |

---

## 3. Criticality & Triple-Feed Cross-Correlation Assessment

Cross-correlating telemetry against **Spamhaus DQS**, **AbuseIPDB v2**, and **Blocklist.de / Fail2ban** eliminates false positives and exposes distinct threat actor infrastructure profiles:

| Correlation Tier | Incident ID(s) & IP(s) | Spamhaus DQS | AbuseIPDB v2 | Blocklist.de / Fail2ban | Analyst Assessment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Triple-Feed Consensus** | **31** (`1.162.194.101`)<br>**32** (`1.1.220.166`) | `LISTED`<br>`LISTED` | `100%` (203 reports \| TW \| Fixed Line ISP)<br>`100%` (1,143 reports \| TH \| Fixed Line ISP) | `4 attacks (1 servers)`<br>`33 attacks (5 servers)` | **Highest confidence botnet nodes.** Compromised residential/fixed-line ISP endpoints actively executing global SSH brute-force campaigns. Immediate permanent drop warranted. |
| **Tier 2: Dual-Feed Consensus** | **33** (`185.220.101.5`)<br>**37** (`185.191.171.4`) | `LISTED`<br>`LISTED` | `100%` (449 reports \| DE \| University/College/School)<br>`100%` (1,139 reports \| US \| Commercial) | `None`<br>`None` | **High-reputation infrastructure abuse / anonymization.** `185.220.101.5` operates within an academic/relay allocation (commonly associated with anonymizing exit relays), while `185.191.171.4` is a heavily reported commercial scanner targeting HTTP/XSS (explaining absence from SSH-centric Fail2ban feeds). |
| **Tier 3: Single-Feed High-Confidence** | **35** (`103.203.57.18`) | `Clean` | `100%` (574 reports \| US \| Data Center/Web Hosting/Transit) | `None` | **Evasive Layer-7 DoS host.** Clean on Spamhaus DNSBL and absent on Fail2ban, yet 574 AbuseIPDB reports + 1,385 verified Slowloris flows confirm malicious rented hosting infrastructure. Validates the necessity of triple-feed enrichment over single-feed DNSBL reliance. |

---

## 4. Immediate Containment Playbook

Execute the following commands immediately on perimeter gateways and affected Linux/NGINX hosts to sever active attack flows.

### 4.1 Atomic Perimeter Blocking (`ipset` + `iptables`)
Using `ipset` ensures O(1) lookup performance and clean rule management across all 5 confirmed threat actors:

```bash
# Create an ipset hash table for confirmed malicious actors
sudo ipset create soc_critical_block hash:ip timeout 604800 -exist

# Populate with all 5 verified attacker IPs (7-day initial TTL; adjust to permanent if desired)
for ip in 1.162.194.101 1.1.220.166 185.220.101.5 103.203.57.18 185.191.171.4; do
    sudo ipset add soc_critical_block "$ip" -exist
done

# Drop inbound and forwarded traffic at the top of the netfilter chains
sudo iptables -I INPUT 1 -m set --match-set soc_critical_block src -j DROP
sudo iptables -I FORWARD 1 -m set --match-set soc_critical_block src -j DROP

# Persist rules (Debian/Ubuntu)
sudo ipset save > /etc/ipset.rules
sudo netfilter-persistent save
```

### 4.2 Active Host-Level Ban Enforcement (`fail2ban`)
Synchronize immediate bans into local Fail2ban jails for SSH and HTTP telemetry continuity:

```bash
# Ban SSH-Patator actors in sshd jail
sudo fail2ban-client set sshd banip 1.162.194.101
sudo fail2ban-client set sshd banip 1.1.220.166
sudo fail2ban-client set sshd banip 185.220.101.5

# Ban HTTP Slowloris and XSS actors in web jails (adjust jail names to environment)
sudo fail2ban-client set nginx-http-auth banip 103.203.57.18
sudo fail2ban-client set nginx-http-auth banip 185.191.171.4

# Verify active bans
sudo fail2ban-client status sshd
```

### 4.3 Application-Layer Mitigation (`nginx`)
Deploy targeted IP drops, Slowloris timeout/connection limits, and XSS protective headers in `/etc/nginx/conf.d/soc-hardening.conf`:

```nginx
# Connection and request rate-limiting zones (define inside http {} block)
limit_conn_zone $binary_remote_addr zone=perip_conn:10m;
limit_req_zone  $binary_remote_addr zone=perip_req:10m rate=10r/s;

# Mitigate T1499.003 (DoS Slowloris) via aggressive header/body timeouts
client_body_timeout   10s;
client_header_timeout 10s;
keepalive_timeout     15s;
send_timeout          10s;
reset_timedout_connection on;

server {
    listen 80;

    # Immediate Layer-7 drops for confirmed HTTP attackers
    deny 103.203.57.18;
    deny 185.191.171.4;

    # Enforce per-IP concurrency and request rate caps
    limit_conn perip_conn 20;
    limit_req  zone=perip_req burst=20 nodelay;

    # Mitigate T1189 (Web Attack - XSS) via strict security headers
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none';" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # Block common reflective XSS query patterns at reverse proxy layer
    if ($query_string ~* "(<script|%3Cscript|javascript:|onerror=|onload=)") {
        return 403;
    }
}
```

Validate and reload NGINX without dropping legitimate sessions:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## 5. Strategic Hardening Recommendations

1. **Eliminate Public SSH Exposure (`T1110.001`):**
   * Remove TCP/22 from direct Internet access; place SSH administrative access behind a Zero Trust Network Access (ZTNA) broker, WireGuard/IPsec VPN, or hardened bastion host with IP allowlisting.
   * Disable password authentication (`PasswordAuthentication no`, `PermitRootLogin no`) across all `sshd_config` baselines and enforce hardware-backed SSH keys (FIDO2/Ed25519) with MFA.
2. **Deploy Edge WAF & DDoS Protection (`T1499.003` & `T1189`):**
   * Place public web applications behind an enterprise Web Application Firewall (e.g., ModSecurity with OWASP Core Rule Set or cloud-edge WAF) configured in blocking mode to intercept XSS payloads and Slowloris connection-holding behavior before traffic reaches origin servers.
   * Deprecate plaintext HTTP (port 80) in favor of TLS 1.3 (port 443) with HSTS enforced, and remediate any underlying input-sanitization/output-encoding gaps in application code via automated SAST/DAST scanning.
3. **Automate Triple-Feed SOAR Enforcement:**
   * Integrate **AbuseIPDB v2**, **Spamhaus DQS**, and **Blocklist.de** into a SOAR pipeline that automatically pushes IPs exceeding a composite risk threshold (e.g., `AbuseScore >= 90%` OR `Spamhaus LISTED` + anomalous flow rate) directly into edge firewall EDLs (External Dynamic Lists) and `ipset` tables, reducing Mean Time to Contain (MTTC) to sub-second intervals.
4. **Post-Incident Forensic Verification:**
   * Audit `/var/log/auth.log` (or `journalctl -u ssh`) for any successful authentications (`Accepted`) originating from `1.162.194.101`, `1.1.220.166`, or `185.220.101.5`, and review HTTP access/application logs for `200 OK` responses to XSS payloads from `185.191.171.4` to confirm zero compromise occurred prior to containment.
