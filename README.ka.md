[🇬🇧 English](README.md) | [🇫🇮 Suomi](README.fi.md) | [🇷🇺 Русский](README.ru.md) | **🇬🇪 ქართული**

# CyberPulse SIEM: Cloud-Native Big Data ანალიტიკისა და ავტონომიური კიბერდაზვერვის პლატფორმა

> **ავტორი:** იგორ კრამარენკო ([`googyaipro`](https://github.com/googyaipro) / Ingvar Kraemer)
> **სპეციალიზაცია:** Senior AI Systems Architect / Lead Automation Engineer / DevSecOps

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

## 1. მიმოხილვა და ბიზნეს-ღირებულება

**CyberPulse SIEM** არის მსუბუქი, ავტონომიური **2-კონტეინერიანი** უსაფრთხოების ანალიტიკისა და კიბერდაზვერვის პლატფორმა, შექმნილი VPS-ზე სწრაფი გაშვებისთვის **ნული ღია შემომავალი პორტით**.

პლატფორმა წყვეტს SOC-ის ძირითად პრობლემებს:
* **შეტყობინებების შტორმი (Alert Fatigue):** ნაკადურად ტვირთავს, ასუფთავებს და აკორელირებს **150 000–200 000+ ქსელურ ნაკადს** უშუალოდ PostgreSQL 16-ში SQL Pushdown ELT არქიტექტურით.
* **ხმაურიანი და არაერთგვაროვანი მონაცემები:** ახდენს 4 დროის ფორმატის ნორმალიზებას (ISO 8601, US AM/PM, RU `DD.MM.YYYY`, Unix Epoch), ფილტრავს დაზიანებულ IP-ებს, შლის დუბლიკატებს MD5-ჰეშით და ნიღბავს შიდა RFC 1918 ქვექსელებს.
* **კიბერდაზვერვის ბრმა ზონები:** ამოწმებს საეჭვო IP-ებს **სამ დამოუკიდებელ წყაროში** — **Spamhaus DQS**, **AbuseIPDB v2** და **Blocklist.de (Fail2ban)** — 24-საათიანი ქეშირებითა და RFC 1918 გაჟონვის მკაცრი ბლოკირებით.
* **მრავალენოვანი CISO ანგარიშები:** აგენერირებს MITRE ATT&CK შეფასებებსა და ლოკალიზაციის გეგმებს **Google Gemini (`google-genai`)**-ის მეშვეობით და უზრუნველყოფს ინტერაქტიულ Telegram SOC კონსოლს **4 ენაზე (`EN`, `FI`, `RU`, `KA`)** **სტუმრის Read-Only დემო რეჟიმით**.

---

## 2. ავტონომიური 2-კონტეინერიანი არქიტექტურა

```mermaid
flowchart TD
    subgraph INGEST ["1. მონაცემთა შეგროვება (150k–200k+ ნაკადი)"]
        A1["CIC-IDS2017 ტელემეტრიის ნაკადი<br/>(ან pfSense filterlog კოლექტორი)"]
        A2["Triple-Feed Threat Intel<br/>(Spamhaus DQS + AbuseIPDB v2 + Blocklist.de)"]
    end

    subgraph DOCKER ["2. იზოლირებული Docker სტეკი (siem-net, 0 ღია პორტი)"]
        subgraph PG ["postgres:16-alpine (cyberpulse_pg + pg_data volume)"]
            B1[("staging_security_logs")]
            B2[("clean_security_events")]
            B3[("threat_intel_cache")]
            B4[("security_incidents")]
            B5[("bot_user_prefs (EN/FI/RU/KA)")]
        end

        subgraph BOT ["soc_admin_bot (python:3.12-alpine, non-root)"]
            C1["psql COPY სტრიმერი (~68k სტრიქონი/წმ)"]
            C2["SQL ELT გაწმენდა და PII მასკირება"]
            C3["კორელაციისა და TI გამდიდრების ძრავა"]
            C4["AI საფრთხის ანალიტიკოსი (Gemini + Fallback)"]
            C5["მრავალენოვანი Telegram SOC კონსოლი (aiogram 3)"]
        end
    end

    subgraph OUT ["3. ანგარიშები და SOC შეტყობინებები"]
        D1["Telegram Long Polling<br/>(Admin + სტუმრის Read-Only დემო)"]
        D2["QuickChart.io Dark-Mode PNG"]
        D3["ლოკალიზებული CISO ანგარიშები<br/>(reports/EXECUTIVE_SECURITY_INCIDENT_REPORT_*.md)"]
    end

    A1 -->|psql COPY| C1 --> B1
    B1 --> C2 --> B2
    B2 --> C3
    A2 <-->|RFC1918-ფილტრირებული DNSBL / REST| C3
    C3 --> B3
    C3 --> B4
    B4 --> C4 --> D3
    B2 --> D2 --> D1
    B5 <--> C5 <--> D1
```

---

## 3. ძირითადი შესაძლებლობები

### მაღალსიჩქარიანი In-DB SQL ELT
* **ნაკადური ჩატვირთვა:** ტვირთავს 150k–200k ქსელურ ნაკადს `psql \copy`-ით ~2.8 წამში (~68,000 სტრიქონი/წმ).
* **მონაცემთა ბაზაში დამუშავება:** MD5 დედუპლიკაცია, IPv4/პორტის ვალიდაცია, დროის ფორმატების პარსინგი და RFC 1918 PII მასკირება (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) სრულდება PostgreSQL-ში Python მეხსიერების დატვირთვის გარეშე.

### Triple-Feed Threat Intelligence და კორელაცია
* **Spamhaus DQS (ZEN DNSBL):** აფიქსირებს SBL, CSS, XBL (ბოტნეტები/ტროიანები), DROP (მიტაცებული ქსელები) და PBL ზონებს.
* **AbuseIPDB v2 REST API:** ბოროტად გამოყენების ქულა (0–100%), რეპორტების რაოდენობა, ქვეყანა და პროვაიდერი (ISP).
* **Blocklist.de (Fail2ban):** SSH ბრუტფორს შეტევების ცოცხალი სენსორები (მუშაობს API გასაღების გარეშე).
* **კორელაციის ძრავა ([`correlation_engine.py`](scripts/correlation_engine.py)):** `/24` ქვექსელების კლასტერიზაცია, მრავალვექტორული შეტევების აღმოჩენა და რეპუტაციის ისტორიის არმქონე Zero-Day VPS კვანძების გამოვლენა.

### 4-ენოვანი ინტერფეისი და AI CISO ანგარიშები (`EN / FI / RU / KA`)
* **ენის მყისიერი შეცვლა:** `/lang` ბრძანება ან `🌐 ენა / Language` ღილაკი რთავს ინტერფეისს **English (`EN`)**, **Suomi (`FI`)**, **Русский (`RU`)** და **ქართული (`KA`)** ენებს შორის. არჩევანი ინახება `bot_user_prefs` ცხრილში.
* **ლოკალიზებული CISO ანგარიშები:** [`ai_threat_analyst.py`](scripts/ai_threat_analyst.py) ამზადებს MITRE ATT&CK ანალიზსა და `iptables`/`ipset`/`fail2ban` ბრძანებებს არჩეულ ენაზე (ხოლო `GEMINI_API_KEY`-ის არარსებობის ან შეფერხების შემთხვევაში ავტომატურად იყენებს ლოკალიზებულ ექსპერტულ შაბლონს).
* **უნივერსალური დიაგრამები:** [`generate_chart.py`](scripts/generate_chart.py) ქმნის Dark-Mode PNG დიაგრამას საერთაშორისო სათაურით QuickChart.io-ს მეშვეობით, ხოლო Telegram-ის აღწერა გადმოიცემა მომხმარებლის ენაზე.

### RBAC: ადმინისტრატორი + სტუმრის Read-Only დემო რეჟიმი
* **Fail-closed ავტორიზაცია:** `/pipeline` და `/alert` ბრძანებების გაშვება შეუძლიათ მხოლოდ `TELEGRAM_ADMIN_CHAT_ID`-ში (მძიმით გამოყოფილი) მითითებულ ID-ებს. ცარიელი მნიშვნელობისას ადმინის წვდომა ყველასთვის დახურულია.
* **სტუმრის რეჟიმი (`DEMO_GUEST_MODE=true`):** იდეალურია კლიენტებთან დემონსტრაციისთვის — სტუმრებს შეუძლიათ მეტრიკის, დიაგრამების, CISO ანგარიშების, ტოპ-3 საფრთხის ნახვა, ენის შეცვლა (`/lang`) და ნებისმიერი საჯარო IPv4-ის შემოწმება, მაგრამ არ შეუძლიათ პაიპლაინის ან განგაშის გაშვება.

---

## 4. სწრაფი გაშვება VPS-ზე (2 კონტეინერი)

### მინიმალური მოთხოვნები VPS-სთვის
* **რესურსები:** 1 vCPU, **1–2 გბ RAM**, 20 გბ SSD (24/7 მუშაობისთვის რეკომენდებულია 2 vCPU / 2 გბ RAM).
* **სისტემა:** Linux (Ubuntu 22.04/24.04 ან Debian 12), Docker Engine + Docker Compose v2 + `make`.
* **შემომავალი პორტები:** **0 ღია პორტი** (ბოტი მუშაობს გამავალი long polling-ით).

### გაშვება 2 ნაბიჯში

1. **შექმენით და შეავსეთ `.env`:**
   ```bash
   cp .env.example .env
   ```
   მინიმალური აუცილებელი პარამეტრები დემოსთვის:
   * `POSTGRES_PASSWORD` — ძლიერი პაროლი PostgreSQL-ისთვის
   * `TELEGRAM_BOT_TOKEN` — ბოტის ტოკენი `@BotFather`-ისგან
   * `TELEGRAM_ADMIN_CHAT_ID` — თქვენი Telegram User ID (რამდენიმე ადმინისთვის გამოყავით მძიმით)

   *(დამატებითი გასაღებები: `GEMINI_API_KEY`, `SPAMHAUS_DQS_KEY`, `ABUSEIPDB_API_KEY` — მათ გარეშეც `Blocklist.de` და ლოკალიზებული fallback ანგარიშები სრულად მუშაობს.)*

2. **გაუშვით კონტეინერები და პირველი ანალიზის ციკლი:**
   ```bash
   make up
   make run
   ```

---

## 5. Telegram SOC კონსოლის ბრძანებები

| ბრძანება | წვდომა | აღწერა |
| :--- | :---: | :--- |
| `/menu` | Admin & სტუმარი | ინტერაქტიული SOC მართვის პანელი |
| `/lang` | Admin & სტუმარი | ენის შეცვლა (`EN`, `FI`, `RU`, `KA`) |
| `/metrics` | Admin & სტუმარი | Big Data ჩატვირთვის, გაწმენდისა და ინციდენტების მეტრიკა |
| `/chart` | Admin & სტუმარი | შეტევის ვექტორების Dark-Mode დიაგრამა |
| `/report` | Admin & სტუმარი | AI CISO ანგარიში + `.md` ფაილი |
| `/threats` | Admin & სტუმარი | ტოპ-3 კრიტიკული შემტევი კვანძი + `iptables` ბრძანება |
| `<IPv4>` | Admin & სტუმარი | ნებისმიერი საჯარო IPv4-ის მყისიერი Triple-Feed შემოწმება |
| `/id` | ყველა | მიმდინარე Chat ID და თქვენი Telegram User ID |
| `/pipeline` | **მხოლოდ Admin** | სრული ციკლის გაშვება: გენერაცია, ELT, TI და AI |
| `/alert` | **მხოლოდ Admin** | სასწრაფო P1 შეტყობინების გაგზავნა კონფიგურირებულ ჩატებში |

---

## 6. უსაფრთხოება და Zero-Trust არქიტექტურა

* **Non-root კონტეინერი:** `soc_admin_bot` მუშაობს არაპრივილეგირებული მომხმარებლით `siem` (UID `1000`) `python:3.12-alpine` ბაზაზე.
* **Read-only მონტირება:** `./scripts`, `./sql` და `./locales` მიერთებულია `:ro` რეჟიმში; ჩაწერა ნებადართულია მხოლოდ `./reports` საქაღალდეში.
* **იზოლირებული მონაცემთა ბაზა:** PostgreSQL (`cyberpulse_pg`) მოთავსებულია შიდა `siem-net` ქსელში პორტების გარე გამოტანის გარეშე.
* **SQL ინექციებისგან დაცვა:** გარე TI წყაროებიდან და LLM-დან მიღებული ტექსტი ბაზაში გადაეცემა UTF-8 Base64 კოდირებით (`convert_from(decode(..., 'base64'), 'UTF8')`) ფაილში [`db_helper.py`](scripts/db_helper.py).
* **RFC 1918 გაჟონვის ბლოკირება:** შიდა, loopback და link-local IPv4 მისამართები იბლოკება ნებისმიერ გარე DNS ან HTTP მოთხოვნამდე.
* **არაბლოკირებადი ბოტი:** ბაზის, subprocess-ისა და API მოთხოვნები გადატანილია `asyncio.to_thread`-ში.

---

## 7. რეალური ტრაფიკის შეგროვება და ტესტირება

* **ფაირვოლის ლოგები:** [`scripts/pfsense_collector.py`](scripts/pfsense_collector.py) იღებს pfSense/OPNsense `filterlog` მოვლენებს UDP `5140` პორტზე. VPS-ზე სასურველია ტრაფიკის გატარება **WireGuard / Tailscale**-ის გავლით ან **Vector / Fluent Bit HTTPS**-ით **Cloudflare Tunnel**-ის გამოყენებით.
* **ავტომატური ტესტები (`make test`):** ამოწმებს Python-ის სინტაქსს, უშვებს unit-ტესტებს ([`tests/test_core.py`](tests/test_core.py): 4 ენის გასაღებების პარიტეტი, კორელაცია, RFC 1918 იზოლაცია, SQL უსაფრთხოება, pfSense პარსერი და RBAC), bash-სკრიპტებს და `docker compose config --quiet`.
