[🇬🇧 English](README.md) | **🇫🇮 Suomi** | [🇷🇺 Русский](README.ru.md) | [🇬🇪 ქართული](README.ka.md)

# CyberPulse SIEM: Cloud-Native Big Data -analytiikka ja autonominen uhkatiedustelualusta

> **Tekijä:** Igor Kramarenko ([`googyaipro`](https://github.com/googyaipro) / Ingvar Kraemer)
> **Erikoisala:** Senior AI Systems Architect / Lead Automation Engineer / DevSecOps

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

## 1. Yleiskuvaus ja liiketoiminta-arvo

**CyberPulse SIEM** on kevyt ja itsenäinen **2 kontin** tietoturva-analytiikka- ja uhkatiedustelualusta, joka on suunniteltu nopeaan VPS-käyttöönottoon **ilman avoimia sisääntuloportteja**.

Se ratkaisee perinteisen SOC-työn keskeiset pullonkaulat:
* **Hälytysväsymys (Alert Fatigue):** Tuo, dedublikoi ja korreloi **150 000–200 000+ verkkovirtaa** suoraan PostgreSQL 16 -kannassa SQL Pushdown ELT -mallilla.
* **Epäpuhdas telemetria:** Normalisoi sekamuotoiset aikaleimat (ISO 8601, US AM/PM, RU `DD.MM.YYYY`, Unix Epoch), suodattaa virheelliset IP-osoitteet, poistaa duplikaatit MD5-tiivisteellä ja maskaa sisäiset RFC 1918 -aliverkot.
* **Uhkatiedustelun katvealueet:** Ristiinvarmistaa epäilyttävät IP-osoitteet **kolmesta riippumattomasta lähteestä** — **Spamhaus DQS**, **AbuseIPDB v2** ja **Blocklist.de (Fail2ban)** — 24 tunnin välimuistilla ja tiukalla RFC 1918 -suojauksella.
* **Monikielinen CISO-raportointi:** Luo MITRE ATT&CK -arviot ja torjuntaohjeet **Google Geminin (`google-genai`)** avulla ja tarjoaa interaktiivisen Telegram SOC -konsolin **4 kielellä (`EN`, `FI`, `RU`, `KA`)** sekä **Vain luku -vierastilan (Guest Demo)**.

---

## 2. Itsenäinen 2 kontin arkkitehtuuri

```mermaid
flowchart TD
    subgraph INGEST ["1. Tiedonkeruu (150k–200k+ virtaa)"]
        A1["CIC-IDS2017-telemetriavirta<br/>(tai pfSense filterlog -kerääjä)"]
        A2["Triple-Feed Threat Intel<br/>(Spamhaus DQS + AbuseIPDB v2 + Blocklist.de)"]
    end

    subgraph DOCKER ["2. Eristetty Docker-pino (siem-net, 0 avointa porttia)"]
        subgraph PG ["postgres:16-alpine (cyberpulse_pg + pg_data-taltio)"]
            B1[("staging_security_logs")]
            B2[("clean_security_events")]
            B3[("threat_intel_cache")]
            B4[("security_incidents")]
            B5[("bot_user_prefs (EN/FI/RU/KA)")]
        end

        subgraph BOT ["soc_admin_bot (python:3.12-alpine, non-root)"]
            C1["psql COPY -striimaus (~68k riviä/s)"]
            C2["SQL ELT -siivous & PII-maskaus"]
            C3["Korrelaatio & TI-rikastus"]
            C4["AI-uhka-analyytikko (Gemini + Fallback)"]
            C5["Monikielinen Telegram SOC -konsoli (aiogram 3)"]
        end
    end

    subgraph OUT ["3. Johdon ja SOC:n tulosteet"]
        D1["Telegram Long Polling<br/>(Admin + Vain luku -vierastila)"]
        D2["QuickChart.io Dark-Mode PNG"]
        D3["Kieliversioidut CISO-raportit<br/>(reports/EXECUTIVE_SECURITY_INCIDENT_REPORT_*.md)"]
    end

    A1 -->|psql COPY| C1 --> B1
    B1 --> C2 --> B2
    B2 --> C3
    A2 <-->|RFC1918-suodatettu DNSBL / REST| C3
    C3 --> B3
    C3 --> B4
    B4 --> C4 --> D3
    B2 --> D2 --> D1
    B5 <--> C5 <--> D1
```

---

## 3. Keskeiset ominaisuudet

### Korkean suorituskyvyn In-DB SQL ELT
* **Striimaava massalataus:** Lataa 150k–200k verkkovirtaa `psql \copy`:lla ~2,8 sekunnissa (~68 000 riviä/s).
* **Tietokantasisäinen puhdistus:** Deduplikaatio (`MD5`), IPv4/portti-validointi, aikaleimojen parsiminen ja RFC 1918 PII-maskaus (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) ajetaan PostgreSQL:ssä ilman Pythonin muistikuormaa.

### Triple-Feed Threat Intelligence & korrelaatio
* **Spamhaus DQS (ZEN DNSBL):** Tunnistaa SBL-, CSS-, XBL- (bottiverkot/troijalaiset), DROP- (kaapatut verkot) ja PBL-listaukset.
* **AbuseIPDB v2 REST API:** Väärinkäyttöpisteet (0–100 %), ilmoitusmäärä, maakoodi ja operaattori (ISP).
* **Blocklist.de (Fail2ban):** Reaaliaikainen SSH-väsytyshyökkäysdata (toimii ilman API-avainta).
* **Korrelaatiomoottori ([`correlation_engine.py`](scripts/correlation_engine.py)):** `/24`-aliverkkoklusterointi, monivektorihyökkäysten tunnistus ja mainehistoriattomien Zero-Day VPS -solmujen havaitseminen.

### 4 kielen käyttöliittymä ja AI CISO -raportit (`EN / FI / RU / KA`)
* **Välitön kielen vaihto:** Komento `/lang` tai `🌐 Kieli` -painike vaihtaa kielen (**English**, **Suomi**, **Русский**, **ქართული**). Valinta tallentuu käyttäjäkohtaisesti `bot_user_prefs`-tauluun.
* **Kieliversioidut CISO-raportit:** [`ai_threat_analyst.py`](scripts/ai_threat_analyst.py) tuottaa MITRE ATT&CK -analyysin sekä `iptables`/`ipset`/`fail2ban`-komennot valitulla kielellä (ja käyttää kieliversioitua asiantuntijapohjaa, jos `GEMINI_API_KEY` puuttuu tai rajapinta on tilapäisesti pois käytöstä).
* **Kieliriippumaton kaavio:** [`generate_chart.py`](scripts/generate_chart.py) luo Dark-Mode PNG -kaavion kansainvälisellä otsikolla QuickChart.io:n kautta, kun taas Telegram-kuvatekstit näytetään käyttäjän kielellä.

### RBAC: Admin + Vain luku -vierastila
* **Fail-closed Admin-tarkistus:** Vain `TELEGRAM_ADMIN_CHAT_ID`-muuttujassa (pilkulla erotettu lista) olevat käyttäjät voivat ajaa `/pipeline`- ja `/alert`-komentoja. Jos lista on tyhjä, ylläpitäjäoikeuksia ei anneta kenellekään.
* **Vierastila (`DEMO_GUEST_MODE=true`):** Suunniteltu asiakasdemoihin — vieraat voivat tarkastella mittareita, kaavioita, CISO-raportteja, top-3-uhkia, vaihtaa kieltä (`/lang`) ja tarkistaa IPv4-osoitteita, mutta eivät voi käynnistää ajoja tai hälytyksiä.

---

## 4. Pika-asennus VPS-palvelimelle (2 konttia)

### Vähimmäisvaatimukset
* **Resurssit:** 1 vCPU, **1–2 Gt RAM**, 20 Gt SSD (24/7-käyttöön suositellaan 2 vCPU / 2 Gt RAM).
* **Järjestelmä:** Linux (Ubuntu 22.04/24.04 tai Debian 12), Docker Engine + Docker Compose v2 + `make`.
* **Sisääntuloportit:** **0 avointa porttia** (Telegram-botti käyttää ulospäin suuntautuvaa long polling -yhteyttä).

### Käyttöönotto kahdessa vaiheessa

1. **Luo ja täytä `.env`:**
   ```bash
   cp .env.example .env
   ```
   Vähimmäismuuttujat toimivaa demoa varten:
   * `POSTGRES_PASSWORD` — vahva salasana PostgreSQL-kannalle
   * `TELEGRAM_BOT_TOKEN` — botin tunnus `@BotFather`-botilta
   * `TELEGRAM_ADMIN_CHAT_ID` — oma Telegram User ID (pilkulla erotettuna useammalle ylläpitäjälle)

   *(Valinnaiset avaimet: `GEMINI_API_KEY`, `SPAMHAUS_DQS_KEY`, `ABUSEIPDB_API_KEY` — ilman niitä `Blocklist.de` ja kieliversioidut fallback-raportit toimivat silti heti.)*

2. **Käynnistä kontit ja aja ensimmäinen analyysiputki:**
   ```bash
   make up
   make run
   ```

---

## 5. Telegram SOC -konsolin komennot

| Komento | Oikeudet | Kuvaus |
| :--- | :---: | :--- |
| `/menu` | Admin & Vieras | Interaktiivinen SOC-hallintapaneeli |
| `/lang` | Admin & Vieras | Kielen vaihto (`EN`, `FI`, `RU`, `KA`) |
| `/metrics` | Admin & Vieras | Big Data -tuonti-, siivous- ja tapausmittarit |
| `/chart` | Admin & Vieras | Dark-Mode hyökkäysvektorikaavio + erittely |
| `/report` | Admin & Vieras | AI CISO -raportti + ladattava `.md`-tiedosto |
| `/threats` | Admin & Vieras | Top-3 kriittisintä hyökkääjää + `iptables`-estokomento |
| `<IPv4>` | Admin & Vieras | Välitön Triple-Feed-uhkatarkistus julkiselle IPv4-osoitteelle |
| `/id` | Kaikki | Näyttää chatin ja käyttäjän Telegram ID:n |
| `/pipeline` | **Vain Admin** | Suorittaa koko tietovirran, ELT:n, TI:n ja AI-analyysin |
| `/alert` | **Vain Admin** | Lähettää P1-hätähälytyksen määriteltyihin chatteihin |

---

## 6. Tietoturva ja Zero-Trust-suunnittelu

* **Non-root-kontti:** `soc_admin_bot` ajetaan rajoitetulla `siem`-käyttäjällä (UID `1000`) Alpine Linuxissa (`python:3.12-alpine`).
* **Vain luku -liitokset:** `./scripts`, `./sql` ja `./locales` on liitetty `:ro`-tilassa; vain `./reports` on kirjoitettava.
* **Eristetty tietokantaverkko:** PostgreSQL (`cyberpulse_pg`) toimii sisäisessä `siem-net`-verkossa ilman isäntäkoneen porttiohjausta.
* **SQL-injektiosuojaus:** Kaikki ulkoisista TI-syötteistä ja LLM:ltä tulevat merkkijonot välitetään UTF-8 Base64 -muodossa (`convert_from(decode(..., 'base64'), 'UTF8')`) tiedostossa [`db_helper.py`](scripts/db_helper.py).
* **Nolla RFC 1918 -vuotoa:** Sisäiset, loopback- ja link-local IPv4-osoitteet estetään ennen DNS- tai HTTP-kyselyitä kaikissa TI-moduuleissa.
* **Ei-estävä tapahtumasilmukka:** Synkroniset DB-, subprocess- ja verkko-operaatiot ajetaan `asyncio.to_thread`-kääreessä.

---

## 7. Tuotantokeruu ja automaattitestit

* **Palomuurilokien keruu:** [`scripts/pfsense_collector.py`](scripts/pfsense_collector.py) vastaanottaa pfSense/OPNsense `filterlog` -tapahtumia UDP-portissa `5140`. VPS-käytössä reititä syslog-liikenne **WireGuardin / Tailscalen** kautta tai lähetä **Vectorilla / Fluent Bitillä HTTPS:n yli Cloudflare Tunnelin** taakse.
* **Automaattitestaus (`make test`):** Tarkistaa Python-syntaksin, ajaa yksikkötestit ([`tests/test_core.py`](tests/test_core.py): 4 kielen avainpariteetti, korrelaatio, RFC 1918 -suojaus, SQL-turvallisuus, pfSense-jäsennin ja RBAC), validoi bash-skriptit ja `docker compose config --quiet`.
