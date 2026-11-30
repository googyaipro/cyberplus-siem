[🇬🇧 English](README.md) | [🇫🇮 Suomi](README.fi.md) | **🇷🇺 Русский** | [🇬🇪 ქართული](README.ka.md)

# CyberPulse SIEM: Cloud-Native платформа Big Data аналитики и автономной киберразведки

> **Автор:** Игорь Крамаренко ([`googyaipro`](https://github.com/googyaipro) / Ingvar Kraemer)
> **Специализация:** Senior AI Systems Architect / Lead Automation Engineer / DevSecOps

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

## 1. Обзор и решаемые задачи

**CyberPulse SIEM** — легкая автономная **2-контейнерная** платформа анализа сетевой безопасности и киберразведки, спроектированная для быстрого развертывания на VPS с **нулем открытых входящих портов**.

Платформа закрывает ключевые узкие места классических SOC-процессов:
* **Шторм событий (Alert Fatigue):** Потоково загружает, дедуплицирует и коррелирует **150 000–200 000+ сетевых потоков** прямо внутри PostgreSQL 16 по архитектуре SQL Pushdown ELT.
* **Шум и грязные данные:** Нормализует 4 формата дат (ISO 8601, US AM/PM, RU `DD.MM.YYYY`, Unix Epoch), отсекает поврежденные IP, убирает дубли через MD5-хэш и маскирует внутренние подсети RFC 1918.
* **Слепые зоны киберразведки:** Верифицирует атакующие IP сразу по **трем независимым фидам** — **Spamhaus DQS**, **AbuseIPDB v2** и **Blocklist.de (Fail2ban)** — с 24-часовым кэшированием и строгой изоляцией RFC 1918.
* **Мультиязычная аналитика для CISO:** Формирует отчеты по матрице MITRE ATT&CK и playbook локализации через **Google Gemini (`google-genai`)** и предоставляет интерактивную Telegram-консоль на **4 языках (`EN`, `FI`, `RU`, `KA`)** с **гостевым режимом Read-Only**.

---

## 2. Автономная 2-контейнерная архитектура

```mermaid
flowchart TD
    subgraph INGEST ["1. Сбор данных (150k–200k+ потоков)"]
        A1["Поток телеметрии CIC-IDS2017<br/>(или коллектор pfSense filterlog)"]
        A2["Triple-Feed Threat Intel<br/>(Spamhaus DQS + AbuseIPDB v2 + Blocklist.de)"]
    end

    subgraph DOCKER ["2. Изолированный Docker-стек (siem-net, 0 открытых портов)"]
        subgraph PG ["postgres:16-alpine (cyberpulse_pg + volume pg_data)"]
            B1[("staging_security_logs")]
            B2[("clean_security_events")]
            B3[("threat_intel_cache")]
            B4[("security_incidents")]
            B5[("bot_user_prefs (EN/FI/RU/KA)")]
        end

        subgraph BOT ["soc_admin_bot (python:3.12-alpine, non-root)"]
            C1["Потоковый psql COPY (~68k строк/с)"]
            C2["SQL ELT очистка и PII-маскирование"]
            C3["Движок корреляции и TI-обогащения"]
            C4["AI Threat Analyst (Gemini + Fallback)"]
            C5["Мультиязычная Telegram SOC-консоль (aiogram 3)"]
        end
    end

    subgraph OUT ["3. Отчеты и уведомления SOC"]
        D1["Telegram Long Polling<br/>(Admin + Гостевое демо Read-Only)"]
        D2["QuickChart.io Dark-Mode PNG"]
        D3["Отчеты CISO на языке пользователя<br/>(reports/EXECUTIVE_SECURITY_INCIDENT_REPORT_*.md)"]
    end

    A1 -->|psql COPY| C1 --> B1
    B1 --> C2 --> B2
    B2 --> C3
    A2 <-->|DNSBL / REST с фильтром RFC1918| C3
    C3 --> B3
    C3 --> B4
    B4 --> C4 --> D3
    B2 --> D2 --> D1
    B5 <--> C5 <--> D1
```

---

## 3. Ключевые возможности

### Высокоскоростной In-DB SQL ELT
* **Потоковая загрузка:** Загружает 150k–200k сетевых потоков через `psql \copy` за ~2.8 сек (~68 000 строк/сек).
* **Очистка внутри СУБД:** Дедупликация по MD5-хэшу, валидация IPv4/портов, парсинг разнородных дат и маскирование PII-подсетей RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) выполняются в PostgreSQL без нагрузки на память Python.

### Triple-Feed Threat Intelligence и корреляция
* **Spamhaus DQS (ZEN DNSBL):** Детектирование SBL, CSS, XBL (ботнеты/трояны), DROP (угнанные AS) и PBL.
* **AbuseIPDB v2 REST API:** Рейтинг злоупотреблений (0–100%), число репортов, страна и провайдер (ISP).
* **Blocklist.de (Fail2ban):** Живые сенсоры SSH-брутфорса (работает без API-ключа).
* **Движок корреляции ([`correlation_engine.py`](scripts/correlation_engine.py)):** Кластеризация по `/24` подсетям, выявление многовекторных атак и аномалий Zero-Day VPS (высокий трафик при «чистой» репутации во всех фидах).

### Интерфейс и отчеты CISO на 4 языках (`EN / FI / RU / KA`)
* **Мгновенное переключение:** Команда `/lang` или кнопка `🌐 Язык / Language` переключает интерфейс между **English (`EN`)**, **Suomi (`FI`)**, **Русский (`RU`)** и **ქართული (`KA`)**. Настройка сохраняется в таблице `bot_user_prefs`.
* **Локализованные отчеты CISO:** [`ai_threat_analyst.py`](scripts/ai_threat_analyst.py) формирует аналитику MITRE ATT&CK и команды `iptables`/`ipset`/`fail2ban` на выбранном языке (и автоматически переключается на локализованный экспертный шаблон, если `GEMINI_API_KEY` не задан или API недоступен).
* **Кросс-языковые графики:** [`generate_chart.py`](scripts/generate_chart.py) строит Dark-Mode PNG через QuickChart.io с интернациональным заголовком, а подпись в Telegram выводится на языке пользователя.

### RBAC: Администратор + Гостевой режим Read-Only
* **Fail-closed авторизация:** Запускать `/pipeline` и `/alert` могут только ID из `TELEGRAM_ADMIN_CHAT_ID` (через запятую). Если переменная пуста — права администратора не выдаются никому.
* **Гостевой демо-режим (`DEMO_GUEST_MODE=true`):** Удобно для демонстрации заказчикам — гости могут смотреть метрики, диаграммы, отчеты CISO, топ-3 угрозы, менять язык (`/lang`) и проверять любые публичные IPv4, но не могут запускать пайплайн или рассылать алерты.

---

## 4. Быстрый старт на VPS (2 контейнера)

### Минимальные требования к VPS
* **Ресурсы:** 1 vCPU, **1–2 ГБ RAM**, 20 ГБ SSD (для работы 24/7 оптимально 2 vCPU / 2 ГБ RAM).
* **ПО:** Linux (Ubuntu 22.04/24.04 или Debian 12), Docker Engine + Docker Compose v2 + `make`.
* **Входящие порты:** **0 открытых портов** (бот работает через исходящий long polling).

### Запуск за 2 шага

1. **Создайте и заполните `.env`:**
   ```bash
   cp .env.example .env
   ```
   Минимальный набор переменных для старта демо:
   * `POSTGRES_PASSWORD` — надежный пароль для PostgreSQL
   * `TELEGRAM_BOT_TOKEN` — токен бота от `@BotFather`
   * `TELEGRAM_ADMIN_CHAT_ID` — ваш Telegram User ID (несколько ID — через запятую)

   *(Опциональные ключи: `GEMINI_API_KEY`, `SPAMHAUS_DQS_KEY`, `ABUSEIPDB_API_KEY` — без них `Blocklist.de` и локализованные fallback-отчеты все равно работают.)*

2. **Поднимите контейнеры и запустите первый цикл анализа:**
   ```bash
   make up
   make run
   ```

---

## 5. Команды Telegram-консоли

| Команда | Доступ | Назначение |
| :--- | :---: | :--- |
| `/menu` | Админ и Гость | Интерактивная панель управления SOC |
| `/lang` | Админ и Гость | Смена языка (`EN`, `FI`, `RU`, `KA`) |
| `/metrics` | Админ и Гость | Метрики объема Big Data, очистки и инцидентов |
| `/chart` | Админ и Гость | Диаграмма векторов атак (Dark Mode) + сводка |
| `/report` | Админ и Гость | Отчет CISO (AI) + прикрепленный `.md`-документ |
| `/threats` | Админ и Гость | Топ-3 атакующих узла (Triple-Feed TI) + команда бана |
| `<IPv4>` | Админ и Гость | Мгновенная проверка любого публичного IPv4 по 3 фидам |
| `/id` | Любой | Показать Chat ID и ваш Telegram User ID |
| `/pipeline` | **Только Админ** | Запуск полного цикла: генерация, ELT, TI и AI-анализ |
| `/alert` | **Только Админ** | Отправка экстренного P1-оповещения в настроенные чаты |

---

## 6. Безопасность и Zero-Trust архитектура

* **Непривилегированный контейнер:** `soc_admin_bot` работает под пользователем `siem` (UID `1000`) на базе `python:3.12-alpine`.
* **Read-only монтирование:** `./scripts`, `./sql` и `./locales` подключены в режиме `:ro`; на запись открыта только папка `./reports`.
* **Закрытая сеть БД:** PostgreSQL (`cyberpulse_pg`) изолирован во внутренней Docker-сети `siem-net` без проброса портов на хост.
* **Защита от SQL-инъекций:** Все строки из внешних TI-фидов и ответов LLM передаются в PostgreSQL в UTF-8 Base64 (`convert_from(decode(..., 'base64'), 'UTF8')`) через [`db_helper.py`](scripts/db_helper.py).
* **Блокировка утечек RFC 1918:** Приватные, loopback и link-local IPv4 отсекаются до любых DNS- или HTTP-запросов в модулях Spamhaus, AbuseIPDB и Blocklist.de.
* **Неблокирующий бот:** Все синхронные запросы к БД, subprocess и внешним API вынесены в `asyncio.to_thread`.

---

## 7. Промышленный сбор трафика и тесты

* **Реальные логи с межсетевого экрана:** [`scripts/pfsense_collector.py`](scripts/pfsense_collector.py) принимает события `filterlog` от pfSense/OPNsense по UDP `5140`. На VPS рекомендуется принимать syslog через **WireGuard / Tailscale** либо через **Vector / Fluent Bit по HTTPS** за **Cloudflare Tunnel**.
* **Автотесты (`make test`):** Проверка синтаксиса Python, unit-тесты ([`tests/test_core.py`](tests/test_core.py) — паритет ключей 4 локалей, корреляция, изоляция RFC 1918, SQL-кодирование, парсер pfSense, RBAC), проверка bash-скриптов и `docker compose config --quiet`.
