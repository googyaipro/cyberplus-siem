#!/usr/bin/env python3
"""
CyberPulse SIEM: Interactive Multilingual Telegram SOC Console
Framework: aiogram 3.x
Features:
- 4-language UI & CISO reports: EN / FI / RU / KA (persisted in PostgreSQL)
- Fail-closed Admin RBAC + optional Read-Only Guest Demo mode
- Non-blocking async execution via asyncio.to_thread
"""

import asyncio
import ipaddress
import json
import logging
import subprocess
import sys
import time
from pathlib import Path

logging.Formatter.converter = time.gmtime
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S UTC",
    stream=sys.stdout,
    force=True,
)
logger = logging.getLogger("cyberpulse.bot")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bot_security import is_admin, is_allowed_viewer, markdown_to_telegram_html
from config import get_env
from correlation_engine import compute_siem_correlation
from db_helper import get_psql_cmd
from i18n import LANG_LABELS, SUPPORTED_LANGS, get_user_lang, set_user_lang, t

from aiogram import Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.filters import Command
from aiogram.types import (
    BotCommand,
    CallbackQuery,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

BASE_DIR = Path(__file__).resolve().parent.parent
dp = Dispatcher()

# Global Concurrency Lock to eliminate pipeline race conditions
PIPELINE_LOCK = asyncio.Lock()


# ------------------------------------------------------------------------------
# Keyboards
# ------------------------------------------------------------------------------
def get_main_keyboard(lang: str, admin: bool) -> InlineKeyboardMarkup:
    kb: list[list[InlineKeyboardButton]] = []
    if admin:
        kb.append([
            InlineKeyboardButton(text=t(lang, "btn_run_pipeline"), callback_data="run_pipeline"),
        ])
    kb.append([
        InlineKeyboardButton(text=t(lang, "btn_metrics"), callback_data="view_metrics"),
        InlineKeyboardButton(text=t(lang, "btn_chart"), callback_data="view_chart"),
    ])
    kb.append([
        InlineKeyboardButton(text=t(lang, "btn_ai_report"), callback_data="view_ai_report"),
        InlineKeyboardButton(text=t(lang, "btn_top_threats"), callback_data="check_top_ip"),
    ])
    bottom_row = []
    if admin:
        bottom_row.append(InlineKeyboardButton(text=t(lang, "btn_alert"), callback_data="trigger_alert"))
    bottom_row.append(InlineKeyboardButton(text=t(lang, "btn_language"), callback_data="lang_menu"))
    kb.append(bottom_row)
    return InlineKeyboardMarkup(inline_keyboard=kb)


def get_lang_keyboard(lang: str) -> InlineKeyboardMarkup:
    kb = [
        [
            InlineKeyboardButton(text=LANG_LABELS["en"], callback_data="set_lang:en"),
            InlineKeyboardButton(text=LANG_LABELS["fi"], callback_data="set_lang:fi"),
        ],
        [
            InlineKeyboardButton(text=LANG_LABELS["ru"], callback_data="set_lang:ru"),
            InlineKeyboardButton(text=LANG_LABELS["ka"], callback_data="set_lang:ka"),
        ],
        [
            InlineKeyboardButton(text=t(lang, "btn_main_menu"), callback_data="view_menu"),
        ],
    ]
    return InlineKeyboardMarkup(inline_keyboard=kb)


def get_pipeline_done_keyboard(lang: str, admin: bool) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(text=t(lang, "btn_ai_report_short"), callback_data="view_ai_report"),
            InlineKeyboardButton(text=t(lang, "btn_metrics_short"), callback_data="view_metrics"),
        ],
    ]
    second_row = []
    if admin:
        second_row.append(InlineKeyboardButton(text=t(lang, "btn_run_again"), callback_data="run_pipeline"))
    second_row.append(InlineKeyboardButton(text=t(lang, "btn_main_menu"), callback_data="view_menu"))
    rows.append(second_row)
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ------------------------------------------------------------------------------
# Blocking Data Helpers (executed via asyncio.to_thread)
# ------------------------------------------------------------------------------
def get_metrics_text(lang: str) -> str:
    sql = """
    SELECT json_build_object(
        'raw_count', (SELECT COUNT(*) FROM staging_security_logs),
        'clean_count', (SELECT COUNT(*) FROM clean_security_events),
        'attack_count', (SELECT COUNT(*) FROM clean_security_events WHERE threat_category != 'BENIGN'),
        'anomalies', (SELECT COUNT(*) FROM clean_security_events WHERE is_anomaly = TRUE),
        'cached_ips', (SELECT COUNT(*) FROM threat_intel_cache),
        'confirmed_incidents', (SELECT COUNT(*) FROM security_incidents)
    );
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True)
    try:
        data = json.loads(res.stdout.strip())
        discarded = data["raw_count"] - data["clean_count"]
        return "\n".join([
            t(lang, "metrics_title"),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "metrics_raw", raw_count=data["raw_count"]),
            t(lang, "metrics_clean", clean_count=data["clean_count"]),
            t(lang, "metrics_discarded", discarded=discarded),
            t(lang, "metrics_attacks", attack_count=data["attack_count"]),
            t(lang, "metrics_anomalies", anomalies=data["anomalies"]),
            t(lang, "metrics_cached_ips", cached_ips=data["cached_ips"]),
            t(lang, "metrics_incidents", confirmed_incidents=data["confirmed_incidents"]),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "metrics_footer"),
        ])
    except Exception as e:
        return t(lang, "metrics_error", error=e)


def get_threats_text(lang: str) -> str:
    sql = """
    SELECT json_agg(t) FROM (
        SELECT host(attacker_ip) AS ip,
               SUM(total_flow_attempts) AS attempts,
               MAX(target_service) AS target_service,
               MAX(incident_type) AS incident_type,
               MAX(spamhaus_verdict) AS spamhaus_verdict,
               COALESCE(MAX(blocklist_verdict), 'None') AS blocklist_verdict,
               COALESCE(MAX(abuseipdb_verdict), 'None') AS abuseipdb_verdict,
               COALESCE(MAX(country_code), 'UNK') AS country_code
        FROM security_incidents
        WHERE severity = 'CRITICAL'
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
        LIMIT 3
    ) t;
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True)
    raw = res.stdout.strip()
    try:
        hosts = json.loads(raw) if raw and raw != "null" else []
        if not hosts:
            return t(lang, "threats_empty")

        lines = [
            t(lang, "threats_title"),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
        ]
        for i, h in enumerate(hosts, 1):
            sh_icon = "⚠️" if "Clean" not in h["spamhaus_verdict"] else "🟢"
            f2b_icon = "🛡️" if "None" not in h["blocklist_verdict"] else "⚪"
            abuse_txt = h.get("abuseipdb_verdict", "None")
            abuse_icon = (
                "🚨"
                if "AbuseScore: 0%" not in abuse_txt
                and "None" not in abuse_txt
                and "Key not" not in abuse_txt
                else "🟢"
            )
            country = (
                f" [{h['country_code']}]"
                if h.get("country_code") and h["country_code"] not in ("UNK", "LOCAL", "ERR")
                else ""
            )
            lines.extend([
                t(lang, "threats_host", idx=i, ip=h["ip"], country=country),
                t(lang, "threats_intensity", attempts=h["attempts"]),
                t(lang, "threats_spamhaus", icon=sh_icon, verdict=h["spamhaus_verdict"]),
                t(lang, "threats_abuseipdb", icon=abuse_icon, verdict=abuse_txt),
                t(lang, "threats_fail2ban", icon=f2b_icon, verdict=h["blocklist_verdict"]),
                "",
            ])
        ips_str = " ".join([h["ip"] for h in hosts])
        correlation_verdict = compute_siem_correlation(hosts, lang=lang)
        lines.extend([
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "threats_correlation", verdict=correlation_verdict),
            t(lang, "threats_ban_cmd", ips=ips_str),
        ])
        return "\n".join(lines)
    except Exception as e:
        return t(lang, "threats_error", error=e)


def get_chart_caption(lang: str) -> str:
    sql = """
    SELECT json_agg(t) FROM (
        SELECT threat_category, flow_count, percentage
        FROM v_attack_distribution
        WHERE threat_category != 'BENIGN'
        ORDER BY flow_count DESC
    ) t;
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True)
    raw = res.stdout.strip()
    categories = []
    if raw and raw != "null":
        try:
            categories = json.loads(raw)
        except Exception:
            pass

    if not categories:
        return t(lang, "chart_empty")

    icons = {
        "SSH-Patator": "🔴",
        "PortScan": "🟡",
        "Web Attack – Sql Injection": "🟣",
        "Web Attack – XSS": "🌸",
        "DoS Slowloris": "🔵",
    }
    lines = [
        t(lang, "chart_title"),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━",
    ]
    for c in categories:
        name = c["threat_category"]
        icon = icons.get(name, "🟠")
        clean_name = name.replace("Web Attack – ", "").replace("DoS ", "")
        lines.append(t(lang, "chart_line", icon=icon, name=clean_name, count=c["flow_count"], pct=c["percentage"]))

    lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━")
    lines.append(t(lang, "chart_footer"))
    return "\n".join(lines)


def get_pipeline_summary(duration: float, lang: str) -> str:
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"
    sql = """
    SELECT json_build_object(
        'raw_count', (SELECT COUNT(*) FROM staging_security_logs),
        'clean_count', (SELECT COUNT(*) FROM clean_security_events),
        'attacks', (SELECT COUNT(*) FROM clean_security_events WHERE threat_category != 'BENIGN'),
        'ti_cached', (SELECT COUNT(*) FROM threat_intel_cache)
    );
    """
    cmd = get_psql_cmd(["-t", "-A", "-c", sql])
    res = subprocess.run(cmd, capture_output=True, text=True)
    try:
        data = json.loads(res.stdout.strip())
        raw_count = data.get("raw_count", 0)
        clean_count = data.get("clean_count", 0)
        attacks = data.get("attacks", 0)
        ti_cached = data.get("ti_cached", 0)
        throughput = round(raw_count / max(duration, 0.1))
        return "\n".join([
            t(lang, "pipeline_done_title"),
            "━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "pipeline_done_raw", raw_count=raw_count),
            t(lang, "pipeline_done_clean", clean_count=clean_count),
            t(lang, "pipeline_done_attacks", attacks=attacks),
            t(lang, "pipeline_done_ti", ti_cached=ti_cached),
            t(lang, "pipeline_done_time", duration=duration, throughput=throughput),
            t(lang, "pipeline_done_feeds"),
            t(lang, "pipeline_done_ai", model=model),
            t(lang, "pipeline_done_alert"),
        ])
    except Exception:
        return t(lang, "pipeline_done_simple", duration=duration)


def get_menu_text(user, lang: str, admin: bool) -> str:
    """Formats SOC main console greeting based on current Telegram user, role, and DB state."""
    brand = get_env("BRAND_NAME", "CyberPulse SIEM") or "CyberPulse SIEM"
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"

    name = get_env("SOC_OPERATOR_NAME", "SOC Operator") or "SOC Operator"
    handle = get_env("SOC_OPERATOR_HANDLE", "viewer") or "viewer"
    if user:
        name = user.full_name or name
        handle = f"@{user.username}" if user.username else f"id:{user.id}"

    flow_count_str = t(lang, "flows_default")
    try:
        cmd = get_psql_cmd(["-t", "-A", "-c", "SELECT COUNT(*) FROM clean_security_events;"])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
        cnt = res.stdout.strip()
        if cnt and cnt.isdigit() and int(cnt) > 0:
            flow_count_str = t(lang, "flows_count", count=int(cnt))
    except Exception:
        pass

    role_label = t(lang, "role_admin" if admin else "role_guest")

    return "\n".join([
        t(lang, "menu_header", brand=brand),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━",
        t(lang, "menu_operator", name=name, handle=handle),
        t(lang, "menu_role", role=role_label),
        t(lang, "menu_status"),
        t(lang, "menu_dataplane", flow_count=flow_count_str),
        t(lang, "menu_ti"),
        t(lang, "menu_ai", model=model),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━",
        t(lang, "menu_footer"),
    ])


def _ensure_chart_file(chart_path: Path) -> bool:
    if not chart_path.exists():
        try:
            from generate_chart import generate_compact_chart
            generate_compact_chart(chart_path)
        except Exception as e:
            logger.error("Chart generation error: %s", e)
    return chart_path.exists()


def _resolve_report_path(lang: str) -> Path | None:
    reports_dir = BASE_DIR / "reports"
    lang_path = reports_dir / f"EXECUTIVE_SECURITY_INCIDENT_REPORT_{lang}.md"
    if lang_path.exists():
        return lang_path
    default_path = reports_dir / "EXECUTIVE_SECURITY_INCIDENT_REPORT.md"
    if default_path.exists():
        return default_path
    return None


def _run_pipeline_sync(lang: str):
    script_path = BASE_DIR / "scripts" / "run_full_siem_pipeline.sh"
    return subprocess.run([str(script_path), lang], capture_output=True, text=True)


def _trigger_alert_sync(lang: str):
    script_path = BASE_DIR / "scripts" / "telegram_alert.py"
    subprocess.run(
        get_psql_cmd(["-c", "UPDATE security_incidents SET alert_sent_telegram = FALSE WHERE severity = 'CRITICAL' AND status = 'NEW';"]),
        capture_output=True,
        text=True,
    )
    subprocess.run(["python3", str(script_path), "--lang", lang], capture_output=True, text=True)


def _lookup_ip_sync(ip_text: str) -> tuple[dict, dict, dict]:
    from abuseipdb_lookup import lookup_abuseipdb
    from enrich_threat_intel import lookup_blocklist_de
    from spamhaus_lookup import lookup_spamhaus_zen

    sh_res = lookup_spamhaus_zen(ip_text)
    bl_res = lookup_blocklist_de(ip_text)
    abuse_res = lookup_abuseipdb(ip_text)
    return sh_res, bl_res, abuse_res


async def _resolve_lang(chat_id: int, user) -> str:
    tg_code = getattr(user, "language_code", None) if user else None
    return await asyncio.to_thread(get_user_lang, chat_id, tg_code)


# ------------------------------------------------------------------------------
# Slash Command Handlers
# ------------------------------------------------------------------------------
@dp.message(Command("id", "chatid"))
async def cmd_id(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    title = message.chat.title or t(lang, "id_private")
    chat_info = t(
        lang,
        "id_info",
        chat_id=message.chat.id,
        title=title,
        user_id=message.from_user.id,
        chat_type=message.chat.type,
    )
    logger.info("CHAT_INFO chat_id=%s from_user=%s type=%s", message.chat.id, message.from_user.id, message.chat.type)
    await message.reply(chat_info)


@dp.message(Command("help"))
async def cmd_help(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    brand = get_env("BRAND_NAME", "CyberPulse SIEM") or "CyberPulse SIEM"
    admin = is_admin(message.from_user.id)
    await message.answer(t(lang, "help_text", brand=brand), reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("lang", "language"))
async def cmd_lang(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    current_label = LANG_LABELS.get(lang, lang.upper())
    await message.answer(
        t(lang, "lang_picker_title", current=current_label),
        reply_markup=get_lang_keyboard(lang),
    )


@dp.message(Command("start", "admin", "console", "menu"))
async def cmd_start(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    logger.info("INCOMING cmd from chat_id=%s (type=%s) by user=%s", message.chat.id, message.chat.type, message.from_user.id)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return

    admin = is_admin(message.from_user.id)
    text = await asyncio.to_thread(get_menu_text, message.from_user, lang, admin)
    await message.answer(text, reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("metrics", "stats"))
async def cmd_metrics(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    admin = is_admin(message.from_user.id)
    metrics = await asyncio.to_thread(get_metrics_text, lang)
    await message.answer(metrics, reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("threats", "top"))
async def cmd_threats(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    admin = is_admin(message.from_user.id)
    threats = await asyncio.to_thread(get_threats_text, lang)
    await message.answer(threats, reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("chart"))
async def cmd_chart(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    admin = is_admin(message.from_user.id)
    chart_path = BASE_DIR / "reports" / "sample_attack_chart.png"
    exists = await asyncio.to_thread(_ensure_chart_file, chart_path)

    if exists:
        photo = FSInputFile(chart_path)
        caption = await asyncio.to_thread(get_chart_caption, lang)
        await message.answer_photo(photo, caption=caption, reply_markup=get_main_keyboard(lang, admin))
    else:
        await message.answer(t(lang, "chart_not_ready"), reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("report", "ciso"))
async def cmd_report(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_allowed_viewer(message.from_user.id):
        await message.answer(t(lang, "access_denied"))
        return
    admin = is_admin(message.from_user.id)
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"
    report_path = _resolve_report_path(lang)
    if report_path:
        content = await asyncio.to_thread(report_path.read_text, encoding="utf-8")
        summary = markdown_to_telegram_html(content, lang=lang)
        await message.answer(
            f"{t(lang, 'report_header', model=model)}{summary}",
            reply_markup=get_main_keyboard(lang, admin),
        )
        doc = FSInputFile(str(report_path), filename=report_path.name)
        await message.answer_document(doc, caption=t(lang, "report_doc_caption"))
    else:
        await message.answer(t(lang, "report_not_ready"), reply_markup=get_main_keyboard(lang, admin))


@dp.message(Command("pipeline", "run"))
async def cmd_pipeline(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_admin(message.from_user.id):
        await message.answer(t(lang, "admin_only"))
        return

    if PIPELINE_LOCK.locked():
        await message.answer(t(lang, "pipeline_locked"))
        return

    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"
    async with PIPELINE_LOCK:
        status_msg = await message.answer(t(lang, "pipeline_running", model=model))
        t0 = time.time()
        result = await asyncio.to_thread(_run_pipeline_sync, lang)
        duration = time.time() - t0

        if result.returncode == 0:
            chart_path = BASE_DIR / "reports" / "sample_attack_chart.png"
            done_text = await asyncio.to_thread(get_pipeline_summary, duration, lang)
            threats_text = await asyncio.to_thread(get_threats_text, lang)
            kb = get_pipeline_done_keyboard(lang, admin=True)

            await status_msg.delete()
            if chart_path.exists():
                photo = FSInputFile(chart_path)
                await message.answer_photo(photo, caption=done_text)
            else:
                await message.answer(done_text)

            await message.answer(threats_text, reply_markup=kb)
        else:
            err = (result.stderr or result.stdout or "Unknown error")[-400:]
            await status_msg.edit_text(t(lang, "pipeline_failed", err=err))


@dp.message(Command("alert"))
async def cmd_alert(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    if not is_admin(message.from_user.id):
        await message.answer(t(lang, "admin_only"))
        return
    await asyncio.to_thread(_trigger_alert_sync, lang)
    await message.answer(t(lang, "alert_dispatched"), reply_markup=get_main_keyboard(lang, admin=True))


# ------------------------------------------------------------------------------
# Callback Query Handlers (Inline Buttons)
# ------------------------------------------------------------------------------
@dp.callback_query(F.data == "run_pipeline")
async def cb_run_pipeline(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_admin(callback.from_user.id):
        await callback.answer(t(lang, "admin_only_alert"), show_alert=True)
        return

    if PIPELINE_LOCK.locked():
        await callback.answer(t(lang, "pipeline_locked_alert"), show_alert=True)
        return

    await callback.answer(t(lang, "pipeline_starting_cb"), show_alert=False)
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"
    async with PIPELINE_LOCK:
        status_msg = await callback.message.answer(t(lang, "pipeline_running", model=model))
        t0 = time.time()
        result = await asyncio.to_thread(_run_pipeline_sync, lang)
        duration = time.time() - t0

        if result.returncode == 0:
            chart_path = BASE_DIR / "reports" / "sample_attack_chart.png"
            done_text = await asyncio.to_thread(get_pipeline_summary, duration, lang)
            threats_text = await asyncio.to_thread(get_threats_text, lang)
            kb = get_pipeline_done_keyboard(lang, admin=True)

            await status_msg.delete()
            if chart_path.exists():
                photo = FSInputFile(chart_path)
                await callback.message.answer_photo(photo, caption=done_text)
            else:
                await callback.message.answer(done_text)

            await callback.message.answer(threats_text, reply_markup=kb)
        else:
            err = (result.stderr or result.stdout or "Unknown error")[-400:]
            await status_msg.edit_text(t(lang, "pipeline_failed", err=err))


@dp.callback_query(F.data == "view_metrics")
async def cb_view_metrics(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer(t(lang, "cb_metrics"))
    admin = is_admin(callback.from_user.id)
    metrics = await asyncio.to_thread(get_metrics_text, lang)
    await callback.message.answer(metrics, reply_markup=get_main_keyboard(lang, admin))


@dp.callback_query(F.data == "view_chart")
async def cb_view_chart(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer(t(lang, "cb_chart"))
    admin = is_admin(callback.from_user.id)
    chart_path = BASE_DIR / "reports" / "sample_attack_chart.png"
    exists = await asyncio.to_thread(_ensure_chart_file, chart_path)

    if exists:
        photo = FSInputFile(chart_path)
        caption = await asyncio.to_thread(get_chart_caption, lang)
        await callback.message.answer_photo(photo, caption=caption, reply_markup=get_main_keyboard(lang, admin))
    else:
        await callback.message.answer(t(lang, "chart_not_ready"), reply_markup=get_main_keyboard(lang, admin))


@dp.callback_query(F.data == "view_ai_report")
async def cb_view_ai_report(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer(t(lang, "cb_report"))
    admin = is_admin(callback.from_user.id)
    model = get_env("GEMINI_MODEL", "gemini-4-carbon") or "gemini-4-carbon"
    report_path = _resolve_report_path(lang)
    if report_path:
        content = await asyncio.to_thread(report_path.read_text, encoding="utf-8")
        summary = markdown_to_telegram_html(content, lang=lang)
        await callback.message.answer(
            f"{t(lang, 'report_header', model=model)}{summary}",
            reply_markup=get_main_keyboard(lang, admin),
        )
        doc = FSInputFile(str(report_path), filename=report_path.name)
        await callback.message.answer_document(doc, caption=t(lang, "report_doc_caption"))
    else:
        await callback.message.answer(t(lang, "report_not_ready"), reply_markup=get_main_keyboard(lang, admin))


@dp.callback_query(F.data == "check_top_ip")
async def cb_check_top_ip(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer(t(lang, "cb_threats"))
    admin = is_admin(callback.from_user.id)
    threats = await asyncio.to_thread(get_threats_text, lang)
    await callback.message.answer(threats, reply_markup=get_main_keyboard(lang, admin))


@dp.callback_query(F.data == "trigger_alert")
async def cb_trigger_alert(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_admin(callback.from_user.id):
        await callback.answer(t(lang, "admin_only_alert"), show_alert=True)
        return
    await callback.answer(t(lang, "alert_sending_cb"))
    await asyncio.to_thread(_trigger_alert_sync, lang)
    await callback.message.answer(t(lang, "alert_dispatched"), reply_markup=get_main_keyboard(lang, admin=True))


@dp.callback_query(F.data == "view_menu")
async def cb_view_menu(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer(t(lang, "cb_menu"))
    admin = is_admin(callback.from_user.id)
    text = await asyncio.to_thread(get_menu_text, callback.from_user, lang, admin)
    await callback.message.answer(text, reply_markup=get_main_keyboard(lang, admin))


@dp.callback_query(F.data == "lang_menu")
async def cb_lang_menu(callback: CallbackQuery):
    lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
    if not is_allowed_viewer(callback.from_user.id):
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    await callback.answer()
    current_label = LANG_LABELS.get(lang, lang.upper())
    await callback.message.answer(
        t(lang, "lang_picker_title", current=current_label),
        reply_markup=get_lang_keyboard(lang),
    )


@dp.callback_query(F.data.startswith("set_lang:"))
async def cb_set_lang(callback: CallbackQuery):
    if not is_allowed_viewer(callback.from_user.id):
        lang = await _resolve_lang(callback.message.chat.id, callback.from_user)
        await callback.answer(t(lang, "access_denied"), show_alert=True)
        return
    code = callback.data.split(":", 1)[1].strip().lower()
    if code not in SUPPORTED_LANGS:
        code = "en"
    new_lang = await asyncio.to_thread(set_user_lang, callback.message.chat.id, code)
    admin = is_admin(callback.from_user.id)
    label = LANG_LABELS.get(new_lang, new_lang.upper())
    await callback.answer(label)
    await callback.message.answer(
        t(new_lang, "lang_changed", label=label),
        reply_markup=get_main_keyboard(new_lang, admin),
    )


# ------------------------------------------------------------------------------
# Direct IPv4 Lookup Handler (Triple-Feed TI: Spamhaus + AbuseIPDB + Fail2ban)
# ------------------------------------------------------------------------------
@dp.message(F.text)
async def handle_ip_text(message: Message):
    lang = await _resolve_lang(message.chat.id, message.from_user)
    logger.info("TEXT chat_id=%s from_user=%s: %s", message.chat.id, message.from_user.id, message.text)
    if not is_allowed_viewer(message.from_user.id):
        return

    admin = is_admin(message.from_user.id)
    text = message.text.strip()
    is_ipv4 = False
    try:
        is_ipv4 = ipaddress.ip_address(text).version == 4
    except ValueError:
        is_ipv4 = False

    if is_ipv4:
        msg = await message.answer(t(lang, "ip_checking", ip=text))
        sh_res, bl_res, abuse_res = await asyncio.to_thread(_lookup_ip_sync, text)

        is_mal = (
            sh_res.get("is_malicious", False)
            or bl_res.get("attacks", 0) > 0
            or abuse_res.get("is_malicious", False)
        )

        abuse_score = abuse_res.get("score", 0)
        abuse_reports = abuse_res.get("total_reports", 0)
        abuse_country = abuse_res.get("country", "UNK")
        abuse_isp = abuse_res.get("isp", "")
        isp_txt = f" ({abuse_isp})" if abuse_isp and abuse_isp != "Unknown ISP" else ""
        abuse_status_icon = "🚨" if abuse_res.get("is_malicious", False) else ("🟡" if abuse_score > 0 else "🟢")
        sh_status_icon = "🚨" if sh_res.get("is_malicious", False) else "🟢"
        f2b_status_icon = "🚨" if bl_res.get("attacks", 0) > 0 else "⚪"

        status_label = t(lang, "ip_malicious" if is_mal else "ip_clean")
        lines = [
            t(lang, "ip_result_title", ip=text),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "ip_result_sh", icon=sh_status_icon, verdict=sh_res["verdict"], score=sh_res["risk_score"]),
            t(lang, "ip_result_ab", icon=abuse_status_icon, score=abuse_score, reports=abuse_reports, country=abuse_country, isp=isp_txt),
            t(lang, "ip_result_f2b", icon=f2b_status_icon, verdict=bl_res["verdict"]),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            t(lang, "ip_result_status", status=status_label),
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
        ]
        if is_mal:
            lines.append(f"⚡ <code>iptables -I INPUT 1 -s {text} -j DROP</code>")

        await msg.edit_text("\n".join(lines), reply_markup=get_main_keyboard(lang, admin))
    else:
        await message.answer(t(lang, "ip_unknown_text"), reply_markup=get_main_keyboard(lang, admin))


async def main():
    bot_token = get_env("TELEGRAM_BOT_TOKEN", "")
    if not bot_token or bot_token.startswith("your_"):
        logger.error("TELEGRAM_BOT_TOKEN not configured in .env")
        sys.exit(1)

    admin_ids = get_env("TELEGRAM_ADMIN_CHAT_ID", "")
    logger.info("CyberPulse SIEM Console Bot is starting...")
    logger.info("Authorized Admin IDs: %s", admin_ids or "NONE (fail-closed)")
    logger.info("Demo Guest Read-Only Mode: %s", get_env("DEMO_GUEST_MODE", "true"))

    bot = Bot(token=bot_token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))

    commands = [
        BotCommand(command="menu", description="📱 SOC Command Center"),
        BotCommand(command="metrics", description="📊 Big Data & SQL Metrics"),
        BotCommand(command="chart", description="📈 Attack Vectors Chart"),
        BotCommand(command="report", description="🤖 AI CISO Report"),
        BotCommand(command="threats", description="🛡️ Top-3 Attacker Nodes (TI)"),
        BotCommand(command="lang", description="🌐 Language: EN / FI / RU / KA"),
        BotCommand(command="pipeline", description="🔄 Run Full Pipeline (Admin)"),
        BotCommand(command="alert", description="⚡ Dispatch Alert (Admin)"),
        BotCommand(command="id", description="🆔 Chat & User ID"),
        BotCommand(command="help", description="ℹ️ Help & IPv4 Lookup"),
    ]
    try:
        try:
            await bot.set_my_commands(commands, request_timeout=15)
            logger.info("Telegram Bot command menu registered.")
        except Exception as e:
            logger.warning("Warning setting commands: %s", e)

        try:
            await bot.delete_webhook(drop_pending_updates=True, request_timeout=15)
        except Exception as e:
            logger.warning("Warning deleting webhook: %s", e)

        await dp.start_polling(bot)
    finally:
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
