#!/usr/bin/env python3
"""
CyberPulse SIEM: Localization & User Language Preference Helper
Supports EN, FI, RU, KA with PostgreSQL persistence (bot_user_prefs) and in-memory fallback.
"""

import json
import subprocess
from functools import lru_cache
from pathlib import Path
from config import get_env
from db_helper import get_psql_cmd, sql_b64

SUPPORTED_LANGS = ("en", "fi", "ru", "ka")

LANG_LABELS = {
    "en": "🇬🇧 English",
    "fi": "🇫🇮 Suomi",
    "ru": "🇷🇺 Русский",
    "ka": "🇬🇪 ქართული",
}

LANG_NAMES_FOR_LLM = {
    "en": "English",
    "fi": "Finnish (Suomi)",
    "ru": "Russian (Русский)",
    "ka": "Georgian (ქართული)",
}

LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
_LANG_CACHE: dict[int, str] = {}


def normalize_lang(lang: str | None) -> str:
    """Normalize a language tag to one of SUPPORTED_LANGS, falling back to DEFAULT_LANG or 'en'."""
    default_lang = get_env("DEFAULT_LANG", "en").lower()
    if default_lang not in SUPPORTED_LANGS:
        default_lang = "en"

    if not lang:
        return default_lang
    code = lang.strip().lower().split("-")[0].split("_")[0]
    return code if code in SUPPORTED_LANGS else default_lang


def detect_lang(telegram_lang_code: str | None) -> str:
    """Detect supported language from Telegram user.language_code."""
    return normalize_lang(telegram_lang_code)


@lru_cache(maxsize=8)
def load_locale(lang: str) -> dict[str, str]:
    """Load JSON dictionary for a given locale code."""
    code = lang if lang in SUPPORTED_LANGS else "en"
    path = LOCALES_DIR / code / "common.json"
    if not path.is_file():
        path = LOCALES_DIR / f"{code}.json"
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def t(lang: str, key: str, **kwargs) -> str:
    """Translate key for lang with fallback to English and safe format substitution."""
    code = lang if lang in SUPPORTED_LANGS else "en"
    bundle = load_locale(code)
    template = bundle.get(key)
    if template is None and code != "en":
        template = load_locale("en").get(key, key)
    if template is None:
        template = key
    if kwargs:
        return template.format(**kwargs)
    return template


def get_user_lang(chat_id: int, telegram_lang_code: str | None = None) -> str:
    """Retrieve persisted language for chat_id, or detect and return fallback."""
    if chat_id in _LANG_CACHE:
        return _LANG_CACHE[chat_id]

    try:
        sql = f"SELECT lang FROM bot_user_prefs WHERE chat_id = {int(chat_id)} LIMIT 1;"
        cmd = get_psql_cmd(["-t", "-A", "-c", sql])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            val = res.stdout.strip()
            if val in SUPPORTED_LANGS:
                _LANG_CACHE[chat_id] = val
                return val
    except Exception:
        pass

    detected = detect_lang(telegram_lang_code)
    _LANG_CACHE[chat_id] = detected
    return detected


def set_user_lang(chat_id: int, lang: str) -> str:
    """Persist user/chat language preference in PostgreSQL and cache."""
    code = normalize_lang(lang)
    _LANG_CACHE[chat_id] = code
    try:
        sql = (
            "INSERT INTO bot_user_prefs (chat_id, lang, updated_at) "
            f"VALUES ({int(chat_id)}, {sql_b64(code)}, NOW()) "
            "ON CONFLICT (chat_id) DO UPDATE SET lang = EXCLUDED.lang, updated_at = NOW();"
        )
        cmd = get_psql_cmd(["-c", sql])
        subprocess.run(cmd, capture_output=True, text=True, timeout=2)
    except Exception:
        pass
    return code
