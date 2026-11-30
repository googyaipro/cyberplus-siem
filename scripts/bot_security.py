#!/usr/bin/env python3
"""
CyberPulse SIEM: Bot RBAC & Safe Markdown-to-HTML Helpers
Kept free of aiogram/Bot runtime imports so security rules can be unit-tested directly.
"""

import re
from config import get_env, is_flag_enabled
from i18n import normalize_lang, t


def parse_id_set(raw: str | None) -> set[str]:
    """Parse a comma-separated list of Telegram IDs into a normalized set of strings."""
    if not raw:
        return set()
    return {item.strip() for item in raw.split(",") if item.strip()}


def is_admin(
    user_id: int | str | None,
    admin_ids_raw: str | None = None,
) -> bool:
    """
    Fail-closed admin authorization check.
    Returns True only if user_id matches TELEGRAM_ADMIN_CHAT_ID (supports comma-separated IDs).
    If TELEGRAM_ADMIN_CHAT_ID is empty, returns False (nobody is admin).
    """
    if user_id is None:
        return False
    raw = get_env("TELEGRAM_ADMIN_CHAT_ID", "") if admin_ids_raw is None else admin_ids_raw
    admins = parse_id_set(raw)
    if not admins:
        return False
    return str(user_id).strip() in admins


def is_allowed_viewer(
    user_id: int | str | None,
    admin_ids_raw: str | None = None,
    demo_guest_mode: bool | None = None,
    guest_ids_raw: str | None = None,
) -> bool:
    """
    Read-only access check for SOC viewer commands/callbacks:
    - True if user is an admin
    - True if DEMO_GUEST_MODE is enabled (default true)
    - True if user is explicitly listed in TELEGRAM_GUEST_IDS
    - False otherwise (fail-closed)
    """
    if user_id is None:
        return False
    if is_admin(user_id, admin_ids_raw=admin_ids_raw):
        return True

    guest_demo = (
        is_flag_enabled("DEMO_GUEST_MODE", default=True)
        if demo_guest_mode is None
        else demo_guest_mode
    )
    if guest_demo:
        return True

    raw_guests = get_env("TELEGRAM_GUEST_IDS", "") if guest_ids_raw is None else guest_ids_raw
    guests = parse_id_set(raw_guests)
    return str(user_id).strip() in guests


def markdown_to_telegram_html(md: str, max_len: int = 1500, lang: str = "en") -> str:
    """Convert subset of GitHub Flavored Markdown into Telegram-safe HTML."""
    lang_code = normalize_lang(lang)
    escaped = md.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lines = []
    for raw_line in escaped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---"):
            continue
        if line.startswith("&gt;"):
            lines.append(f"<i>{line[4:].strip()}</i>")
            continue
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if cells and not all(c.startswith("-") or c.startswith(":") for c in cells):
                lines.append("  • " + " — ".join([c for c in cells if c]))
            continue
        if line.startswith("#"):
            h_text = line.lstrip("#").strip()
            lines.append(f"\n📌 <b>{h_text}</b>")
            continue
        if line.startswith("* ") or line.startswith("- "):
            lines.append(f"• {line[2:].strip()}")
            continue
        lines.append(line)

    res = "\n".join(lines)
    res = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", res)
    res = re.sub(r"`([^`]+)`", r"<code>\1</code>", res)

    if len(res) > max_len:
        cutoff = res[:max_len].rfind("\n")
        if cutoff == -1:
            cutoff = max_len
        res = res[:cutoff] + t(lang_code, "report_truncated")
    return res
