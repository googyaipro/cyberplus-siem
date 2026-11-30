#!/usr/bin/env python3
"""Synchronize multilingual translation files across all supported locales.

Reads the default locale (English 'en') and propagates missing keys to all
supported locales defined in config/i18n-policy.json, preserving existing
translations and formatting.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def find_policy_file() -> Path:
    candidates = [
        ROOT / "config" / "i18n-policy.json",
        ROOT / "i18n-policy.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("i18n policy file not found in config/i18n-policy.json")


def load_policy(policy_path: Path) -> dict[str, Any]:
    with policy_path.open(encoding="utf-8") as file:
        return json.load(file)


def sync_nested_dict(
    template: dict[str, Any],
    target: dict[str, Any],
    prefix: str = "",
    tag_untranslated: bool = False,
) -> tuple[dict[str, Any], int]:
    """Recursively synchronize keys from template into target dict.

    Returns the updated target dict and the count of newly added keys.
    """
    added_count = 0
    result: dict[str, Any] = {}

    for key, tpl_val in template.items():
        if isinstance(tpl_val, dict):
            existing_sub = target.get(key, {})
            if not isinstance(existing_sub, dict):
                existing_sub = {}
            sub_res, sub_added = sync_nested_dict(
                tpl_val,
                existing_sub,
                prefix=f"{prefix}.{key}" if prefix else str(key),
                tag_untranslated=tag_untranslated,
            )
            result[key] = sub_res
            added_count += sub_added
        else:
            if key in target and target[key] not in (None, ""):
                result[key] = target[key]
            else:
                if tag_untranslated:
                    result[key] = f"[UNTRANSLATED] {tpl_val}"
                else:
                    result[key] = tpl_val
                added_count += 1

    return result, added_count


def sync_locales(
    locales_dir_override: Path | None = None,
    tag_untranslated: bool = False,
    dry_run: bool = False,
) -> int:
    try:
        policy = load_policy(find_policy_file())
    except Exception as err:
        print(f"ERROR loading policy: {err}", file=sys.stderr)
        return 1

    supported_locales: list[str] = policy.get("supportedLocales", [])
    default_locale: str = policy.get("defaultLocale", "en")
    locales_dir = locales_dir_override or (ROOT / policy.get("localesDir", "locales"))

    if not locales_dir.is_dir():
        print(f"ERROR: Locales directory not found: {locales_dir}", file=sys.stderr)
        return 1

    default_dir = locales_dir / default_locale
    if not default_dir.is_dir():
        print(f"ERROR: Default locale directory not found: {default_dir}", file=sys.stderr)
        return 1

    default_files = list(default_dir.glob("*.json"))
    if not default_files:
        print(f"⚠️ No JSON translation files found in {default_dir}")
        return 0

    print(f"▶ Synchronizing translations in: {locales_dir}")
    print(f"  Reference default: '{default_locale}' ({len(default_files)} files)")
    print(f"  Target locales: {[loc for loc in supported_locales if loc != default_locale]}")

    total_added = 0

    for json_file in default_files:
        file_name = json_file.name
        with json_file.open(encoding="utf-8") as f:
            template_data = json.load(f)

        for locale in supported_locales:
            if locale == default_locale:
                continue

            target_locale_dir = locales_dir / locale
            target_file = target_locale_dir / file_name

            target_data: dict[str, Any] = {}
            if target_file.is_file():
                try:
                    with target_file.open(encoding="utf-8") as f:
                        target_data = json.load(f)
                except Exception:
                    target_data = {}

            synced_data, added = sync_nested_dict(
                template_data,
                target_data,
                tag_untranslated=tag_untranslated,
            )

            if added > 0:
                print(f"  [+] {locale}/{file_name}: added {added} missing key(s)")
                total_added += added
                if not dry_run:
                    target_locale_dir.mkdir(parents=True, exist_ok=True)
                    with target_file.open("w", encoding="utf-8") as f:
                        json.dump(synced_data, f, ensure_ascii=False, indent=2)
                        f.write("\n")

    if dry_run:
        print(f"\n[DRY RUN] Would add {total_added} missing translation key(s).")
    else:
        print(f"\n✓ Synchronization complete. Added {total_added} missing key(s).")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Synchronize translation keys from English (default) to all locales."
    )
    parser.add_argument(
        "--locales-dir",
        type=Path,
        default=None,
        help="Path to locales directory (defaults to policy configured dir)",
    )
    parser.add_argument(
        "--tag-untranslated",
        action="store_true",
        help="Prefix newly added missing keys with '[UNTRANSLATED] '",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show changes without writing to disk",
    )

    args = parser.parse_args()
    return sync_locales(
        locales_dir_override=args.locales_dir,
        tag_untranslated=args.tag_untranslated,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    sys.exit(main())
