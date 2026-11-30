#!/usr/bin/env python3
"""Validate multilingual translation files against the project i18n policy.

Verifies:
- Existence of all required locale directories defined in config/i18n-policy.json (default baseline: en, de, fr, fi, ru, ka, el).
- Structural consistency and parity of keys across all locales.
- Absence of missing or extraneous keys.
- Absence of empty string translations.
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
    raise FileNotFoundError(
        f"i18n policy file not found in candidates: {[str(c) for c in candidates]}"
    )


def load_policy(policy_path: Path) -> dict[str, Any]:
    with policy_path.open(encoding="utf-8") as file:
        return json.load(file)


def flatten_keys(data: dict[str, Any], prefix: str = "") -> set[str]:
    keys: set[str] = set()
    for key, value in data.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict) and value:
            keys.update(flatten_keys(value, path))
        else:
            keys.add(path)
    return keys


def load_translation(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
        if not isinstance(data, dict):
            raise ValueError("Translation root must be a JSON object")
        return data
    except (json.JSONDecodeError, OSError, ValueError) as error:
        raise ValueError(f"{path}: {error}") from error


def get_nested_value(data: dict[str, Any], path: str) -> Any:
    current: Any = data
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def validate(locales_dir_override: Path | None = None) -> bool:
    try:
        policy_path = find_policy_file()
        policy = load_policy(policy_path)
    except Exception as error:
        print(f"ERROR: Failed to load i18n policy: {error}", file=sys.stderr)
        return False

    locales: list[str] = policy.get("supportedLocales", [])
    default_locale: str = policy.get("defaultLocale", "en")
    locales_dir = locales_dir_override or (ROOT / policy.get("localesDir", "locales"))
    disallow_empty: bool = policy.get("disallowEmptyStrings", True)

    if default_locale not in locales:
        print(f"ERROR: Default locale '{default_locale}' is not in supportedLocales: {locales}")
        return False

    if not locales_dir.is_dir():
        print(f"ERROR: Locales directory does not exist: {locales_dir}")
        return False

    errors: list[str] = []

    # 1. Verify directory presence
    for locale in locales:
        locale_path = locales_dir / locale
        if not locale_path.is_dir():
            errors.append(f"Missing locale directory: {locale_path}")

    if errors:
        return report(errors, locales, default_locale)

    # 2. Collect reference translation files
    default_path = locales_dir / default_locale
    reference_files = sorted(default_path.rglob("*.json"))

    if not reference_files:
        errors.append(f"No translation JSON files found in default locale path: {default_path}")
        return report(errors, locales, default_locale)

    # 3. Check each file against all other locales
    for reference_file in reference_files:
        relative_path = reference_file.relative_to(default_path)

        try:
            reference_data = load_translation(reference_file)
            reference_keys = flatten_keys(reference_data)
        except ValueError as error:
            errors.append(str(error))
            continue

        for locale in locales:
            if locale == default_locale:
                # Also check empty strings in the reference file
                if disallow_empty:
                    for key in reference_keys:
                        val = get_nested_value(reference_data, key)
                        if isinstance(val, str) and not val.strip():
                            errors.append(
                                f"[{locale}] Empty translation string in {relative_path}:{key}"
                            )
                continue

            translation_file = locales_dir / locale / relative_path

            if not translation_file.is_file():
                errors.append(f"[{locale}] Missing translation file: {relative_path}")
                continue

            try:
                translation_data = load_translation(translation_file)
                translation_keys = flatten_keys(translation_data)
            except ValueError as error:
                errors.append(str(error))
                continue

            missing = reference_keys - translation_keys
            extra = translation_keys - reference_keys

            if missing:
                errors.append(
                    f"[{locale}] Missing keys in {relative_path}: {sorted(missing)}"
                )

            if extra:
                errors.append(
                    f"[{locale}] Unexpected extraneous keys in {relative_path}: {sorted(extra)}"
                )

            if disallow_empty:
                for key in reference_keys & translation_keys:
                    val = get_nested_value(translation_data, key)
                    if isinstance(val, str) and not val.strip():
                        errors.append(
                            f"[{locale}] Empty translation string in {relative_path}:{key}"
                        )

    return report(errors, locales, default_locale)


def report(
    errors: list[str],
    locales: list[str] | None = None,
    default_locale: str = "en",
) -> bool:
    if errors:
        print("\n❌ TRANSLATION VALIDATION FAILED\n")
        for error in errors:
            print(f"  • ERROR: {error}")
        print(f"\nTotal errors: {len(errors)}")
        return False

    locales_list = f" ({', '.join(locales)})" if locales else ""
    if locales:
        count_str = "1 locale" if len(locales) == 1 else f"all {len(locales)} locales"
    else:
        count_str = "all locales"
    print("✅ Translation validation passed.")
    print(f"All locale files are structurally consistent across {count_str}{locales_list}.")
    print(f"Mandatory default & fallback locale: '{default_locale}'.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate multilingual translation files.")
    parser.add_argument(
        "--locales-dir",
        type=Path,
        default=None,
        help="Path to locales directory (defaults to config policy value)",
    )
    args = parser.parse_args()

    success = validate(locales_dir_override=args.locales_dir)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
