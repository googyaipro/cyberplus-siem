# Antigravity Rule: Localization (i18n) Policy

## Purpose & Scope
Ensures flawless multilingual delivery across all user-facing interfaces with zero untranslated strings and complete structural parity.

## Core Localization Invariants

1. **Active Locales (Governed by `config/i18n-policy.json`)**:
   - `config/i18n-policy.json` is the single source of truth for `supportedLocales`, `defaultLocale`, and `rtlLocales`.
   - Default framework baseline:
     - `en`: English (Mandatory default interface language, fallback locale)
     - `de`: German
     - `fr`: French
     - `fi`: Finnish
     - `ru`: Russian
     - `ka`: Georgian (Technical directory & BCP 47 code `ka`, UI label `GE`)
     - `el`: Greek (Technical directory & BCP 47 code `el`, UI label `EL`)
   - Projects may customize `supportedLocales` (e.g., `["en", "ar"]` or `["en"]` via `ai-scaffold --locales`).

2. **Zero Hardcoded Strings**:
   - Never embed hardcoded user-facing strings into application code, components, templates, or error messages returned to clients.
   - All user strings must reference a translation key via the centralized i18n service (e.g. `t("common.save")`).

3. **Atomic Key Synchronization**:
   - Every added or modified translation key in English (`locales/en/*.json`) MUST be simultaneously added to all other language dictionaries configured in `config/i18n-policy.json` (e.g., via `python3 scripts/sync_i18n.py`).
   - English (`en`) is the source of truth; partial translations or missing keys fail the build and block Git commits.

4. **Translation Quality & Formatting**:
   - Preserves interpolation placeholders (e.g. `{name}`, `{{count}}`), pluralization rules (including multi-form rules such as Arabic), and regional number/date formatting.
   - Empty translations (`""` or whitespace-only) are strictly rejected by the validator.
   - Use natural, professional phrasing rather than clumsy machine translations.

5. **RTL & BiDi Compliance**:
   - When `rtlLocales` in `config/i18n-policy.json` contains active RTL languages (e.g., `ar`, `he`), web frontends MUST set `<html dir="rtl" lang="...">` dynamically, use CSS logical properties (`margin-inline-*`, `padding-inline-*`, Tailwind `ms-*`/`me-*`/`ps-*`/`pe-*`) instead of physical `left`/`right`, and verify BiDi rendering for embedded Latin commands or placeholders.

6. **Automated Verification**:
   - Run `python3 scripts/validate_i18n.py` before committing changes touching localization files or UI components.
