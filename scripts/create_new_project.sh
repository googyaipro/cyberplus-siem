#!/usr/bin/bash
# ==============================================================================
# Universal AI Development Framework - Project Scaffolder & Blueprint Generator
# ==============================================================================
# Usage:
#   ./scripts/create_new_project.sh --name my_app --target /path/to/my_app --profiles python,docker --template telegram-rag-bot
# ==============================================================================

set -euo pipefail

REAL_SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "${REAL_SCRIPT_PATH}")" && pwd)"
TEMPLATE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROJECT_NAME=""
TARGET_DIR=""
PROFILES="python,docker"
TEMPLATE="blank"
LOCALES="en,de,fr,fi,ru,ka,el"
COMPLIANCE="EU_GDPR,UK_GDPR,US_CCPA"
IS_UPGRADE=false

print_usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  -n, --name NAME       Project name (required for scaffolding)
  -t, --target PATH     Target project directory (required)
  -p, --profiles LIST   Comma-separated active profiles (default: python,docker)
                        Available: python, typescript, docker, n8n, supabase
  -m, --template NAME   Production blueprint preset (default: blank)
                        Available: blank, telegram-rag-bot
  -l, --locales LIST    Comma-separated UI locales (default: en,de,fr,fi,ru,ka,el)
                        'en' is always included as default/fallback; RTL locales (e.g. ar, he) auto-detected
  -c, --compliance LIST Comma-separated privacy laws (default: EU_GDPR,UK_GDPR,US_CCPA)
                        Supported: EU_GDPR, UK_GDPR, US_CCPA, UAE_PDPL, KSA_PDPL, RU_152FZ, CH_FADP, BR_LGPD, NONE
  -u, --upgrade         Upgrade an existing project to latest standards
  -h, --help            Show this help message and exit

Examples:
  # Scaffold standard blank project
  $(basename "$0") --name my_project --target /path/to/my_project --profiles python,docker

  # Scaffold project with English, Arabic (RTL) and UAE PDPL compliance
  $(basename "$0") --name dubai_bot --target /path/to/dubai_bot --profiles python,docker --locales en,ar --compliance UAE_PDPL

  # Scaffold full production-ready Wiki-first RAG Telegram bot
  $(basename "$0") --name clinic_bot --target /path/to/clinic_bot --template telegram-rag-bot

  # Upgrade existing project to latest framework standards
  $(basename "$0") --upgrade --target /path/to/existing_project
EOF
}

# Parse CLI options
while [[ $# -gt 0 ]]; do
    case "$1" in
        -n|--name)
            PROJECT_NAME="$2"
            shift 2
            ;;
        -t|--target)
            TARGET_DIR="$2"
            shift 2
            ;;
        -p|--profiles)
            PROFILES="$2"
            shift 2
            ;;
        -m|--template)
            TEMPLATE="$2"
            shift 2
            ;;
        -l|--locales)
            LOCALES="$2"
            shift 2
            ;;
        -c|--compliance)
            COMPLIANCE="$2"
            shift 2
            ;;
        -u|--upgrade)
            IS_UPGRADE=true
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            echo "Error: Unknown argument: $1" >&2
            print_usage
            exit 1
            ;;
    esac
done

if [[ "${IS_UPGRADE}" = true ]]; then
    if [[ -z "${TARGET_DIR}" ]]; then
        echo "Error: --target PATH is required for upgrade." >&2
        print_usage
        exit 1
    fi
    exec "${SCRIPT_DIR}/upgrade_project.sh" --target "${TARGET_DIR}"
fi

if [[ -z "${PROJECT_NAME}" || -z "${TARGET_DIR}" ]]; then
    echo "Error: Both --name and --target arguments are required." >&2
    print_usage
    exit 1
fi

echo "================================================================="
echo "  Universal AI Development Framework - Scaffolding Project       "
echo "================================================================="
echo "▶ Project Name: ${PROJECT_NAME}"
echo "▶ Target Path:  ${TARGET_DIR}"
echo "▶ Profiles:     ${PROFILES}"
echo "▶ Locales:      ${LOCALES}"
echo "▶ Compliance:   ${COMPLIANCE}"
echo "▶ Template:     ${TEMPLATE}"
echo "-----------------------------------------------------------------"

# Create target directory
mkdir -p "${TARGET_DIR}"
TARGET_DIR="$(cd "${TARGET_DIR}" && pwd)"

echo "▶ Copying standard core files..."
# Copy root configurations
cp "${TEMPLATE_ROOT}/GEMINI.md" "${TARGET_DIR}/"
cp "${TEMPLATE_ROOT}/CLAUDE.md" "${TARGET_DIR}/"
cp "${TEMPLATE_ROOT}/.cursorrules" "${TARGET_DIR}/"
cp "${TEMPLATE_ROOT}/CONTRIBUTING.md" "${TARGET_DIR}/"
cp "${TEMPLATE_ROOT}/.gitignore" "${TARGET_DIR}/"
cp "${TEMPLATE_ROOT}/.pre-commit-config.yaml" "${TARGET_DIR}/"

# Copy directories
mkdir -p "${TARGET_DIR}/.agents" "${TARGET_DIR}/.gemini" "${TARGET_DIR}/standards" "${TARGET_DIR}/config" "${TARGET_DIR}/scripts" "${TARGET_DIR}/locales" "${TARGET_DIR}/.github"

cp -r "${TEMPLATE_ROOT}/.agents/." "${TARGET_DIR}/.agents/"
cp -r "${TEMPLATE_ROOT}/.gemini/." "${TARGET_DIR}/.gemini/"
cp -r "${TEMPLATE_ROOT}/standards/." "${TARGET_DIR}/standards/"
cp -r "${TEMPLATE_ROOT}/locales/." "${TARGET_DIR}/locales/"
cp -r "${TEMPLATE_ROOT}/scripts/." "${TARGET_DIR}/scripts/"
cp -r "${TEMPLATE_ROOT}/.github/." "${TARGET_DIR}/.github/"

# Build custom i18n-policy.json, privacy-policy.json, and project-profile.json
echo "▶ Configuring i18n-policy.json, privacy-policy.json, and project-profile.json..."
CONFIG_OUTPUT="$(
TARGET_DIR="${TARGET_DIR}" PROJECT_NAME="${PROJECT_NAME}" RAW_PROFILES="${PROFILES}" RAW_LOCALES="${LOCALES}" RAW_COMPLIANCE="${COMPLIANCE}" python3 - <<'PY'
import json
import os
import re
import sys
from pathlib import Path

target_dir = Path(os.environ["TARGET_DIR"])
project_name = os.environ["PROJECT_NAME"]
raw_profiles = os.environ["RAW_PROFILES"]
raw_locales = os.environ["RAW_LOCALES"]
raw_compliance = os.environ["RAW_COMPLIANCE"]

profiles = [p.strip() for p in raw_profiles.split(",") if p.strip()]
if not profiles:
    profiles = ["python", "docker"]

locale_pattern = re.compile(r"^[a-z]{2,3}(-[a-z0-9]{2,4})?$")
locales: list[str] = []
for item in raw_locales.split(","):
    code = item.strip().lower()
    if not code:
        continue
    if not locale_pattern.match(code):
        print(f"Error: Invalid BCP 47 locale code '{code}'.", file=sys.stderr)
        sys.exit(1)
    if code not in locales:
        locales.append(code)

if "en" not in locales:
    locales.insert(0, "en")
    print("▶ Note: Added mandatory default/fallback locale 'en' to supported locales.", file=sys.stderr)

special_display_codes = {"ka": "GE", "el": "EL"}
ui_display_codes = {code: special_display_codes.get(code, code.upper()) for code in locales}

rtl_base_codes = {"ar", "he", "fa", "ur", "yi", "ps", "sd", "ug", "ckb", "dv"}
rtl_locales = [code for code in locales if code.split("-")[0] in rtl_base_codes]

valid_jurisdictions = {
    "EU_GDPR",
    "UK_GDPR",
    "US_CCPA",
    "UAE_PDPL",
    "KSA_PDPL",
    "RU_152FZ",
    "CH_FADP",
    "BR_LGPD",
    "NONE",
}
jurisdictions: list[str] = []
for item in raw_compliance.split(","):
    code = item.strip().upper()
    if not code:
        continue
    if code not in valid_jurisdictions:
        print(
            f"Error: Unknown compliance jurisdiction '{code}'. Supported: {sorted(valid_jurisdictions)}",
            file=sys.stderr,
        )
        sys.exit(1)
    if code not in jurisdictions:
        jurisdictions.append(code)

if not jurisdictions:
    jurisdictions = ["EU_GDPR", "UK_GDPR", "US_CCPA"]

if "NONE" in jurisdictions and len(jurisdictions) > 1:
    print("Error: 'NONE' cannot be combined with active regulatory jurisdictions.", file=sys.stderr)
    sys.exit(1)

active_jurisdictions = [j for j in jurisdictions if j != "NONE"]
opt_in_laws = {"EU_GDPR", "UK_GDPR", "UAE_PDPL", "KSA_PDPL", "RU_152FZ", "BR_LGPD"}
dsar_sla = {
    "RU_152FZ": 10,
    "BR_LGPD": 15,
    "EU_GDPR": 30,
    "UK_GDPR": 30,
    "UAE_PDPL": 30,
    "KSA_PDPL": 30,
    "CH_FADP": 30,
    "US_CCPA": 45,
}
single_residency = {
    "EU_GDPR": "EU",
    "UK_GDPR": "UK",
    "US_CCPA": "US",
    "UAE_PDPL": "MENA",
    "KSA_PDPL": "MENA",
    "RU_152FZ": "RU",
    "CH_FADP": "CH",
    "BR_LGPD": "BR",
}

if not active_jurisdictions:
    data_residency = "GLOBAL"
    consent_model = "opt-out"
    honors_gpc = False
    pii_redaction = False
    dsar_required = False
    dsar_max_days = 30
else:
    if "RU_152FZ" in active_jurisdictions:
        data_residency = "RU" if len(active_jurisdictions) == 1 else "MULTI_WITH_RU"
    elif all(j in ("UAE_PDPL", "KSA_PDPL") for j in active_jurisdictions):
        data_residency = "MENA"
    elif len(active_jurisdictions) == 1:
        data_residency = single_residency[active_jurisdictions[0]]
    elif "EU_GDPR" in active_jurisdictions:
        data_residency = "EU"
    else:
        data_residency = "GLOBAL"

    consent_model = "opt-in" if any(j in opt_in_laws for j in active_jurisdictions) else "opt-out"
    honors_gpc = "US_CCPA" in active_jurisdictions
    pii_redaction = True
    dsar_required = True
    dsar_max_days = min(dsar_sla[j] for j in active_jurisdictions)

i18n_policy = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "defaultLocale": "en",
    "supportedLocales": locales,
    "uiDisplayCodes": ui_display_codes,
    "rtlLocales": rtl_locales,
    "localesDir": "locales",
    "fallbackLocale": "en",
    "requireAllTranslationKeys": True,
    "disallowEmptyStrings": True,
}
(target_dir / "config" / "i18n-policy.json").write_text(
    json.dumps(i18n_policy, indent=2) + "\n", encoding="utf-8"
)

privacy_policy = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "jurisdictions": jurisdictions,
    "dataResidency": data_residency,
    "consentModel": consent_model,
    "honorsGlobalPrivacyControl": honors_gpc,
    "piiRedactionBeforeAI": pii_redaction,
    "dsarEndpointsRequired": dsar_required,
    "dsarResponseMaxDays": dsar_max_days,
    "retentionDays": {
        "chatHistory": 90,
        "auditLogs": 365,
        "softDeleteGracePeriod": 30,
    },
    "dpoContact": "privacy@example.com",
}
(target_dir / "config" / "privacy-policy.json").write_text(
    json.dumps(privacy_policy, indent=2) + "\n", encoding="utf-8"
)

project_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "project": project_name,
    "profiles": profiles,
    "localization": {
        "enabled": True,
        "default": "en",
        "supported": locales,
        "policyFile": "config/i18n-policy.json",
    },
    "privacy": {
        "enabled": True,
        "policyFile": "config/privacy-policy.json",
    },
    "quality": {
        "pre_commit": True,
        "tests_required": True,
        "security_checks": True,
    },
}
(target_dir / "config" / "project-profile.json").write_text(
    json.dumps(project_profile, indent=2) + "\n", encoding="utf-8"
)

print(", ".join(locales) + "|" + ", ".join(jurisdictions))
PY
)"
NORMALIZED_LOCALES="${CONFIG_OUTPUT%%|*}"
NORMALIZED_COMPLIANCE="${CONFIG_OUTPUT#*|}"

# Handle Blueprint Templates
if [[ "${TEMPLATE}" == "telegram-rag-bot" ]]; then
    TEMPLATE_SRC="${TEMPLATE_ROOT}/templates/telegram-rag-bot"
    if [[ ! -d "${TEMPLATE_SRC}" ]]; then
        echo "Error: Template '${TEMPLATE}' not found at ${TEMPLATE_SRC}" >&2
        exit 1
    fi

    echo "▶ Injecting 'telegram-rag-bot' Golden Reference blueprint..."
    mkdir -p "${TARGET_DIR}/src" "${TARGET_DIR}/docs" "${TARGET_DIR}/tests" "${TARGET_DIR}/storage" "${TARGET_DIR}/deploy" "${TARGET_DIR}/handover"
    cp -r "${TEMPLATE_SRC}/src/." "${TARGET_DIR}/src/"
    cp -r "${TEMPLATE_SRC}/docs/." "${TARGET_DIR}/docs/"
    cp -r "${TEMPLATE_SRC}/locales/." "${TARGET_DIR}/locales/"
    cp -r "${TEMPLATE_SRC}/tests/." "${TARGET_DIR}/tests/"
    if [[ -d "${TEMPLATE_SRC}/deploy" ]]; then
        cp -r "${TEMPLATE_SRC}/deploy/." "${TARGET_DIR}/deploy/"
    fi
    if [[ -d "${TEMPLATE_SRC}/handover" ]]; then
        cp -r "${TEMPLATE_SRC}/handover/." "${TARGET_DIR}/handover/"
    fi
    cp "${TEMPLATE_SRC}/Dockerfile" "${TARGET_DIR}/"
    cp "${TEMPLATE_SRC}/docker-compose.yml" "${TARGET_DIR}/"
    cp "${TEMPLATE_SRC}/requirements.txt" "${TARGET_DIR}/"
    cp "${TEMPLATE_SRC}/.env.example" "${TARGET_DIR}/"
    cp "${TEMPLATE_SRC}/README.md" "${TARGET_DIR}/"

    mkdir -p "${TARGET_DIR}/storage"

    # Replace template placeholder project names
    sed -i "s/smart_bot_service/${PROJECT_NAME}_service/g" "${TARGET_DIR}/docker-compose.yml"
    sed -i "s/smart_bot/${PROJECT_NAME}/g" "${TARGET_DIR}/docker-compose.yml"
    sed -i "s/# Smart Bot/# ${PROJECT_NAME}/g" "${TARGET_DIR}/README.md"

elif [[ "${TEMPLATE}" == "blank" ]]; then
    # Generate base README.md for new blank project
    cat <<EOF > "${TARGET_DIR}/README.md"
# ${PROJECT_NAME}

Autonomous AI application developed under the **Universal AI Development Standard**.

## Active Technology Profiles
- ${PROFILES}

## Quality & Standards
- **AI Directives**: [\`GEMINI.md\`](./GEMINI.md) and [\`.agents/rules/\`](./.agents/rules/)
- **Technology Standards**: [\`standards/\`](./standards/)
- **Multilingual Support**: [\`locales/\`](./locales/) (${NORMALIZED_LOCALES} - default: en)
- **Privacy & Compliance**: [\`config/privacy-policy.json\`](./config/privacy-policy.json) (${NORMALIZED_COMPLIANCE})
- **Pre-Commit Enforcement**: [\`.pre-commit-config.yaml\`](./.pre-commit-config.yaml)

## Quick Start
\`\`\`bash
# Install Git hooks and run initial validation
./scripts/install_hooks.sh

# Run project validation suite
python3 scripts/validate_project.py
\`\`\`
EOF
else
    echo "Warning: Unknown template '${TEMPLATE}'. Proceeding with blank scaffold."
fi

# Ensure all scripts are executable
chmod +x "${TARGET_DIR}/scripts/"*.sh "${TARGET_DIR}/scripts/"*.py

# Finalize locales directory to match configured supportedLocales
echo "▶ Finalizing locales (${NORMALIZED_LOCALES})..."
TARGET_DIR="${TARGET_DIR}" python3 - <<'PY'
import json
import os
import shutil
from pathlib import Path

target_dir = Path(os.environ["TARGET_DIR"])
policy = json.loads((target_dir / "config" / "i18n-policy.json").read_text(encoding="utf-8"))
supported = set(policy.get("supportedLocales", ["en"]))
locales_dir = target_dir / "locales"

if locales_dir.is_dir():
    for entry in locales_dir.iterdir():
        if entry.is_dir() and entry.name not in supported:
            shutil.rmtree(entry)
PY
python3 "${TARGET_DIR}/scripts/sync_i18n.py" --tag-untranslated

echo "▶ Initializing Git repository and activating pre-commit in destination..."
(
    cd "${TARGET_DIR}"
    ./scripts/install_hooks.sh
)

echo "================================================================="
echo "✓ Successfully scaffolded project '${PROJECT_NAME}' at:"
echo "  ${TARGET_DIR}"
echo "================================================================="
