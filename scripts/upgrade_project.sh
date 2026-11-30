#!/usr/bin/env bash
# ==============================================================================
# Universal AI Development Framework - Project Upgrader & Standards Synchronizer
# ==============================================================================
# Usage:
#   ./scripts/upgrade_project.sh --target /path/to/project
# ==============================================================================
set -euo pipefail

REAL_SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "${REAL_SCRIPT_PATH}")" && pwd)"
FRAMEWORK_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_DIR=""
DRY_RUN=false
FORCE=false

print_usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Safely synchronizes and upgrades a downstream project to the latest
Universal AI Development Framework standards, AI rules, validation scripts,
and CI/CD workflows without overwriting application business logic or data.

Options:
  -t, --target PATH     Target project directory to upgrade (required)
  -d, --dry-run         Show what would be updated without applying changes
  -f, --force           Proceed without interactive confirmation
  -h, --help            Show this help message and exit

Preserved (NEVER overwritten):
  • src/                Application source code & business logic
  • docs/               User documentation & knowledge base
  • storage/            Databases, caches, and uploaded assets
  • .env*               Environment secrets and credentials
  • config/             Project profiles and custom settings

Synchronized & Upgraded:
  • standards/          Latest coding & architectural standards
  • .agents/rules/      Antigravity & AI agent governance rules
  • GEMINI.md           Core AI agent standard directive
  • scripts/            Validation scripts (i18n, security, n8n, master)
  • .github/workflows/  GitHub Actions quality & security gates
  • .pre-commit-config.yaml Git pre-commit enforcement
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--target)
            TARGET_DIR="$2"
            shift 2
            ;;
        -d|--dry-run)
            DRY_RUN=true
            shift
            ;;
        -f|--force)
            FORCE=true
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

if [[ -z "${TARGET_DIR}" ]]; then
    echo "Error: --target PATH is required." >&2
    print_usage
    exit 1
fi

if [[ ! -d "${TARGET_DIR}" ]]; then
    echo "Error: Target directory does not exist: ${TARGET_DIR}" >&2
    exit 1
fi

TARGET_DIR="$(cd "${TARGET_DIR}" && pwd)"

echo "================================================================="
echo "  Universal AI Development Framework - Project Upgrader          "
echo "================================================================="
echo "▶ Framework Root: ${FRAMEWORK_ROOT}"
echo "▶ Target Project: ${TARGET_DIR}"
echo "▶ Mode:           $([ "${DRY_RUN}" = true ] && echo "DRY-RUN (Simulated)" || echo "LIVE UPGRADE")"
echo "-----------------------------------------------------------------"

# Verify that target appears to be a valid project
if [[ ! -f "${TARGET_DIR}/GEMINI.md" && ! -f "${TARGET_DIR}/config/project-profile.json" && ! -d "${TARGET_DIR}/.git" ]]; then
    echo "⚠️ Warning: Target does not appear to be an existing framework project."
    if [[ "${FORCE}" != true ]]; then
        read -r -p "Do you want to proceed with injecting standards? [y/N] " response
        if [[ ! "${response}" =~ ^[yY]([eE][sS])?$ ]]; then
            echo "Aborted by user."
            exit 0
        fi
    fi
fi

if [[ "${DRY_RUN}" = true ]]; then
    echo "DRY RUN: The following components would be updated:"
    echo "  [+] ${TARGET_DIR}/GEMINI.md"
    echo "  [+] ${TARGET_DIR}/CONTRIBUTING.md"
    echo "  [+] ${TARGET_DIR}/.pre-commit-config.yaml"
    echo "  [+] ${TARGET_DIR}/standards/ (all profiles)"
    echo "  [+] ${TARGET_DIR}/.agents/rules/ (all rules)"
    echo "  [+] ${TARGET_DIR}/scripts/ (validate_project.py, validate_i18n.py, security_check.py, etc.)"
    echo "  [+] ${TARGET_DIR}/.github/workflows/ (quality.yml, security.yml, tests.yml)"
    echo ""
    echo "Protected assets that would NOT be modified:"
    echo "  [=] ${TARGET_DIR}/src/"
    echo "  [=] ${TARGET_DIR}/docs/"
    echo "  [=] ${TARGET_DIR}/storage/"
    echo "  [=] ${TARGET_DIR}/.env*"
    echo "  [=] ${TARGET_DIR}/config/project-profile.json"
    exit 0
fi

echo "▶ Step 1: Synchronizing AI agent directives & root standards..."
cp "${FRAMEWORK_ROOT}/GEMINI.md" "${TARGET_DIR}/"
cp "${FRAMEWORK_ROOT}/CLAUDE.md" "${TARGET_DIR}/"
cp "${FRAMEWORK_ROOT}/.cursorrules" "${TARGET_DIR}/"
cp "${FRAMEWORK_ROOT}/CONTRIBUTING.md" "${TARGET_DIR}/"
cp "${FRAMEWORK_ROOT}/.pre-commit-config.yaml" "${TARGET_DIR}/"

echo "▶ Step 2: Synchronizing technology standards (standards/)..."
mkdir -p "${TARGET_DIR}/standards"
cp -r "${FRAMEWORK_ROOT}/standards/." "${TARGET_DIR}/standards/"

echo "▶ Step 3: Synchronizing AI agent rules (.agents/rules/)..."
mkdir -p "${TARGET_DIR}/.agents/rules"
cp -r "${FRAMEWORK_ROOT}/.agents/rules/." "${TARGET_DIR}/.agents/rules/"

echo "▶ Step 4: Synchronizing quality validation scripts (scripts/)..."
mkdir -p "${TARGET_DIR}/scripts"
cp "${FRAMEWORK_ROOT}/scripts/validate_project.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/validate_i18n.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/validate_privacy.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/sync_i18n.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/security_check.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/validate_n8n.py" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/install_hooks.sh" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/upgrade_project.sh" "${TARGET_DIR}/scripts/"
cp "${FRAMEWORK_ROOT}/scripts/create_new_project.sh" "${TARGET_DIR}/scripts/"
chmod +x "${TARGET_DIR}/scripts/"*.py "${TARGET_DIR}/scripts/"*.sh

echo "▶ Step 5: Synchronizing GitHub Actions CI/CD workflows (.github/workflows/)..."
mkdir -p "${TARGET_DIR}/.github/workflows"
cp -r "${FRAMEWORK_ROOT}/.github/workflows/." "${TARGET_DIR}/.github/workflows/"

# Verify pre-commit hooks
if [[ -d "${TARGET_DIR}/.git" ]]; then
    echo "▶ Step 6: Verifying Git pre-commit hooks in target..."
    (
        cd "${TARGET_DIR}"
        if command -v pre-commit &>/dev/null; then
            pre-commit install --hook-type pre-commit 2>/dev/null || true
        fi
    )
fi

# Run quality check on upgraded target
echo "▶ Step 7: Running validation check in upgraded project..."
(
    cd "${TARGET_DIR}"
    if [[ -f "scripts/validate_project.py" ]]; then
        python3 scripts/validate_project.py || {
            echo "⚠️ Validation in target project reported warnings. Review output above."
        }
    fi
)

echo "================================================================="
echo "✓ Target project successfully upgraded to latest framework standard!"
echo "  Target: ${TARGET_DIR}"
echo "  Preserved: src/, docs/, storage/, .env, config/project-profile.json"
echo "================================================================="
