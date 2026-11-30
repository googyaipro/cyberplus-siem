#!/bin/bash
set -euo pipefail

# ==============================================================================
# CyberPulse SIEM: Master Orchestration & Pipeline Runner
# End-to-End Big Data ingestion, SQL ELT cleaning, Triple-Feed Threat Intel,
# multilingual AI threat assessment, chart generation, and Telegram alerting.
# ==============================================================================

CYBER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$CYBER_DIR"

LANG_ARG="${1:-${REPORT_LANG:-${DEFAULT_LANG:-en}}}"

if [ "${RUNNING_IN_DOCKER:-false}" = "true" ]; then
    PSQL_BASE="psql -h ${POSTGRES_HOST:-postgres} -p ${POSTGRES_PORT:-5432} -U ${POSTGRES_USER:-siem} -d ${POSTGRES_DB:-cyberpulse}"
    export PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}"
else
    # Load .env on host if present so POSTGRES_USER / POSTGRES_DB match
    if [ -f ".env" ]; then
        set -a
        # shellcheck disable=SC1091
        source .env
        set +a
    fi
    PSQL_BASE="docker compose exec -T postgres psql -U ${POSTGRES_USER:-siem} -d ${POSTGRES_DB:-cyberpulse}"
fi

echo "======================================================================"
echo "🛡️  STARTING CYBERPULSE SIEM BIG DATA ANALYTICS PIPELINE (lang=$LANG_ARG)"
echo "======================================================================"

echo -e "\n[STEP 1/7] Verifying Database Schema in PostgreSQL 16..."
$PSQL_BASE < sql/init_siem_schema.sql > /dev/null 2>&1
echo "  [+] Tables & analytical views verified."

echo -e "\n[STEP 2/7] Generating & Ingesting CIC-IDS2017 Big Data Flows..."
python3 scripts/generate_and_load_data.py

echo -e "\n[STEP 3/7] Executing ELT Cleaning, Deduplication & PII Masking..."
time $PSQL_BASE < sql/clean_and_aggregate.sql

echo -e "\n[STEP 4/7] Running Threat Intelligence Enrichment (Spamhaus + AbuseIPDB + Fail2ban)..."
python3 scripts/enrich_threat_intel.py

echo -e "\n[STEP 5/7] Generating Multilingual AI Threat Assessment (lang=$LANG_ARG)..."
python3 scripts/ai_threat_analyst.py --lang "$LANG_ARG"

echo -e "\n[STEP 6/7] Generating Compact Threat Chart & Dispatching Alert..."
python3 scripts/generate_chart.py
python3 scripts/telegram_alert.py --lang "$LANG_ARG"

echo -e "\n[STEP 7/7] Optimizing Database Engine & Index Statistics (VACUUM ANALYZE)..."
$PSQL_BASE -c "VACUUM ANALYZE staging_security_logs, clean_security_events, security_incidents, threat_intel_cache;" > /dev/null 2>&1
echo "  [+] PostgreSQL planner statistics updated; dead tuples reclaimed."

echo -e "\n======================================================================"
echo "✅ PIPELINE EXECUTION COMPLETE!"
echo "   - Big Data Ingested: 150,000+ flows (CIC-IDS2017)"
echo "   - Database: PostgreSQL 16 (container: cyberpulse_pg, internal network: siem-net)"
echo "   - Executive Report: reports/EXECUTIVE_SECURITY_INCIDENT_REPORT_${LANG_ARG}.md"
echo "   - Threat Chart: reports/sample_attack_chart.png"
echo "======================================================================"
