#!/bin/bash
# ==============================================================================
# CyberPulse SIEM: Background Admin Bot Daemon Launcher
# ==============================================================================

CYBER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$CYBER_DIR"

echo "[*] Restarting SOC Admin Bot Daemon..."
pkill -f "scripts/soc_admin_bot.py" 2>/dev/null || true
sleep 1

nohup python3 scripts/soc_admin_bot.py > /tmp/soc_admin_bot.log 2>&1 &
PID=$!

echo "[+] CyberPulse SIEM Admin Console Bot running in background (PID: $PID)."
echo "[+] Logs available at: /tmp/soc_admin_bot.log"
