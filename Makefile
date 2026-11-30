.PHONY: help up down restart run logs test clean ps status

SHELL := /bin/bash

help:
	@echo "======================================================================"
	@echo "🛡️  CyberPulse SIEM: Standalone 2-Container VPS Demo"
	@echo "======================================================================"
	@echo "Available commands:"
	@echo "  make up        - Build and start PostgreSQL + Telegram Bot containers"
	@echo "  make down      - Stop all containers"
	@echo "  make restart   - Restart soc_admin_bot container"
	@echo "  make run       - Execute end-to-end SIEM pipeline (Ingestion -> AI -> Alert)"
	@echo "  make logs      - Follow live logs of soc_admin_bot"
	@echo "  make status    - Check Docker containers and PostgreSQL tables"
	@echo "  make test      - Run automated syntax, unit tests, and compose checks"
	@echo "  make clean     - Clear python cache files"
	@echo "======================================================================"

run:
	@docker compose exec -T soc_admin_bot ./scripts/run_full_siem_pipeline.sh

up:
	@docker compose up -d --build

down:
	@docker compose down

restart:
	@docker compose restart soc_admin_bot

logs:
	@docker compose logs -f soc_admin_bot

ps: status
status:
	@docker compose ps
	@echo -e "\n[*] Checking PostgreSQL tables:"
	@docker compose exec -T postgres psql -U $${POSTGRES_USER:-siem} -d $${POSTGRES_DB:-cyberpulse} -c "\dt"

test:
	@echo "[*] Checking Python syntax..."
	@python3 -m compileall -q scripts/ tests/
	@echo "[*] Running unit tests..."
	@python3 -m unittest discover -s tests -v
	@echo "[*] Verifying pfSense collector parser..."
	@python3 scripts/pfsense_collector.py --test > /dev/null
	@echo "[*] Checking Bash scripts syntax..."
	@bash -n scripts/run_full_siem_pipeline.sh
	@bash -n scripts/start_admin_bot.sh
	@echo "[*] Checking Docker Compose configuration..."
	@docker compose config --quiet
	@echo "[*] Running universal-ai-development quality gates..."
	@python3 scripts/validate_project.py
	@echo "[+] All pre-flight tests passed successfully!"

clean:
	@find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	@find . -type f -name "*.pyc" -delete 2>/dev/null || true
	@echo "[+] Cleaned python cache files."
