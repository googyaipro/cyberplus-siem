#!/usr/bin/bash
# ==============================================================================
# Universal AI Development Framework - Hook Installer & Bootstrapper
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${PROJECT_ROOT}"

echo "================================================================="
echo "  Universal AI Development Framework - Setup & Hooks Activation  "
echo "================================================================="

# 1. Initialize Git repository if not present
if [ ! -d ".git" ]; then
    echo "▶ Initializing Git repository on default branch 'main'..."
    git init -b main
    echo "✓ Git repository initialized."
else
    echo "✓ Git repository already initialized."
fi

# 2. Check for pre-commit installation
if ! command -v pre-commit &> /dev/null; then
    echo "⚠ 'pre-commit' command not found."
    if command -v pipx &> /dev/null; then
        echo "▶ Installing pre-commit via pipx..."
        pipx install pre-commit
        export PATH="${HOME}/.local/bin:${PATH}"
    else
        echo "▶ Installing pre-commit via pip..."
        pip install --user pre-commit
        export PATH="${HOME}/.local/bin:${PATH}"
    fi
fi

echo "✓ pre-commit detected at: $(command -v pre-commit)"

# 3. Install Git Pre-Commit Hooks
echo "▶ Installing Git pre-commit hooks..."
pre-commit install --hook-type pre-commit
pre-commit install --hook-type commit-msg 2>/dev/null || true

# 4. Make scripts executable
chmod +x scripts/*.py scripts/*.sh 2>/dev/null || true

# 5. Run initial project validation
echo "▶ Running initial validation suite..."
python3 scripts/validate_project.py

echo ""
echo "================================================================="
echo "✓ System initialized successfully!"
echo "All commits in this repository will now be automatically guarded."
echo "================================================================="
