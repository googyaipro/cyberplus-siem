#!/usr/bin/env python3
"""Master Project Quality Orchestrator.

Reads config/project-profile.json to determine active profiles and executes:
- Localization validation (scripts/validate_i18n.py)
- Security checks (scripts/security_check.py)
- Automation validation (scripts/validate_n8n.py)
- Python syntax checks (py_compile)
- Technology profile sanity checks
"""

from __future__ import annotations

import argparse
import json
import py_compile
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONFIG_FILE = ROOT / "config" / "project-profile.json"


def load_profile() -> dict[str, Any]:
    if not CONFIG_FILE.is_file():
        # Fallback default configuration
        return {
            "project": "default",
            "profiles": ["python", "typescript", "docker", "n8n", "supabase"],
            "localization": {"enabled": True},
            "quality": {"pre_commit": True, "security_checks": True},
        }
    with CONFIG_FILE.open(encoding="utf-8") as f:
        return json.load(f)


def run_command(command: list[str], description: str) -> bool:
    print(f"▶️  Running {description}...")
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode != 0:
        print(f"❌ {description} failed with exit code {result.returncode}", file=sys.stderr)
        return False
    print(f"✅ {description} passed.")
    return True


def check_python_syntax() -> list[str]:
    errors: list[str] = []
    for py_file in ROOT.rglob("*.py"):
        # Ignore virtualenvs and caches
        if any(p in py_file.parts for p in [".venv", "venv", ".git", "__pycache__"]):
            continue
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as err:
            errors.append(f"Syntax error in {py_file}: {err}")
    return errors


def validate_project() -> bool:
    profile = load_profile()
    active_profiles = profile.get("profiles", [])
    quality = profile.get("quality", {})
    localization = profile.get("localization", {})
    privacy = profile.get("privacy", {})

    print(f"🔍 Validating project '{profile.get('project')}'")
    print(f"   Active profiles: {', '.join(active_profiles)}\n")

    overall_success = True

    # 1. Localization check
    if localization.get("enabled", True):
        i18n_script = ROOT / "scripts" / "validate_i18n.py"
        if i18n_script.is_file():
            if not run_command([sys.executable, str(i18n_script)], "i18n consistency check"):
                overall_success = False

    # 2. Security scanner
    if quality.get("security_checks", True):
        security_script = ROOT / "scripts" / "security_check.py"
        if security_script.is_file():
            if not run_command([sys.executable, str(security_script)], "Security & secret scan"):
                overall_success = False

    # 3. Privacy & Data Compliance check
    privacy_script = ROOT / "scripts" / "validate_privacy.py"
    if privacy.get("enabled", (ROOT / "config" / "privacy-policy.json").is_file()):
        if privacy_script.is_file():
            if not run_command(
                [sys.executable, str(privacy_script)],
                "Privacy & data compliance check",
            ):
                overall_success = False

    # 3. Python profile checks
    if "python" in active_profiles:
        print("▶️  Checking Python syntax across codebase...")
        py_errors = check_python_syntax()
        if py_errors:
            for err in py_errors:
                print(f"  • {err}", file=sys.stderr)
            overall_success = False
        else:
            print("✅ Python syntax check passed.")

    # 4. n8n profile checks
    if "n8n" in active_profiles:
        n8n_script = ROOT / "scripts" / "validate_n8n.py"
        if n8n_script.is_file():
            if not run_command([sys.executable, str(n8n_script)], "n8n workflow validation"):
                overall_success = False

    # 5. Supabase profile checks
    if "supabase" in active_profiles:
        security_script = ROOT / "scripts" / "security_check.py"
        if security_script.is_file():
            if not run_command(
                [sys.executable, str(security_script), "--sql"],
                "Supabase SQL migration RLS check",
            ):
                overall_success = False

    return overall_success


def main() -> int:
    parser = argparse.ArgumentParser(description="Master project quality validator.")
    parser.parse_args()

    success = validate_project()
    print("\n" + ("=" * 50))
    if success:
        print("🎉 ALL QUALITY GATES PASSED")
        return 0
    else:
        print("❌ ONE OR MORE QUALITY GATES FAILED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
