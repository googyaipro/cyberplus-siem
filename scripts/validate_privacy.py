#!/usr/bin/env python3
"""Validate Privacy by Design policy and scan code for raw PII logging leaks.

Verifies:
1. Consistency of config/privacy-policy.json against active jurisdictions
   (EU_GDPR, UK_GDPR, US_CCPA, UAE_PDPL, KSA_PDPL, RU_152FZ, CH_FADP, BR_LGPD).
2. Strictest-intersection enforcement for consentModel, Global Privacy Control,
   dataResidency, PII redaction before AI, DSAR SLAs, and retentionDays.
3. Absence of direct raw PII variable logging in source code.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

VALID_JURISDICTIONS = {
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

OPT_IN_JURISDICTIONS = {
    "EU_GDPR",
    "UK_GDPR",
    "UAE_PDPL",
    "KSA_PDPL",
    "RU_152FZ",
    "BR_LGPD",
}

DSAR_MAX_DAYS_BY_JURISDICTION = {
    "RU_152FZ": 10,
    "BR_LGPD": 15,
    "EU_GDPR": 30,
    "UK_GDPR": 30,
    "UAE_PDPL": 30,
    "KSA_PDPL": 30,
    "CH_FADP": 30,
    "US_CCPA": 45,
}

IGNORE_DIRS = {
    ".git",
    ".idea",
    ".vscode",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".venv",
    "venv",
    "tests",
}

CODE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx"}

RAW_PII_LOG_PATTERN = re.compile(
    r"\b(?:logger\.(?:debug|info|warning|error|critical|exception)|logging\.(?:debug|info|warning|error|critical|exception)|console\.(?:log|info|warn|error))\s*\([^\n]*\b(?:user_email|raw_email|phone_number|passport_number|ssn|credit_card|card_number|bank_account)\b",
    re.IGNORECASE,
)

SELF_PATH = Path(__file__).resolve()


def validate_policy(policy_path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data: Any = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        return [f"Failed to read {policy_path}: {err}"]

    if not isinstance(data, dict):
        return [f"Privacy policy root in {policy_path} must be a JSON object."]

    jurisdictions = data.get("jurisdictions")
    if not isinstance(jurisdictions, list) or not jurisdictions:
        errors.append("'jurisdictions' must be a non-empty list of supported jurisdiction codes.")
        return errors

    invalid_codes = [j for j in jurisdictions if j not in VALID_JURISDICTIONS]
    if invalid_codes:
        errors.append(
            f"Unknown jurisdiction code(s) {invalid_codes}. Supported: {sorted(VALID_JURISDICTIONS)}"
        )
        return errors

    if "NONE" in jurisdictions and len(jurisdictions) > 1:
        errors.append("'NONE' cannot be combined with active regulatory jurisdictions.")

    active = [j for j in jurisdictions if j != "NONE"]
    if not active:
        return errors

    # 1. Consent model strictest intersection
    consent_model = data.get("consentModel")
    if consent_model not in ("opt-in", "opt-out"):
        errors.append("'consentModel' must be 'opt-in' or 'opt-out'.")
    elif any(j in OPT_IN_JURISDICTIONS for j in active) and consent_model != "opt-in":
        requiring = [j for j in active if j in OPT_IN_JURISDICTIONS]
        errors.append(
            f"Active jurisdictions {requiring} mandate strict 'opt-in' consentModel (found '{consent_model}')."
        )

    # 2. CCPA / CPRA Global Privacy Control
    if "US_CCPA" in active and data.get("honorsGlobalPrivacyControl") is not True:
        errors.append("US_CCPA requires 'honorsGlobalPrivacyControl' to be true (Sec-GPC: 1).")

    # 3. RU 152-FZ localization and AI redaction
    if "RU_152FZ" in active:
        residency = data.get("dataResidency")
        if residency not in ("RU", "MULTI_WITH_RU"):
            errors.append(
                f"RU_152FZ requires 'dataResidency' to be 'RU' or 'MULTI_WITH_RU' (found '{residency}')."
            )
        if data.get("piiRedactionBeforeAI") is not True:
            errors.append("RU_152FZ requires 'piiRedactionBeforeAI' to be true.")

    # 4. KSA PDPL cross-border AI redaction
    if "KSA_PDPL" in active and data.get("piiRedactionBeforeAI") is not True:
        errors.append("KSA_PDPL requires 'piiRedactionBeforeAI' to be true.")

    # 5. DSAR requirements & SLA
    if data.get("dsarEndpointsRequired") is not True:
        errors.append("Regulated jurisdictions require 'dsarEndpointsRequired' to be true.")

    max_allowed_sla = min(DSAR_MAX_DAYS_BY_JURISDICTION[j] for j in active)
    dsar_days = data.get("dsarResponseMaxDays")
    if not isinstance(dsar_days, int) or isinstance(dsar_days, bool) or dsar_days <= 0:
        errors.append("'dsarResponseMaxDays' must be a positive integer.")
    elif dsar_days > max_allowed_sla:
        errors.append(
            f"'dsarResponseMaxDays' ({dsar_days}) exceeds strictest active SLA ({max_allowed_sla} days)."
        )

    # 6. Retention TTL schedule
    retention = data.get("retentionDays")
    if not isinstance(retention, dict):
        errors.append("'retentionDays' must be an object with chatHistory, auditLogs, softDeleteGracePeriod.")
    else:
        for key in ("chatHistory", "auditLogs", "softDeleteGracePeriod"):
            val = retention.get(key)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                errors.append(f"'retentionDays.{key}' must be a positive integer.")

    return errors


def is_ignored(path: Path) -> bool:
    if path.resolve() == SELF_PATH:
        return True
    if path.name.startswith("test_"):
        return True
    return any(part in IGNORE_DIRS for part in path.parts)


def scan_pii_logs(root_dir: Path) -> list[str]:
    violations: list[str] = []
    for path in root_dir.rglob("*"):
        if not path.is_file() or is_ignored(path):
            continue
        if path.suffix.lower() not in CODE_EXTENSIONS:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            lower = line.lower()
            if any(marker in lower for marker in ("privacy-ignore", "redact", "mask", "hash")):
                continue
            if RAW_PII_LOG_PATTERN.search(line):
                violations.append(
                    f"Potential raw PII logging in {path}:{idx} (mask/redact PII or add '# privacy-ignore')"
                )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate privacy policy and scan for PII logging leaks.")
    parser.add_argument(
        "--policy-file",
        type=Path,
        default=None,
        help="Optional path to privacy-policy.json",
    )
    parser.add_argument(
        "--require-policy",
        action="store_true",
        help="Fail if config/privacy-policy.json does not exist",
    )
    args = parser.parse_args()

    policy_path = args.policy_file or (ROOT / "config" / "privacy-policy.json")
    violations: list[str] = []

    if policy_path.is_file():
        violations.extend(validate_policy(policy_path))
    elif args.require_policy:
        violations.append(f"Required privacy policy file not found: {policy_path}")
    else:
        print(f"ℹ️  No privacy policy found at {policy_path}; skipping policy rule checks.")

    violations.extend(scan_pii_logs(ROOT))

    if violations:
        print("\n❌ PRIVACY COMPLIANCE FAILED\n", file=sys.stderr)
        for item in violations:
            print(f"  • ERROR: {item}", file=sys.stderr)
        print(f"\nTotal privacy violations: {len(violations)}", file=sys.stderr)
        return 1

    print("✅ Privacy compliance check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
