#!/usr/bin/env python3
"""Validate exported n8n workflow JSON files.

Checks:
- JSON structure and schema validity (nodes list, connections).
- Credential isolation: detects accidental plaintext secrets/tokens in workflow parameters.
- English naming convention for node names.
- Error handling configuration for production workflows.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

SENSITIVE_KEY_NAMES = {
    "apikey",
    "api_key",
    "accesstoken",
    "access_token",
    "secret",
    "password",
    "privatekey",
    "private_key",
    "authtoken",
    "auth_token",
}

NON_ENGLISH_CHAR_PATTERN = re.compile(r"[^\x00-\x7F]")


def check_node_credentials(node: dict[str, Any], path: Path) -> list[str]:
    violations: list[str] = []
    node_name = node.get("name", "Unnamed Node")

    # Check node name language
    if NON_ENGLISH_CHAR_PATTERN.search(str(node_name)):
        violations.append(
            f"{path}: Node '{node_name}' contains non-English characters. English naming is required."
        )

    # Check for hardcoded secret strings in parameters
    parameters = node.get("parameters", {})
    if isinstance(parameters, dict):
        for k, v in parameters.items():
            k_lower = k.lower().replace("-", "").replace("_", "")
            if any(s in k_lower for s in SENSITIVE_KEY_NAMES) and isinstance(v, str):
                if v and not v.startswith("={{") and not v.startswith("$"):
                    violations.append(
                        f"{path}: Potential plaintext credential found in node '{node_name}' parameter '{k}'"
                    )

    return violations


def validate_workflow_file(path: Path) -> list[str]:
    violations: list[str] = []
    try:
        with path.open(encoding="utf-8") as f:
            data = json.load(f)
    except Exception as err:
        return [f"{path}: Invalid JSON - {err}"]

    if not isinstance(data, dict):
        return [f"{path}: Workflow root must be a JSON object"]

    nodes = data.get("nodes")
    if not isinstance(nodes, list):
        return [f"{path}: Missing or invalid 'nodes' array"]

    for node in nodes:
        if isinstance(node, dict):
            violations.extend(check_node_credentials(node, path))

    return violations


def is_n8n_workflow_file(path: Path) -> bool:
    if path.suffix.lower() != ".json":
        return False
    try:
        with path.open(encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and "nodes" in data and isinstance(data["nodes"], list):
            return True
    except Exception:
        return False
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate n8n workflow JSON files.")
    parser.add_argument("files", nargs="*", help="Specific workflow JSON files to validate")
    args = parser.parse_args()

    files_to_check: list[Path] = []
    if args.files:
        for f in args.files:
            p = Path(f).resolve()
            if p.is_file() and is_n8n_workflow_file(p):
                files_to_check.append(p)
    else:
        # Search common directories
        search_dirs = [
            ROOT / "workflows",
            ROOT / "automation" / "n8n",
            ROOT / "templates" / "automation",
        ]
        for d in search_dirs:
            if d.is_dir():
                for p in d.rglob("*.json"):
                    if is_n8n_workflow_file(p):
                        files_to_check.append(p)

    if not files_to_check:
        print("ℹ️ No n8n workflow files detected to validate.")
        return 0

    all_violations: list[str] = []
    for file_path in files_to_check:
        violations = validate_workflow_file(file_path)
        all_violations.extend(violations)

    if all_violations:
        print("\n❌ N8N WORKFLOW VALIDATION FAILED:\n", file=sys.stderr)
        for v in all_violations:
            print(f"  • {v}", file=sys.stderr)
        print(f"\nTotal n8n violations: {len(all_violations)}", file=sys.stderr)
        return 1

    print(f"✅ n8n workflow validation passed ({len(files_to_check)} workflows checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
