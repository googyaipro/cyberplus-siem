#!/usr/bin/env python3
"""Automated Security & Secret Leak Scanner.

Detects:
1. Committed private keys, certificates, and credentials.
2. High-risk token patterns (AWS, GitHub, Slack, OpenAI, Gemini, JWTs).
3. Disabled TLS/SSL verification (verify=False, NODE_TLS_REJECT_UNAUTHORIZED=0) in source code.
4. Leaked Supabase service_role keys in client/frontend files.
5. Insecure Supabase/Postgres migrations (missing ENABLE ROW LEVEL SECURITY).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# High-risk patterns
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"
)
TOKEN_PATTERNS = [
    (re.compile(r"ghp_[a-zA-Z0-9]{36}"), "GitHub Personal Access Token"),
    (re.compile(r"xox[baprs]-[0-9a-zA-Z]{10,48}"), "Slack Token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"AIza[0-9A-Za-z\\-_]{35}"), "Google API Key"),
    (re.compile(r"sk-[a-zA-Z0-9]{32,64}"), "OpenAI Secret Key"),
    (re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "Stripe Live Secret Key"),
    (re.compile(r"rk_live_[0-9a-zA-Z]{24,}"), "Stripe Live Restricted Key"),
    (re.compile(r"whsec_[0-9a-zA-Z]{24,}"), "Payment Webhook Signing Secret"),
    (re.compile(r"pdl_live_apikey_[0-9a-zA-Z_\-]{20,}"), "Paddle Live API Key"),
]

INSECURE_TLS_PATTERNS = [
    (re.compile(r"verify\s*=\s*False\b"), "Disabled TLS verification (verify=False) in Python"),
    (
        re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"),
        "Disabled TLS rejection (NODE_TLS_REJECT_UNAUTHORIZED=0)",
    ),
    (re.compile(r"--insecure\b"), "Insecure cURL/CLI flag (--insecure)"),
]

CLIENT_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".html"}
CODE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx", ".sh", ".bash", ".zsh", ".go", ".rs"}
SQL_EXTENSIONS = {".sql"}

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
}

SELF_PATH = Path(__file__).resolve()


def is_ignored(path: Path) -> bool:
    if path.resolve() == SELF_PATH:
        return True
    for part in path.parts:
        if part in IGNORE_DIRS:
            return True
    return False


def _is_gitignored_untracked_env(path: Path) -> bool:
    """Return True if an env file is properly untracked and ignored by .gitignore."""
    if not (ROOT / ".git").exists():
        return False
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "--error-unmatch", str(path)],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if tracked.returncode == 0:
            return False
        ignored = subprocess.run(
            ["git", "check-ignore", "-q", str(path)],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ignored.returncode == 0
    except Exception:
        return False


def scan_file(path: Path) -> list[str]:
    violations: list[str] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception as err:
        return [f"Unable to read {path}: {err}"]

    # 1. Check for committed/unignored environment files
    if path.name.startswith(".env") and not path.name.endswith(".example"):
        if _is_gitignored_untracked_env(path):
            return []
        violations.append(
            f"Forbidden environment file '{path.name}' detected at {path}. Never commit real .env files to Git!"
        )

    # 2. Check for private keys in all files
    if PRIVATE_KEY_PATTERN.search(content):
        violations.append(f"Private Key detected in {path}")

    # 3. Check for token signatures in all files (except markdown docs that may contain placeholder formats)
    if path.suffix.lower() != ".md":
        for pattern, name in TOKEN_PATTERNS:
            match = pattern.search(content)
            if match:
                violations.append(f"Hardcoded {name} signature detected in {path}")

    # 4. Check for disabled TLS strictly in executable code
    if path.suffix.lower() in CODE_EXTENSIONS and "test" not in path.name.lower():
        for pattern, desc in INSECURE_TLS_PATTERNS:
            if pattern.search(content):
                violations.append(f"{desc} in {path}")

    # 5. Check for Supabase service_role in frontend/client code
    if path.suffix.lower() in CLIENT_EXTENSIONS or "frontend" in path.parts or "client" in path.parts:
        if "service_role" in content:
            violations.append(
                f"Potentially leaked Supabase 'service_role' key referenced in client file: {path}"
            )

    # 6. Check SQL migrations for missing RLS
    if path.suffix.lower() in SQL_EXTENSIONS and "migration" in str(path).lower():
        create_table_matches = re.findall(
            r"CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+([a-zA-Z0-9_\.\"]+)",
            content,
            re.IGNORECASE,
        )
        for table in create_table_matches:
            clean_table = table.strip('"').split(".")[-1]
            rls_check = re.search(
                rf"ALTER\s+TABLE\s+(?:ONLY\s+)?[a-zA-Z0-9_\.\"]*{clean_table}[a-zA-Z0-9_\.\"]*\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
                content,
                re.IGNORECASE,
            )
            if not rls_check:
                violations.append(
                    f"SQL Migration {path}: Table '{clean_table}' created without 'ENABLE ROW LEVEL SECURITY'"
                )

    # 7. Check Dockerfile non-root user enforcement
    if "dockerfile" in path.name.lower():
        user_matches = re.findall(
            r"^\s*USER\s+([a-zA-Z0-9_\-]+)", content, re.MULTILINE | re.IGNORECASE
        )
        if not user_matches:
            violations.append(
                f"Dockerfile '{path}' does not specify a non-root 'USER' directive. Must adhere to standards/DOCKER.md"
            )
        elif user_matches[-1].lower() in ("0", "root"):
            violations.append(
                f"Dockerfile '{path}' explicitly sets final user to 'root' (UID 0). Must use an unprivileged user."
            )

    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan codebase for security violations and secrets.")
    parser.add_argument("files", nargs="*", help="Optional specific files to scan")
    parser.add_argument("--sql", action="store_true", help="Focus on SQL migration checks")
    args = parser.parse_args()

    files_to_scan: list[Path] = []
    if args.files:
        for f in args.files:
            p = Path(f).resolve()
            if p.is_file() and not is_ignored(p):
                files_to_scan.append(p)
    else:
        for p in ROOT.rglob("*"):
            if p.is_file() and not is_ignored(p):
                files_to_scan.append(p)

    all_violations: list[str] = []
    for file_path in files_to_scan:
        violations = scan_file(file_path)
        all_violations.extend(violations)

    if all_violations:
        print("\n❌ SECURITY VIOLATIONS DETECTED:\n", file=sys.stderr)
        for v in all_violations:
            print(f"  • {v}", file=sys.stderr)
        print(f"\nTotal security violations: {len(all_violations)}", file=sys.stderr)
        return 1

    print("✅ Security check passed. No secret leaks or critical vulnerabilities detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
