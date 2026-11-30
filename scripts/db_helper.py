#!/usr/bin/env python3
"""
CyberPulse SIEM: PostgreSQL CLI Helper & Safe SQL Literal Encoding
Provides unified psql execution for both Docker-internal and host-based runs,
plus base64-wrapped UTF-8 literals to eliminate SQL injection / quoting bugs.
"""

import base64
import os
import subprocess
from config import get_env


def _sync_pgpassword() -> None:
    """Ensure PGPASSWORD is present in process environment when POSTGRES_PASSWORD is set."""
    pw = get_env("POSTGRES_PASSWORD", "")
    if pw and not os.environ.get("PGPASSWORD"):
        os.environ["PGPASSWORD"] = pw


def get_psql_cmd(extra_args=None) -> list[str]:
    """
    Returns the appropriate psql command depending on whether running
    inside Docker (direct TCP to POSTGRES_HOST) or on host (docker compose exec).
    """
    _sync_pgpassword()
    user = get_env("POSTGRES_USER", "siem") or "siem"
    db = get_env("POSTGRES_DB", "cyberpulse") or "cyberpulse"

    if get_env("RUNNING_IN_DOCKER", "").lower() == "true":
        host = get_env("POSTGRES_HOST", "postgres") or "postgres"
        port = get_env("POSTGRES_PORT", "5432") or "5432"
        cmd = ["psql", "-h", host, "-p", port, "-U", user, "-d", db]
    else:
        cmd = ["docker", "compose", "exec", "-T", "postgres", "psql", "-U", user, "-d", db]

    if extra_args:
        cmd.extend(extra_args)
    return cmd


def sql_b64(text: str | None) -> str:
    """
    Safely encode an arbitrary string as a PostgreSQL UTF-8 expression using base64:
      convert_from(decode('<b64>', 'base64'), 'UTF8')
    Immune to single quotes, backslashes, newlines, and SQL injection.
    """
    value = "" if text is None else str(text)
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"convert_from(decode('{encoded}', 'base64'), 'UTF8')"


def run_psql(sql: str, fetch: bool = False, timeout: int | None = None) -> str:
    """Execute a SQL statement via psql and optionally return stripped stdout."""
    args = ["-t", "-A", "-c", sql] if fetch else ["-c", sql]
    cmd = get_psql_cmd(args)
    res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=timeout)
    return res.stdout.strip()
