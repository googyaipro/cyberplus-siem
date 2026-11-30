#!/usr/bin/env python3
"""
CyberPulse SIEM: Shared Environment Configuration Loader
Reads variables from project .env once, with process environment variables taking precedence.
"""

import os
from pathlib import Path
from functools import lru_cache

BASE_DIR = Path(__file__).resolve().parent.parent


@lru_cache(maxsize=1)
def load_env() -> dict[str, str]:
    """Load configuration from .env file and merge with os.environ (os.environ wins)."""
    env_vars: dict[str, str] = {}
    env_path = BASE_DIR / ".env"
    if env_path.exists():
        with open(env_path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                val = v.split("#", 1)[0].strip()
                if len(val) >= 2 and (
                    (val[0] == '"' and val[-1] == '"')
                    or (val[0] == "'" and val[-1] == "'")
                ):
                    val = val[1:-1]
                env_vars[k.strip()] = val

    for k, v in os.environ.items():
        if v is not None and v != "":
            env_vars[k] = v
    return env_vars


def get_env(key: str, default: str = "") -> str:
    """Get configuration value from environment or .env."""
    val = os.getenv(key)
    if val is not None and val != "":
        return val.strip()
    return load_env().get(key, default).strip()


def is_flag_enabled(key: str, default: bool = True) -> bool:
    """Parse boolean feature flag from environment or .env."""
    val = get_env(key, "")
    if not val:
        return default
    return val.lower() not in ("false", "0", "no", "disabled", "off")
