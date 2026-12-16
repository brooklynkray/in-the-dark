#!/usr/bin/env python3
"""
settings.py
-----------

Small, persistent user preferences for In the Dark.

Right now there is exactly one preference: how much explanation to show
beside each guided question - "full" (the friendly default, every option
explained with its trade-off) or "brief" (just the one-line description,
for someone who already knows the options). The choice is remembered
between runs so a returning user is not made to scroll past the full
teaching every time.

It is stored as JSON in the user's config directory, following the XDG
base-directory convention (~/.config/in-the-dark/config.json, or under
$XDG_CONFIG_HOME when that is set).

Design notes, since this is a portfolio project:
  - Nothing here is security-sensitive, but a preferences file must
    never be able to crash the tool. So a missing, unreadable or
    malformed file is never an error - it simply means "use the
    default". Reads and writes catch OSError/ValueError and degrade
    gracefully rather than raising.
  - The file is plain data we wrote ourselves, but it is still read
    defensively (type-checked after parsing), on the principle that
    anything coming off disk is input.
"""

import json
import os
from pathlib import Path

DETAIL_FULL = "full"
DETAIL_BRIEF = "brief"
_VALID_DETAIL = (DETAIL_FULL, DETAIL_BRIEF)


def _config_dir() -> Path:
    """The directory the config file lives in (not created here)."""
    base = os.environ.get("XDG_CONFIG_HOME")
    if base:
        return Path(base) / "in-the-dark"
    return Path.home() / ".config" / "in-the-dark"


def _config_path() -> Path:
    return _config_dir() / "config.json"


def load() -> dict:
    """
    Return the stored settings as a dict, or an empty dict if there is
    nothing readable to load. Never raises: a missing or corrupt file
    just means "no preferences yet".
    """
    try:
        text = _config_path().read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, ValueError):
        return {}

    # Anything off disk is input: only trust it if it is the shape we
    # expect, otherwise fall back to "no preferences".
    return data if isinstance(data, dict) else {}


def get_detail_level() -> str:
    """
    Return the stored detail level, or DETAIL_FULL if none is stored or
    the stored value is not one we recognise.
    """
    level = load().get("detail_level")
    return level if level in _VALID_DETAIL else DETAIL_FULL


def set_detail_level(level: str) -> bool:
    """
    Persist the detail level. Returns True on success, False if the file
    could not be written (a read-only home, say) - the caller reports
    that, since a failed save must not stop the tool.
    """
    if level not in _VALID_DETAIL:
        raise ValueError(f"unknown detail level: {level!r}")

    data = load()
    data["detail_level"] = level

    try:
        path = _config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return True
    except OSError:
        return False
