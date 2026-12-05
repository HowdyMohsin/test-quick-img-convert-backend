"""History retention (owner order 2026-12-05 04:29): an ADMIN SETTING,
not a hardcoded value.

- Setting key: ``history_retention_days`` (integer days, range 1-90).
- CODE DEFAULT: 1 day when the setting is unset, unreadable or out of
  range. The number 7 (the live value) is NEVER in the code — it is set
  manually in the database / admin panel.
- The purge worker (``purge_expired``) and the history window both use
  this setting (converted to hours for the purge).

The legacy ``retention_hours`` setting / ``RETENTION_HOURS`` env var
are left in place for the admin Limits page but no longer drive
retention: the days setting is the single source of truth.
"""
from __future__ import annotations

import json

HISTORY_RETENTION_KEY = "history_retention_days"
HISTORY_RETENTION_DEFAULT_DAYS = 1
HISTORY_RETENTION_MIN_DAYS = 1
HISTORY_RETENTION_MAX_DAYS = 90


def retention_days_from_value(value) -> int:
    """Coerce a stored setting value to valid days, else the default.

    Accepts ints, int-like strings, and JSON-encoded ints; anything
    else (None, unreadable, out of range 1-90) yields the code
    default of 1 day. Never raises.
    """
    try:
        if value is None:
            return HISTORY_RETENTION_DEFAULT_DAYS
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return HISTORY_RETENTION_DEFAULT_DAYS
            try:
                value = json.loads(value)
            except (ValueError, TypeError):
                value = int(value)
        days = int(value)
    except (TypeError, ValueError):
        return HISTORY_RETENTION_DEFAULT_DAYS
    if HISTORY_RETENTION_MIN_DAYS <= days <= HISTORY_RETENTION_MAX_DAYS:
        return days
    return HISTORY_RETENTION_DEFAULT_DAYS


async def get_history_retention_days(db) -> int:
    """Effective retention days from the async DB session (default 1)."""
    try:
        from .models import SiteSetting

        row = await db.get(SiteSetting, HISTORY_RETENTION_KEY)
        return retention_days_from_value(row.value if row is not None else None)
    except Exception:  # noqa: BLE001 - unreadable setting means default
        return HISTORY_RETENTION_DEFAULT_DAYS


def get_history_retention_days_sync(engine) -> int:
    """Effective retention days from a sync SQLAlchemy engine (worker).

    Used by the purge worker, which has only the sync DbStore engine.
    Never raises: any failure yields the code default of 1 day.
    """
    try:
        from sqlalchemy import text

        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT value FROM site_settings WHERE key = :key"),
                {"key": HISTORY_RETENTION_KEY},
            ).first()
        if row is None:
            return HISTORY_RETENTION_DEFAULT_DAYS
        return retention_days_from_value(row[0])
    except Exception:  # noqa: BLE001 - unreadable setting means default
        return HISTORY_RETENTION_DEFAULT_DAYS
