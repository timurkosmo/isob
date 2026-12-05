# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Разбор параметров временного диапазона из request.GET.

Поддерживает:
    - range=15m|1h|6h|24h|7d|30d|custom
    - from_ms, to_ms (unix millis) — для custom
    - refresh — секунды автообновления
"""
from datetime import datetime, timedelta, timezone as dt_tz
from django.utils import timezone


RANGE_MINUTES = {
    "15m": 15,
    "1h":  60,
    "6h":  360,
    "24h": 1440,
    "7d":  10080,
    "30d": 43200,
}

DEFAULT_RANGE = "24h"


def parse(request, default=DEFAULT_RANGE):
    """Возвращает dict {since, until, range, from_ms, to_ms, refresh}."""
    preset = request.GET.get("range", "") or default
    now = timezone.now()

    from_ms = request.GET.get("from_ms", "").strip()
    to_ms = request.GET.get("to_ms", "").strip()

    try:
        refresh = int(request.GET.get("refresh", "0") or 0)
    except (ValueError, TypeError):
        refresh = 0
    if refresh < 0 or refresh > 86400:
        refresh = 0

    if preset == "custom" and from_ms and to_ms:
        try:
            fms = int(from_ms)
            tms = int(to_ms)
            if fms < tms:
                since = datetime.fromtimestamp(fms / 1000, tz=dt_tz.utc)
                until = datetime.fromtimestamp(tms / 1000, tz=dt_tz.utc)
                return {
                    "since":   since,
                    "until":   until,
                    "range":   "custom",
                    "from_ms": fms,
                    "to_ms":   tms,
                    "refresh": refresh,
                }
        except (ValueError, TypeError):
            pass

    minutes = RANGE_MINUTES.get(preset, RANGE_MINUTES[default])
    since = now - timedelta(minutes=minutes)
    return {
        "since":   since,
        "until":   now,
        "range":   preset if preset in RANGE_MINUTES else default,
        "from_ms": int(since.timestamp() * 1000),
        "to_ms":   int(now.timestamp() * 1000),
        "refresh": refresh,
    }
