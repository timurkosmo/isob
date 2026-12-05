# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Нормализация входящих событий в формат ECS, используемый EventStore.

Поддерживает:
- JSON-события от приложений (поля event, http, url, source, user_agent, ...)
- Строки nginx access (combined log format и JSON)
"""
import re
from datetime import datetime, timezone


def normalize_event(raw, *, organization_id=None, asset_id=None, source_id=None,
                    source_kind=None):
    """Возвращает dict, готовый для EventStore.write_batch.

    `raw` может быть либо dict (JSON от приложения), либо {"line": "...строка nginx..."}.
    """
    if not isinstance(raw, dict):
        return None

    # Предзаполненные служебные поля перебьют переданные в `raw`
    if organization_id is not None:
        raw.setdefault("organization_id", organization_id)
    if asset_id is not None:
        raw.setdefault("asset_id", asset_id)
    if source_id is not None:
        raw.setdefault("source_id", source_id)

    # Если это сырая nginx-строка — попробуем распарсить
    if "line" in raw and isinstance(raw["line"], str):
        parsed = parse_nginx_access(raw["line"])
        if parsed:
            merged = {**raw, **parsed}
            merged.pop("line", None)
            raw = merged

    # Таймстемп
    ts = raw.get("@timestamp") or raw.get("ts")
    if ts is None:
        ts = datetime.now(timezone.utc).isoformat()
    raw["@timestamp"] = ts

    # Обязательные поля для записи в БД
    if not raw.get("organization_id") or not raw.get("source_id"):
        return None

    return raw


# --- nginx combined ---
# log_format combined '$remote_addr - $remote_user [$time_local] '
#                    '"$request" $status $body_bytes_sent '
#                    '"$http_referer" "$http_user_agent"';
_NGINX_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+-\s+(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>[^"\s]+)(?:\s+(?P<proto>HTTP/\S+))?"\s+'
    r'(?P<status>\d+)\s+(?P<bytes>\d+|-)\s+'
    r'"(?P<referrer>[^"]*)"\s+'
    r'"(?P<ua>[^"]*)"'
)
_NGINX_TIME = "%d/%b/%Y:%H:%M:%S %z"


def parse_nginx_access(line):
    m = _NGINX_COMBINED.match(line.strip())
    if not m:
        return None
    d = m.groupdict()

    try:
        ts = datetime.strptime(d["time"], _NGINX_TIME)
        ts_iso = ts.astimezone(timezone.utc).isoformat()
    except Exception:
        ts_iso = datetime.now(timezone.utc).isoformat()

    try:
        status_code = int(d["status"])
    except (TypeError, ValueError):
        status_code = 0

    try:
        body_bytes = int(d["bytes"]) if d["bytes"] != "-" else 0
    except (TypeError, ValueError):
        body_bytes = 0

    # Разделим path и query
    path, _, query = (d["path"] or "/").partition("?")

    return {
        "@timestamp": ts_iso,
        "event": {"kind": "event", "category": "web", "dataset": "nginx.access"},
        "source": {"ip": d["ip"]},
        "http": {
            "request":  {"method": (d["method"] or "").upper()},
            "response": {"status_code": status_code, "bytes": body_bytes},
        },
        "url": {"path": path, "query": query, "full": d["path"]},
        "user_agent": {"original": d["ua"] or ""},
        "user": {"name": d["user"] if d["user"] != "-" else ""},
    }
