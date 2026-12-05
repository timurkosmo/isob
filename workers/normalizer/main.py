# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Нормализатор: читает events.raw → events.normalized.

Парсит строки nginx access (combined). Остальные сырые строки оборачивает в raw.
JSON-события от приложений пропускает как есть, проставляя @timestamp и dataset.
"""
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone

try:
    from confluent_kafka import Consumer, Producer, KafkaError
except ImportError:
    print("confluent-kafka не установлен", file=sys.stderr)
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [normalizer] %(levelname)s %(message)s"
)
log = logging.getLogger("normalizer")

BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")
IN_TOPIC  = "events.raw"
OUT_TOPIC = "events.normalized"
GROUP_ID  = "normalizer-v1"

_NGINX_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+-\s+(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>[^"\s]+)(?:\s+(?P<proto>HTTP/\S+))?"\s+'
    r'(?P<status>\d+)\s+(?P<bytes>\d+|-)\s+'
    r'"(?P<referrer>[^"]*)"\s+'
    r'"(?P<ua>[^"]*)"'
)
_NGINX_TIME = "%d/%b/%Y:%H:%M:%S %z"


def parse_nginx(line):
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


def normalize(event):
    """Возвращает нормализованное событие."""
    if not isinstance(event, dict):
        return None

    source_kind = event.get("source_kind", "")

    # Сырая строка: пробуем парсить по типу источника
    if "line" in event and isinstance(event["line"], str):
        line = event.pop("line")
        if source_kind in ("nginx_access", ""):
            parsed = parse_nginx(line)
            if parsed:
                event.update(parsed)
                return event
        # Иначе — сохраняем как raw-событие
        event["raw"] = line
        event.setdefault("event",
                         {"kind": "event", "category": "unknown",
                          "dataset": source_kind or "raw"})
        event.setdefault("@timestamp", datetime.now(timezone.utc).isoformat())
        return event

    # Уже структурированное событие
    event.setdefault("@timestamp", datetime.now(timezone.utc).isoformat())
    if "event" not in event and source_kind:
        event["event"] = {"kind": "event", "dataset": source_kind}
    return event


def main():
    log.info("Starting; bootstrap=%s; in=%s out=%s", BOOTSTRAP, IN_TOPIC, OUT_TOPIC)

    consumer = Consumer({
        "bootstrap.servers": BOOTSTRAP,
        "group.id": GROUP_ID,
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    })
    consumer.subscribe([IN_TOPIC])

    producer = Producer({
        "bootstrap.servers": BOOTSTRAP,
        "enable.idempotence": True,
        "acks": "all",
        "linger.ms": 50,
        "compression.type": "lz4",
    })

    processed = 0
    while True:
        msg = consumer.poll(1.0)
        if msg is None:
            continue
        if msg.error():
            if msg.error().code() == KafkaError._PARTITION_EOF:
                continue
            log.error("consumer error: %s", msg.error())
            continue
        try:
            raw = json.loads(msg.value().decode("utf-8"))
        except Exception as ex:
            log.warning("bad json: %s", ex)
            consumer.commit(msg)
            continue

        norm = normalize(raw)
        if norm is None:
            consumer.commit(msg)
            continue

        try:
            key = str(norm.get("source_id", "")).encode()
            value = json.dumps(norm, default=str, ensure_ascii=False).encode()
            producer.produce(OUT_TOPIC, key=key, value=value)
            producer.poll(0)
        except BufferError:
            producer.flush(5)
            producer.produce(OUT_TOPIC, key=key, value=value)

        consumer.commit(msg)
        processed += 1
        if processed % 500 == 0:
            producer.flush(2)
            log.info("processed=%d", processed)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
