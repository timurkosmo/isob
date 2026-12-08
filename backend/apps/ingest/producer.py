# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Отправка событий в Kafka. Если Kafka недоступна — fallback: нормализация + БД."""
import json
import logging
import os
import threading

log = logging.getLogger("isob.ingest")

_producer = None
_producer_lock = threading.Lock()
_producer_failed = False


def _get_producer():
    global _producer, _producer_failed
    if _producer_failed:
        return None
    if _producer is not None:
        return _producer
    with _producer_lock:
        if _producer is not None:
            return _producer
        try:
            from confluent_kafka import Producer
            _producer = Producer({
                "bootstrap.servers": os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092"),
                "enable.idempotence": True,
                "acks": "all",
                "compression.type": "lz4",
                "linger.ms": 50,
            })
            log.info("Kafka producer initialized")
            return _producer
        except Exception as ex:
            log.warning("Kafka producer init failed: %s. Fallback to DB", ex)
            _producer_failed = True
            return None


def produce_events(topic, events, wait=True):
    """Шлём список event-dict в Kafka. Возвращаем (sent, errors)."""
    prod = _get_producer()
    if prod is None:
        _write_to_db_fallback(events)
        return 0, 0

    errors = 0

    def _cb(err, msg):
        nonlocal errors
        if err is not None:
            errors += 1
            log.warning("Kafka delivery failed: %s", err)

    for ev in events:
        try:
            key = str(ev.get("source_id", "")).encode()
            value = json.dumps(ev, default=str, ensure_ascii=False).encode()
            prod.produce(topic, key=key, value=value, callback=_cb)
        except BufferError:
            prod.poll(0.5)
            prod.produce(topic, key=key, value=value, callback=_cb)

    if not wait:
        prod.poll(0)
        return len(events), errors
    remaining = prod.flush(timeout=5)
    if remaining > 0:
        log.warning("Kafka flush: %d messages remaining", remaining)
    return len(events) - remaining - errors, errors


def _write_to_db_fallback(events):
    """Kafka недоступна — нормализуем и пишем сразу в raw_events."""
    from apps.events.store import EventStore
    from .normalize import normalize_event
    normalized = []
    for raw in events:
        try:
            norm = normalize_event(raw)
            if norm:
                normalized.append(norm)
        except Exception as ex:
            log.warning("fallback normalize error: %s", ex)
    if normalized:
        EventStore().write_batch(normalized)
        log.info("Fallback: wrote %d events to DB", len(normalized))
