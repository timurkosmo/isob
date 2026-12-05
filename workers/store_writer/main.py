# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""store_writer: пишет нормализованные события в PostgreSQL.raw_events батчами."""
import json
import logging
import os
import sys
import time

try:
    from confluent_kafka import Consumer, KafkaError
    import psycopg2
    import psycopg2.extras
except ImportError:
    print("Нужны confluent-kafka и psycopg2-binary", file=sys.stderr)
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [store_writer] %(levelname)s %(message)s"
)
log = logging.getLogger("store_writer")

BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")
IN_TOPIC  = "events.normalized"
GROUP_ID  = "store-writer-v1"
BATCH_SIZE = 200

RECONNECT_ON_ERROR = True

FLUSH_INTERVAL_SEC = 2.0

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgres://siem:siem@postgres:5432/siem")


def connect_pg():
    for attempt in range(30):
        try:
            conn = psycopg2.connect(DATABASE_URL)
            conn.autocommit = False
            return conn
        except psycopg2.OperationalError as ex:
            log.warning("pg not ready: %s (attempt %d)", ex, attempt + 1)
            time.sleep(2)
    raise RuntimeError("Cannot connect to Postgres")


def flush_batch(conn, batch):
    if not batch:
        return
    with conn.cursor() as cur:
        psycopg2.extras.execute_values(
            cur,
            """INSERT INTO raw_events (organization_id, asset_id, source_id, ts, data)
               VALUES %s""",
            [(e.get("organization_id"), e.get("asset_id"), e.get("source_id"),
              e.get("@timestamp"), json.dumps(e, default=str, ensure_ascii=False))
             for e in batch]
        )
    conn.commit()


def main():
    log.info("Starting; bootstrap=%s; in=%s", BOOTSTRAP, IN_TOPIC)
    conn = connect_pg()

    consumer = Consumer({
        "bootstrap.servers": BOOTSTRAP,
        "group.id": GROUP_ID,
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    })
    consumer.subscribe([IN_TOPIC])

    batch = []
    batch_msgs = []
    last_flush = time.monotonic()

    while True:
        msg = consumer.poll(1.0)
        now = time.monotonic()

        if msg is not None and not msg.error():
            try:
                ev = json.loads(msg.value().decode("utf-8"))
                # Проверим, что есть обязательные поля
                if ev.get("organization_id") and ev.get("source_id") and ev.get("@timestamp"):
                    batch.append(ev)
                    batch_msgs.append(msg)
            except Exception as ex:
                log.warning("bad event: %s", ex)

        should_flush = len(batch) >= BATCH_SIZE or \
                       (batch and now - last_flush >= FLUSH_INTERVAL_SEC)
        if should_flush:
            try:
                flush_batch(conn, batch)
                # коммитим оффсеты
                for m in batch_msgs:
                    consumer.commit(m)
                log.info("wrote %d events", len(batch))
                batch = []
                batch_msgs = []
                last_flush = now
            except Exception as ex:
                log.error("flush failed: %s", ex)
                try:
                    conn.close()
                except Exception:
                    pass
                conn = connect_pg()
                # Оставим батч в памяти — попробуем ещё раз на следующей итерации
                last_flush = now


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
