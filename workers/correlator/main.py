# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Воркер correlator: читает events.normalized, применяет правила, создаёт Alert."""
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

try:
    from confluent_kafka import Consumer, KafkaError, Producer
    import psycopg2, psycopg2.extras
    import redis
except ImportError:
    print("Нужны confluent-kafka, psycopg2-binary, redis, PyYAML", file=sys.stderr)
    sys.exit(1)

from sigma_rule import parse_sigma, get_field, ThresholdCondition, BoolCondition

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [correlator] %(levelname)s %(message)s"
)
log = logging.getLogger("correlator")

BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")
IN_TOPIC  = "events.normalized"
GROUP_ID  = "correlator-v1"

DATABASE_URL = os.environ.get("DATABASE_URL",
                              "postgres://siem:siem@postgres:5432/siem")
REDIS_URL    = os.environ.get("REDIS_URL", "redis://valkey:6379/0")

RULE_RELOAD_INTERVAL = 60   # перечитывать правила раз в минуту
ALERT_SUPPRESS_SEC   = 300  # не создавать одинаковый алерт чаще, чем раз в 5 минут


def connect_pg():
    for _ in range(30):
        try:
            conn = psycopg2.connect(DATABASE_URL)
            conn.autocommit = True
            return conn
        except psycopg2.OperationalError as ex:
            log.warning("pg not ready: %s", ex)
            time.sleep(2)
    raise RuntimeError("Cannot connect to Postgres")


def connect_redis():
    return redis.Redis.from_url(REDIS_URL, decode_responses=True,
                                 socket_connect_timeout=3)


# ---------- загрузка правил из БД ----------

def load_rules(conn):
    """Возвращает dict org_id → [ParsedRule]"""
    out = {}
    skipped = 0
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, organization_id, name, severity, sigma_yaml
              FROM rules_rule
             WHERE state = 'enabled' AND sigma_yaml <> ''
        """)
        for rule_id, org_id, name, severity, yaml_text in cur.fetchall():
            parsed = parse_sigma(rule_id, name, severity, yaml_text)
            if parsed is None:
                skipped += 1
                continue
            out.setdefault(org_id, []).append(parsed)
    total = sum(len(v) for v in out.values())
    log.info("loaded %d rules for %d orgs, skipped %d (unsupported syntax)",\n             total, len(out), skipped)
    return out


# ---------- применение правила ----------

def _check_bool(rule, event):
    """Булево правило: селекторы вычисляются лениво, по мере обхода условия."""
    return rule.matches_where(event)


def _check_threshold(rule, event, r):
    """Threshold-правило: увеличить счётчик, проверить порог."""
    cond: ThresholdCondition = rule.condition
    if not rule.matches_where(event):
        return False, {}

    group_key_val = ""
    if cond.group_by:
        v = get_field(event, cond.group_by)
        if v is None:
            return False, {}
        group_key_val = str(v)

    org_id = event.get("organization_id", 0)
    key = f"corr:rule:{rule.rule_id}:{org_id}:{group_key_val}"
    window = rule.timeframe_sec or 60

    if cond.agg == "count":
        try:
            n = r.incr(key)
            if n == 1:
                r.expire(key, window)
        except Exception:
            return False, {}
        count = n
    elif cond.agg == "count_distinct":
        distinct_val = get_field(event, cond.agg_field)
        if distinct_val is None:
            return False, {}
        skey = key + ":set"
        try:
            r.sadd(skey, str(distinct_val))
            r.expire(skey, window)
            count = r.scard(skey)
        except Exception:
            return False, {}
    else:
        return False, {}

    ops = {">": count > cond.threshold,
           ">=": count >= cond.threshold,
           "<": count < cond.threshold,
           "<=": count <= cond.threshold,
           "==": count == cond.threshold}
    triggered = ops.get(cond.op, False)
    return triggered, {"count": count, "group": group_key_val}


def should_suppress(r, org_id, rule_id, subject_ip):
    """Антиспам: один и тот же rule+org+subject — не чаще раза в N сек."""
    key = f"corr:alert:{org_id}:{rule_id}:{subject_ip or 'noip'}"
    try:
        # SET key value NX EX секунды → True, если ключа не было
        created = r.set(key, "1", nx=True, ex=ALERT_SUPPRESS_SEC)
        return not created
    except Exception:
        return False


# ---------- создание Alert ----------

def create_alert(conn, event, rule, extra):
    """Пишет запись в alerts_alert и возвращает (alert_id, organization_id)."""
    org_id = event.get("organization_id")
    asset_id = event.get("asset_id")
    subject_ip = get_field(event, "source.ip") or None
    subject_user = get_field(event, "user.name") or ""

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO alerts_alert
              (organization_id, rule_id, asset_id, severity, status,
               subject_ip, subject_user, evidence_count, source_kind, note,
               created_at, updated_at)
            VALUES (%s, %s, %s, %s, 'new', %s, %s, %s, 'rule', %s,
                    NOW(), NOW())
            RETURNING id
        """, [org_id, rule.rule_id, asset_id, rule.severity,
              subject_ip, subject_user[:200],
              extra.get("count", 1),
              _build_note(event, extra)])
        alert_id = cur.fetchone()[0]
    return alert_id, org_id


def _build_note(event, extra):
    bits = []
    if extra.get("count"):
        bits.append(f"count={extra['count']}")
    if extra.get("group"):
        bits.append(f"by={extra['group']}")
    path = get_field(event, "url.path")
    if path:
        bits.append(f"path={path}")
    method = get_field(event, "http.request.method")
    if method:
        bits.append(f"method={method}")
    status = get_field(event, "http.response.status_code")
    if status:
        bits.append(f"status={status}")
    return " ".join(bits)[:1000]


# ---------- публикация оповещения ----------

ALERTS_TOPIC = "alerts.new"


def publish_alert(producer, alert_id, org_id, rule, event, extra):
    """Уведомления рассылает сервис notifier, здесь только сообщение в Kafka.
    Так медленный SMTP или webhook не тормозит обработку событий."""
    msg = {
        "alert_id": alert_id,
        "organization_id": org_id,
        "rule_id": rule.rule_id,
        "rule_name": rule.name,
        "severity": rule.severity,
        "subject_ip": get_field(event, "source.ip") or "",
        "subject_user": get_field(event, "user.name") or "",
        "asset_id": event.get("asset_id"),
        "details": _build_note(event, extra),
    }
    try:
        producer.produce(ALERTS_TOPIC, key=str(org_id).encode(),
                         value=json.dumps(msg, ensure_ascii=False).encode())
        producer.poll(0)
    except Exception as ex:
        log.warning("publish alert %s failed: %s", alert_id, ex)


# ---------- главный цикл ----------

def main():
    log.info("Starting; bootstrap=%s", BOOTSTRAP)
    conn = connect_pg()
    r = connect_redis()
    producer = Producer({"bootstrap.servers": BOOTSTRAP, "linger.ms": 50})

    rules_by_org = load_rules(conn)
    last_reload = time.monotonic()

    consumer = Consumer({
        "bootstrap.servers": BOOTSTRAP,
        "group.id": GROUP_ID,
        "enable.auto.commit": False,
        "auto.offset.reset": "latest",   # не обрабатываем старые события
    })
    consumer.subscribe([IN_TOPIC])

    processed = 0
    triggered_total = 0

    while True:
        # Перезагрузка правил
        if time.monotonic() - last_reload > RULE_RELOAD_INTERVAL:
            try:
                rules_by_org = load_rules(conn)
            except Exception as ex:
                log.warning("rule reload failed: %s", ex)
                try:
                    conn.close()
                except Exception:
                    pass
                conn = connect_pg()
            last_reload = time.monotonic()

        msg = consumer.poll(1.0)
        if msg is None:
            continue
        if msg.error():
            if msg.error().code() != KafkaError._PARTITION_EOF:
                log.error("kafka error: %s", msg.error())
            continue

        try:
            event = json.loads(msg.value().decode("utf-8"))
        except Exception:
            consumer.commit(msg); continue

        org_id = event.get("organization_id")
        if not org_id:
            consumer.commit(msg); continue

        for rule in rules_by_org.get(org_id, []):
            try:
                if rule.is_threshold:
                    triggered, extra = _check_threshold(rule, event, r)
                else:
                    triggered, extra = _check_bool(rule, event), {}
                if not triggered:
                    continue

                subject_ip = get_field(event, "source.ip") or ""
                if should_suppress(r, org_id, rule.rule_id, subject_ip):
                    continue

                alert_id, _ = create_alert(conn, event, rule, extra)
                triggered_total += 1
                log.info("ALERT %d rule=%s org=%s ip=%s %s",
                         alert_id, rule.name, org_id, subject_ip, extra)

                publish_alert(producer, alert_id, org_id, rule, event, extra)
            except Exception as ex:
                log.exception("rule %s failed: %s", rule.rule_id, ex)

        consumer.commit(msg)
        processed += 1
        if processed % 500 == 0:
            log.info("processed=%d triggered=%d", processed, triggered_total)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
