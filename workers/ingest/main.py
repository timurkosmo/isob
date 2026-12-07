# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Воркер ingest: принимает syslog по TCP/UDP, кладёт события в Kafka events.raw.

Маршрутизация:
  - В syslog-сообщении обязательно присутствует токен ИСОБ.
  - RFC 5424: токен в структурированных данных [isob@50000 token="..."]
  - RFC 3164 / BSD: токен в tag как "nginx-ISOB-<token>"
  - По токену находим Integration, подставляем organization_id/asset_id/source_id.
  - Сырое сообщение попадает в поле 'line' — normalizer распарсит nginx-строки.
"""
import json
import logging
import os
import socket
import socketserver
import sys
import threading
import time
from datetime import datetime, timezone

try:
    from confluent_kafka import Producer
    import psycopg2
except ImportError:
    print("Нужны confluent-kafka и psycopg2-binary", file=sys.stderr)
    sys.exit(1)

from syslog_parser import parse as parse_syslog

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [ingest-syslog] %(levelname)s %(message)s"
)
log = logging.getLogger("ingest-syslog")

BOOTSTRAP     = os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")
OUT_TOPIC     = "events.raw"
DATABASE_URL  = os.environ.get("DATABASE_URL",
                               "postgres://siem:siem@postgres:5432/siem")
TCP_PORT      = int(os.environ.get("SYSLOG_TCP_PORT", "5514"))
UDP_PORT      = int(os.environ.get("SYSLOG_UDP_PORT", "5514"))
BIND          = os.environ.get("SYSLOG_BIND", "0.0.0.0")
TOKEN_CACHE_TTL = 30

producer = None
_token_cache = {}            # token → (expires_at, (org_id, asset_id, source_id, source_kind))
_token_cache_lock = threading.Lock()


def connect_pg():
    for _ in range(30):
        try:
            c = psycopg2.connect(DATABASE_URL)
            c.autocommit = True
            return c
        except psycopg2.OperationalError as ex:
            log.warning("pg not ready: %s", ex)
            time.sleep(2)
    raise RuntimeError("Cannot connect to Postgres")


def lookup_token(token: str):
    """Возвращает (org_id, asset_id, source_id, source_kind) или None."""
    if not token:
        return None
    with _token_cache_lock:
        cached = _token_cache.get(token)
        if cached and cached[0] > time.monotonic():
            return cached[1]

    try:
        with pg_conn.cursor() as cur:
            cur.execute("""
                SELECT i.organization_id, i.asset_id, i.source_id, s.kind
                  FROM integrations_integration i
                  JOIN sources_source s ON s.id = i.source_id
                  JOIN assets_asset a ON a.id = i.asset_id
                 WHERE i.token = %s AND i.enabled = TRUE
                   AND a.status <> 'disabled'
                 LIMIT 1
            """, [token])
            row = cur.fetchone()
    except Exception as ex:
        log.warning("lookup_token failed: %s", ex)
        return None

    result = tuple(row) if row else None
    with _token_cache_lock:
        _token_cache[token] = (time.monotonic() + TOKEN_CACHE_TTL, result)
    return result


def send_to_kafka(payload: dict):
    try:
        key = str(payload.get("source_id", "")).encode() or None
        data = json.dumps(payload, default=str, ensure_ascii=False).encode()
        producer.produce(OUT_TOPIC, key=key, value=data)
        producer.poll(0)
    except BufferError:
        producer.flush(2)
        producer.produce(OUT_TOPIC, key=key, value=data)


def process_line(raw_line: str, peer_addr: str):
    parsed = parse_syslog(raw_line)
    if not parsed:
        return

    token = parsed.get("token", "")
    route = lookup_token(token)
    if not route:
        log.debug("drop: unknown token from %s", peer_addr)
        return
    org_id, asset_id, source_id, source_kind = route

    # Для nginx по syslog: msg — это строка combined. Передаём как line.
    # Для других источников: msg — это полезная нагрузка (может быть JSON).
    msg = parsed["msg"]
    payload = {
        "organization_id": org_id,
        "asset_id":        asset_id,
        "source_id":       source_id,
        "source_kind":     source_kind,
        "received_at":     datetime.now(timezone.utc).isoformat(),
        "transport":       "syslog",
        "syslog": {
            "format":   parsed["format"],
            "facility": parsed["facility"],
            "severity": parsed["severity"],
            "ts":       parsed["ts"],
            "host":     parsed["host"],
            "program":  parsed["program"],
            "pid":      parsed["pid"],
        },
        "peer":            peer_addr,
    }

    # Попробуем JSON в msg — приложение шлёт события
    stripped = msg.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                payload.update(data)
                payload["@timestamp"] = data.get("@timestamp") or parsed["ts"]
                send_to_kafka(payload)
                return
        except json.JSONDecodeError:
            pass

    payload["line"] = msg
    payload["@timestamp"] = parsed["ts"]
    send_to_kafka(payload)


class TCPSyslogHandler(socketserver.StreamRequestHandler):
    def handle(self):
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        buf = b""
        while True:
            try:
                chunk = self.request.recv(8192)
            except (ConnectionResetError, OSError):
                break
            if not chunk:
                break
            buf += chunk
            # Поддерживаем newline-delimited и octet-counted framing
            while buf:
                # octet-counted: "N msg..."
                if buf[:1].isdigit() and b" " in buf[:10]:
                    try:
                        space = buf.index(b" ")
                        n = int(buf[:space])
                        if len(buf) < space + 1 + n:
                            break
                        line = buf[space+1:space+1+n].decode("utf-8", errors="replace")
                        buf = buf[space+1+n:]
                        process_line(line, peer)
                        continue
                    except ValueError:
                        pass
                # newline-delimited
                if b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    s = line.decode("utf-8", errors="replace").strip()
                    if s:
                        process_line(s, peer)
                else:
                    break


class UDPSyslogHandler(socketserver.DatagramRequestHandler):
    def handle(self):
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        data = self.request[0]
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            return
        for line in text.splitlines():
            if line.strip():
                process_line(line, peer)


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global producer, pg_conn
    log.info("starting syslog ingest; kafka=%s db=%s", BOOTSTRAP, DATABASE_URL.split("@")[-1])

    pg_conn = connect_pg()
    producer = Producer({
        "bootstrap.servers": BOOTSTRAP,
        "enable.idempotence": True,
        "acks": "all",
        "linger.ms": 50,
        "compression.type": "lz4",
    })

    tcp = ThreadedTCPServer((BIND, TCP_PORT), TCPSyslogHandler)
    udp = ThreadedUDPServer((BIND, UDP_PORT), UDPSyslogHandler)

    log.info("listening TCP %s:%d  UDP %s:%d", BIND, TCP_PORT, BIND, UDP_PORT)
    threading.Thread(target=tcp.serve_forever, name="tcp", daemon=True).start()
    threading.Thread(target=udp.serve_forever, name="udp", daemon=True).start()

    try:
        while True:
            time.sleep(10)
            producer.flush(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
