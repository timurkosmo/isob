# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Обертка над confluent-kafka с JSON-сообщениями и DLQ.

Для прототипа используется один брокер. В проде заменить bootstrap-адрес
и включить SASL/TLS.
"""
import json
import os
from typing import Iterator

from confluent_kafka import Consumer, Producer


def _bootstrap() -> str:
    return os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092")


def producer() -> Producer:
    return Producer({"bootstrap.servers": _bootstrap(),
                     "enable.idempotence": True})


def consumer(group_id: str, topics: list[str]) -> Consumer:
    c = Consumer({
        "bootstrap.servers": _bootstrap(),
        "group.id": group_id,
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    })
    c.subscribe(topics)
    return c


def send(prod: Producer, topic: str, key: str | None, value: dict) -> None:
    prod.produce(topic,
                 key=key.encode() if key else None,
                 value=json.dumps(value, default=str).encode())


def iter_messages(cons: Consumer, timeout: float = 1.0) -> Iterator[dict]:
    while True:
        msg = cons.poll(timeout)
        if msg is None:
            continue
        if msg.error():
            continue
        try:
            yield json.loads(msg.value().decode())
            cons.commit(msg)
        except Exception:
            # Для прототипа: битое сообщение пропускаем. В проде писать в DLQ.
            cons.commit(msg)
