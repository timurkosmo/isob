# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Сервис notifier: рассылает уведомления.

alerts.new         - оповещения от коррелятора;
notifications.out  - уведомления по инцидентам из Django (apps.notifications.queue).
Если сервис остановлен, сообщения копятся в Kafka и будут отправлены позже.
"""
import json
import logging
import os

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections

from apps.accounts.models import Organization
from apps.notifications.queue import TOPIC as OUT_TOPIC, deliver
from apps.notifications.sender import send

log = logging.getLogger("siem")
ALERTS_TOPIC = "alerts.new"


class Command(BaseCommand):
    help = "Рассылка уведомлений из топиков alerts.new и notifications.out"

    def handle(self, *args, **options):
        from confluent_kafka import Consumer, KafkaError

        consumer = Consumer({
            "bootstrap.servers": os.environ.get("KAFKA_BOOTSTRAP", "kafka:9092"),
            "group.id": "notifier-v1",
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",   # не теряем уведомления за время простоя
        })
        consumer.subscribe([ALERTS_TOPIC, OUT_TOPIC])
        log.info("notifier запущен, топики %s, %s", ALERTS_TOPIC, OUT_TOPIC)

        while True:
            msg = consumer.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() != KafkaError._PARTITION_EOF:
                    log.error("kafka: %s", msg.error())
                continue
            close_old_connections()
            try:
                data = json.loads(msg.value().decode("utf-8"))
                if msg.topic() == OUT_TOPIC:
                    deliver(data)
                else:
                    self.process_alert(data)
            except Exception:
                # ошибки отправки sender пишет в NotificationLog, сюда попадает только неожиданное
                log.exception("notifier: сообщение не обработано")
            consumer.commit(msg, asynchronous=False)

    def process_alert(self, data):
        org = Organization.objects.filter(id=data.get("organization_id")).first()
        if org is None:
            return
        severity = data.get("severity") or "medium"
        rule = data.get("rule_name") or "-"
        alert_id = data.get("alert_id")
        body = (f"Сработало правило: {rule}\n"
                f"Критичность: {severity}\n"
                f"IP-источник: {data.get('subject_ip') or '-'}\n"
                f"Детали: {data.get('details') or '-'}\n"
                f"Оповещение: #{alert_id}\n")
        base = settings.ISOB_BASE_URL.rstrip("/")
        payload = {"alert": {
            "id": alert_id,
            "rule_id": data.get("rule_id"),
            "rule": rule,
            "severity": severity,
            "ip": data.get("subject_ip") or None,
            "user": data.get("subject_user") or None,
            "asset_id": data.get("asset_id"),
            "details": data.get("details") or "",
            "url": f"{base}/alerts/{alert_id}/",
            "api_url": f"{base}/api/v1/alerts/{alert_id}/",
        }}
        send(organization=org, event_kind="alert",
             subject=f"[{severity.upper()}] {rule}", body=body,
             severity=severity, object_type="alert", object_id=alert_id, data=payload)
