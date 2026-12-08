# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Отправка уведомлений вне HTTP-запроса.

Сообщение кладётся в топик notifications.out, рассылает его сервис notifier.
Если Kafka недоступна - отправка в фоновом потоке. Запрос пользователя
не ждёт SMTP и webhook. Тестовая отправка канала остаётся синхронной
(sender.send с channel=...), пользователь ждёт её результат.
"""
import json
import logging
import threading

from django.db import connection

log = logging.getLogger("siem")
TOPIC = "notifications.out"


def notify_async(*, organization, event_kind, subject, body,
                 severity="", object_type="", object_id="", data=None):
    msg = {
        "organization_id": organization.id,
        "event_kind": event_kind,
        "subject": subject,
        "body": body,
        "severity": severity,
        "object_type": object_type,
        "object_id": str(object_id) if object_id else "",
        "data": data or {},
    }
    try:
        from apps.ingest.producer import _get_producer
        prod = _get_producer()
        if prod is not None:
            prod.produce(TOPIC, key=str(organization.id).encode(),
                         value=json.dumps(msg, ensure_ascii=False, default=str).encode())
            prod.poll(0)
            return
    except Exception:
        log.exception("notify_async: Kafka недоступна, отправка в фоновом потоке")
    threading.Thread(target=_send_in_thread, args=(msg,), daemon=True).start()


def _send_in_thread(msg):
    try:
        deliver(msg)
    except Exception:
        log.exception("notify_async: отправка не удалась")
    finally:
        connection.close()


def deliver(msg):
    """Рассылка по каналам организации. Вызывается notifier и фоновым потоком."""
    from apps.accounts.models import Organization
    from .sender import send
    org = Organization.objects.filter(id=msg.get("organization_id")).first()
    if org is None:
        return
    send(organization=org,
         event_kind=msg.get("event_kind", ""),
         subject=msg.get("subject", ""),
         body=msg.get("body", ""),
         severity=msg.get("severity", ""),
         object_type=msg.get("object_type", ""),
         object_id=msg.get("object_id", ""),
         data=msg.get("data") or {})
